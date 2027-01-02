"""Verify persisted full-text inverted indexes, analyzers, compaction, config versions and fail-closed corruption."""

from collections import Counter
import hashlib
import math
import os
import re
import struct
import sys
import time
from uuid import UUID

from . import activity, lance_evidence, recovery
from .concurrency import READ
from .qualification import require
from .readback import digest
from .recall import distances
from .serial_evidence import require as verify
from .smoke import check_vectors, response_evidence, same_value
from .storage import save


CASE = "vectors-inverted-index"
PREFIX = "s3chaos-vii-"
INDEX = "articles"
DIMENSION = 2
PHASES = ("flags-off", "write-only", "activated", "compact", "tampered", "restored")
PHASE_CONFIG = {
    "flags-off": ("false", "false", "off"),
    "write-only": ("true", "false", "off"),
    "activated": ("true", "true", "off"),
    "compact": ("true", "true", "on"),
    "tampered": ("true", "true", "off"),
    "restored": ("true", "true", "off"),
}
NON_FILTERABLE = ["raw"]
FIELDS = [
    {"metadataKey": "raw"},
    {"metadataKey": "en_body", "language": "en"},
    {"metadataKey": "de_body", "language": "de"},
    {"metadataKey": "ja_body", "language": "ja"},
]
FIELD_LANG = {f["metadataKey"]: f.get("language") for f in FIELDS}
RFTS_MAGIC = b"RFSVINV1"
RFTS_VERSION = 1
TOKEN_255 = "y" * 255
TOKEN_256 = "x" * 256
TEXT_BUILD_POLLS = 240
COMPACT_POLLS = 210
RRF_K = 60

# Controlled vocabulary aligned with RustFS crates/vector-lance/src/lance/text.rs
# (IcuTokenizer + RemoveLongFilter::limit(256) + LowerCaser + StopWordFilter + Snowball Stemmer).
EN_STOP = frozenset({"the", "and", "are"})
EN_STEM = {"running": "run", "foxes": "fox"}
DE_STOP = frozenset({"die", "und", "das", "am"})
DE_STEM = {"häuser": "haus", "bäume": "baum"}
JA_STOP = frozenset({"の"})
TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)
LANCE_FILE = re.compile(r"[A-Za-z0-9_-]+[.]lance")
MANIFEST_FILE = re.compile(r"[1-9][0-9]*[.]manifest")
HEX64 = re.compile(r"[0-9a-f]{64}")
REQUEST_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}")


def _doc(key, x, group, **fields):
    metadata = {"group": group}
    metadata.update(fields)
    return {"key": key, "data": {"float32": [float(x), 0.0]}, "metadata": metadata}


SEED_BATCH = [
    _doc("seed-1", 1.0, "included",
         raw=f"CAFÉ {TOKEN_255} {TOKEN_256}",
         en_body=["The running fox", "birch quartz"],
         de_body="Die Häuser und Bäume wald",
         ja_body="桜 の 山 川"),
    _doc("seed-2", 2.0, "included",
         raw="café alpha",
         en_body="fox birch birch",
         de_body="Das Haus am Baum bach",
         ja_body=["桜", "雪", "山"]),
    _doc("seed-3", 3.0, "excluded",
         raw="alpha alpha",
         en_body="running fox fox",
         de_body="Häuser Häuser berg",
         ja_body="桜 桜 滝"),
    _doc("seed-shape", 4.0, "included",
         raw=None,
         en_body=42,
         de_body="",
         ja_body=[]),
]

GATE_BATCH = [
    _doc("gate-1", 5.0, "included",
         raw="alpha",
         en_body="quartz flint",
         de_body="Baum berg",
         ja_body="雪 湖"),
]

ACTIVATED_BATCH = [
    _doc("inv-1", 0.5, "included",
         raw=f"CAFÉ alpha {TOKEN_256}",
         en_body=["running foxes", "quartz"],
         de_body="Häuser wald wald",
         ja_body=["桜", "川", "森"]),
    _doc("inv-2", 1.5, "included",
         raw=42,
         en_body="birch cobalt",
         de_body="Haus dorf",
         ja_body="雪 森"),
    _doc("inv-del", 2.5, "included",
         raw="alpha",
         en_body="running birch",
         de_body="Baum turm",
         ja_body="桜 岩"),
    _doc("inv-upd", 3.5, "included",
         raw="alpha",
         en_body="zinc opal",
         de_body="Haus wolf",
         ja_body="湖 滝"),
    _doc("inv-missing", 4.5, "included", raw=True),
]

UPDATED_INV_UPD = _doc(
    "inv-upd", 3.5, "included",
    raw="café",
    en_body=["fox", "flint"],
    de_body="Bäume dorf",
    ja_body="森 滝",
)

READD_BATCH = [
    _doc("readd-1", 6.0, "included",
         raw="alpha",
         en_body="quartz cobalt",
         de_body="Häuser Bäume wald",
         ja_body="桜 森"),
]


def analyze_text(field_name, text):
    """Exact controlled-vocabulary analyzer matching RustFS crates/vector-lance/src/lance/text.rs."""
    lang = FIELD_LANG[field_name]
    counts = Counter()
    for token in TOKEN_RE.findall(text):
        if len(token.encode("utf-8")) >= 256:
            continue
        lowered = token.lower()
        if lang == "en":
            if lowered in EN_STOP:
                continue
            lowered = EN_STEM.get(lowered, lowered)
        elif lang == "de":
            if lowered in DE_STOP:
                continue
            lowered = DE_STEM.get(lowered, lowered)
        elif lang == "ja":
            if lowered in JA_STOP:
                continue
        counts[lowered] += 1
    return counts


def extract_terms(field_name, value):
    if isinstance(value, str):
        return analyze_text(field_name, value)
    if isinstance(value, list):
        counts = Counter()
        for item in value:
            if isinstance(item, str):
                counts.update(analyze_text(field_name, item))
        return counts
    return Counter()


def matches_filter(row, flt):
    if not flt:
        return True
    meta = row.get("metadata") or {}
    for key, spec in flt.items():
        if isinstance(spec, dict) and "$eq" in spec:
            if meta.get(key) != spec["$eq"]:
                return False
        elif meta.get(key) != spec:
            return False
    return True


def bm25_field_scores(rows, field_name, query_text):
    """Compute exact per-field BM25 over all committed live documents, matching MemBM25Scorer."""
    query_terms = sorted(analyze_text(field_name, query_text))
    if not query_terms:
        return {}
    doc_terms = {}
    for key, row in rows.items():
        counts = extract_terms(field_name, (row.get("metadata") or {}).get(field_name))
        if counts:
            doc_terms[key] = counts
    num_docs = len(doc_terms)
    if num_docs == 0:
        return {}
    total_tokens = sum(sum(counts.values()) for counts in doc_terms.values())
    avg = total_tokens / num_docs
    dfs = {term: sum(1 for counts in doc_terms.values() if term in counts) for term in query_terms}
    scores = {}
    for key, counts in doc_terms.items():
        dl = sum(counts.values())
        score = 0.0
        for term in query_terms:
            tf = counts.get(term, 0)
            if tf <= 0:
                continue
            df = dfs[term]
            idf = math.log1p((num_docs - df + 0.5) / (df + 0.5))
            score += idf * 2.2 * tf / (tf + 1.2 * (0.25 + 0.75 * dl / avg))
        if score > 0.0:
            scores[key] = score
    return scores


def reference(rows, request):
    """Compute exact expected QueryVectors results for full-text, vector, or hybrid requests."""
    top_k = request["topK"]
    flt = request.get("filter")
    has_text = "queryTexts" in request
    has_vector = "queryVector" in request
    hybrid = has_text and has_vector

    field_scores = {}
    if has_text:
        for q in request["queryTexts"]:
            name = q["metadataKey"]
            for key, score in bm25_field_scores(rows, name, q["text"]).items():
                if not matches_filter(rows[key], flt):
                    continue
                bucket = field_scores.setdefault(key, {})
                bucket[name] = bucket.get(name, 0.0) + score
    text_rank = sorted(field_scores, key=lambda k: (-math.fsum(field_scores[k].values()), k))[:top_k]

    dist_map = {}
    if has_vector:
        eligible = [row for row in rows.values() if matches_filter(row, flt)]
        dist_map = distances(eligible, request["queryVector"]["float32"], "euclidean")
    vec_rank = sorted(dist_map, key=lambda k: (dist_map[k], k))[:top_k]

    if hybrid:
        fused = {}
        for ranking in (vec_rank, text_rank):
            for rank, key in enumerate(ranking, 1):
                fused[key] = fused.get(key, 0.0) + 1.0 / (RRF_K + rank)
        keys = sorted(fused, key=lambda k: (-fused[k], k))[:top_k]
    elif has_vector:
        keys = vec_rank
    else:
        keys = text_rank

    vectors = []
    for key in keys:
        item = {"key": key}
        if request.get("returnMetadata"):
            item["metadata"] = rows[key]["metadata"]
        if request.get("returnDistance") and key in vec_rank:
            item["distance"] = dist_map[key]
        if request.get("returnScores") and has_text:
            scores = item["scores"] = {}
            if key in text_rank:
                scores["bm25Scores"] = [
                    {"metadataKey": name, "score": value}
                    for name, value in sorted(field_scores[key].items())
                ]
            if hybrid:
                scores["fused"] = fused[key]
                if key in vec_rank:
                    scores["vectorDistance"] = dist_map[key]
        vectors.append(item)
    return vectors


def check_reply(reply, expected, label):
    def matches(actual, wanted):
        if isinstance(wanted, float):
            return (type(actual) in (float, int) and math.isfinite(actual)
                    and math.isclose(actual, wanted, rel_tol=2e-6, abs_tol=1e-7))
        if isinstance(wanted, list):
            return (isinstance(actual, list) and len(actual) == len(wanted)
                    and all(matches(a, b) for a, b in zip(actual, wanted)))
        if isinstance(wanted, dict):
            return (isinstance(actual, dict) and actual.keys() == wanted.keys()
                    and all(matches(actual[k], v) for k, v in wanted.items()))
        return same_value(actual, wanted)

    require(matches(reply, dict(distanceMetric="euclidean", vectors=expected)),
            "Unexpected keys, order, metadata, distances or BM25/RRF scores",
            query=label, expected_keys=[r["key"] for r in expected])


def _read_msgp_bin_len(buf, pos):
    if pos >= len(buf):
        raise ValueError("truncated msgpack bin header")
    tag = buf[pos]
    if tag == 0xc4:
        if pos + 2 > len(buf):
            raise ValueError("truncated bin8")
        return buf[pos + 1], pos + 2
    if tag == 0xc5:
        if pos + 3 > len(buf):
            raise ValueError("truncated bin16")
        return struct.unpack_from(">H", buf, pos + 1)[0], pos + 3
    if tag == 0xc6:
        if pos + 5 > len(buf):
            raise ValueError("truncated bin32")
        return struct.unpack_from(">I", buf, pos + 1)[0], pos + 5
    raise ValueError(f"unexpected msgpack bin tag: 0x{tag:02x}")


def _read_msgp_str_len(buf, pos):
    if pos >= len(buf):
        raise ValueError("truncated msgpack str header")
    tag = buf[pos]
    if 0xa0 <= tag <= 0xbf:
        return tag & 0x1f, pos + 1
    if tag == 0xd9:
        if pos + 2 > len(buf):
            raise ValueError("truncated str8")
        return buf[pos + 1], pos + 2
    if tag == 0xda:
        if pos + 3 > len(buf):
            raise ValueError("truncated str16")
        return struct.unpack_from(">H", buf, pos + 1)[0], pos + 3
    if tag == 0xdb:
        if pos + 5 > len(buf):
            raise ValueError("truncated str32")
        return struct.unpack_from(">I", buf, pos + 1)[0], pos + 5
    raise ValueError(f"unexpected msgpack str tag: 0x{tag:02x}")


def _read_msgp_map_len(buf, pos):
    if pos >= len(buf):
        raise ValueError("truncated msgpack map header")
    tag = buf[pos]
    if 0x80 <= tag <= 0x8f:
        return tag & 0x0f, pos + 1
    if tag == 0xde:
        if pos + 3 > len(buf):
            raise ValueError("truncated map16")
        return struct.unpack_from(">H", buf, pos + 1)[0], pos + 3
    if tag == 0xdf:
        if pos + 5 > len(buf):
            raise ValueError("truncated map32")
        return struct.unpack_from(">I", buf, pos + 1)[0], pos + 5
    raise ValueError(f"unexpected msgpack map tag: 0x{tag:02x}")


def parse_xl2_inline(raw):
    """Locate an inline RFSVINV1 payload inside a RustFS XL2 xl.meta file."""
    if len(raw) < 18 or raw[:4] != b"XL2 ":
        raise ValueError("not an XL2 metadata file")
    major, minor = struct.unpack_from("<HH", raw, 4)
    if major != 1 or minor < 3:
        raise ValueError(f"unsupported XL2 version {major}.{minor}")
    meta_len, pos = _read_msgp_bin_len(raw, 8)
    crc_pos = pos + meta_len
    if crc_pos + 5 > len(raw):
        raise ValueError("truncated XL2 meta or CRC")
    inline_pos = crc_pos + 5
    if inline_pos == len(raw):
        return None
    if raw[inline_pos] != 1:
        raise ValueError(f"unsupported XL2 InlineData version {raw[inline_pos]}")
    count, cursor = _read_msgp_map_len(raw, inline_pos + 1)
    for _ in range(count):
        key_len, cursor = _read_msgp_str_len(raw, cursor)
        cursor += key_len
        if cursor > len(raw):
            raise ValueError("truncated XL2 inline key")
        val_len, cursor = _read_msgp_bin_len(raw, cursor)
        val_end = cursor + val_len
        if val_end > len(raw):
            raise ValueError("truncated XL2 inline value")
        payload = raw[cursor:val_end]
        if payload.startswith(RFTS_MAGIC):
            return cursor, payload
        cursor = val_end
    return None


def parse_rfts(payload):
    """Decode and cryptographically verify a RustFS RFSVINV1 persisted inverted index artifact."""
    if len(payload) < 8 + 2 + 2 + 16 + 32:
        raise ValueError("RFSVINV1 artifact too short")
    if payload[:8] != RFTS_MAGIC:
        raise ValueError("invalid RFSVINV1 magic")
    body, footer = payload[:-32], payload[-32:]
    if hashlib.sha256(body).digest() != footer:
        raise ValueError("RFSVINV1 body SHA-256 footer mismatch")

    pos = 8
    fmt_ver, flags = struct.unpack_from("<HH", body, pos)
    pos += 4
    if fmt_ver != RFTS_VERSION or flags != 0:
        raise ValueError(f"unsupported RFSVINV1 version/flags: {fmt_ver}/{flags}")
    incarnation = str(UUID(bytes=body[pos:pos + 16]))
    pos += 16

    def read_str():
        nonlocal pos
        if pos + 2 > len(body):
            raise ValueError("truncated string length")
        length = struct.unpack_from("<H", body, pos)[0]
        pos += 2
        if pos + length > len(body):
            raise ValueError("truncated string bytes")
        text = body[pos:pos + length].decode("utf-8")
        pos += length
        return text

    table_id = read_str()
    field_name = read_str()
    if pos >= len(body):
        raise ValueError("truncated language tag")
    lang_tag = body[pos]
    pos += 1
    if lang_tag == 0:
        language = None
    elif lang_tag == 1:
        language = read_str()
    else:
        raise ValueError(f"invalid language tag {lang_tag}")

    if pos + 20 > len(body):
        raise ValueError("truncated fragment header")
    config_version, fragment_id, physical_rows = struct.unpack_from("<QQI", body, pos)
    pos += 20

    if pos >= len(body):
        raise ValueError("truncated deletion flag")
    del_flag = body[pos]
    pos += 1
    if del_flag == 0:
        deletion = None
    elif del_flag == 1:
        if pos + 21 > len(body):
            raise ValueError("truncated deletion metadata")
        kind_tag = body[pos]
        if kind_tag not in (0, 1):
            raise ValueError(f"invalid deletion kind tag {kind_tag}")
        read_version, del_id, num_deleted = struct.unpack_from("<QQI", body, pos + 1)
        pos += 21
        deletion = dict(file_kind="arrow_array" if kind_tag == 0 else "bitmap",
                        read_version=read_version, id=del_id, num_deleted_rows=num_deleted)
    else:
        raise ValueError(f"invalid deletion flag {del_flag}")

    if pos + 20 > len(body):
        raise ValueError("truncated stats header")
    live_rows, num_docs, total_tokens, term_count = struct.unpack_from("<IIQI", body, pos)
    pos += 20

    token_sum = 0
    prev_offset = -1
    for _ in range(num_docs):
        if pos + 8 > len(body):
            raise ValueError("truncated doc_lengths")
        row_offset, field_len = struct.unpack_from("<II", body, pos)
        pos += 8
        if row_offset <= prev_offset or field_len == 0:
            raise ValueError("invalid doc_lengths ordering or length")
        prev_offset = row_offset
        token_sum += field_len
    if token_sum != total_tokens:
        raise ValueError("doc_lengths total_tokens mismatch")

    prev_term = None
    for _ in range(term_count):
        term = read_str()
        if prev_term is not None and term <= prev_term:
            raise ValueError("terms are not strictly sorted")
        prev_term = term
        if pos + 4 > len(body):
            raise ValueError("truncated doc_freq")
        doc_freq = struct.unpack_from("<I", body, pos)[0]
        pos += 4
        if doc_freq == 0:
            raise ValueError("zero doc_freq term entry")
        prev_posting = -1
        for _ in range(doc_freq):
            if pos + 8 > len(body):
                raise ValueError("truncated posting entry")
            row_offset, tf = struct.unpack_from("<II", body, pos)
            pos += 8
            if row_offset <= prev_posting or tf == 0:
                raise ValueError("invalid posting order or tf")
            prev_posting = row_offset

    if pos != len(body):
        raise ValueError("trailing bytes in RFSVINV1 payload")

    return dict(
        magic="RFSVINV1",
        format_version=fmt_ver,
        bucket_incarnation=incarnation,
        table_id=table_id,
        field_name=field_name,
        language=language,
        field_config_version=config_version,
        fragment_id=fragment_id,
        physical_rows=physical_rows,
        deletion=deletion,
        live_rows=live_rows,
        num_docs=num_docs,
        total_tokens=total_tokens,
        term_count=term_count,
        size_bytes=len(payload),
        file_sha256=hashlib.sha256(payload).hexdigest(),
        footer_sha256=footer.hex(),
        footer_valid=True,
    )


def inventory(host):
    """Collect four-disk data files, manifest versions, decoded .rfts artifacts and live manifest references."""
    disks = []
    artifacts = []
    for slot, disk in enumerate(host.disks):
        roots = sorted(disk.glob("rustfs-v-*/.rustfs-table/*/dataset"))
        if not roots:
            disks.append(dict(disk=slot, bucket=None, dataset=None, data_files=[], versions=[]))
            continue
        require(len(roots) == 1, "Expected one private vector dataset on disk", disk=slot, count=len(roots))
        folder = roots[0]
        bucket, _, dataset, _ = folder.relative_to(disk).parts
        data_files = sorted(p.parent.name for p in folder.glob("data/*.lance/xl.meta"))
        versions = sorted(p.parent.relative_to(folder / "_versions").as_posix()
                          for p in folder.glob("_versions/*/*.manifest/xl.meta"))
        disks.append(dict(disk=slot, bucket=bucket, dataset=dataset, data_files=data_files, versions=versions))
        for path in sorted(folder.glob("_indices/*/inverted.rfts/xl.meta")):
            uid = path.parent.parent.name
            raw = path.read_bytes()
            xl_sha256 = hashlib.sha256(raw).hexdigest()
            inline = parse_xl2_inline(raw)
            require(inline is not None, "Expected inline RFSVINV1 payload in inverted.rfts/xl.meta",
                    disk=slot, artifact_id=uid)
            _, payload = inline
            decoded = parse_rfts(payload)
            artifacts.append(dict(disk=slot, bucket=bucket, dataset=dataset, artifact_id=uid,
                                  xl_size=len(raw), xl_sha256=xl_sha256, **decoded))

    referenced = []
    if disks and disks[0]["bucket"] and disks[0]["versions"]:
        candidate_ids = sorted({item["artifact_id"] for item in artifacts})
        if candidate_ids:
            latest_ver = max(disks[0]["versions"], key=lambda v: int(v.split("/")[1].split(".")[0]))
            found = set()
            for slot, disk in enumerate(host.disks):
                folder = disk / disks[0]["bucket"] / ".rustfs-table" / disks[0]["dataset"] / "dataset"
                manifest_dir = folder / "_versions" / latest_ver
                for path in (manifest_dir / "xl.meta", *manifest_dir.glob("*/part.*")):
                    if path.is_file() and not path.is_symlink():
                        data = path.read_bytes()
                        for uid in candidate_ids:
                            if uid.encode("ascii") in data:
                                found.add(uid)
            referenced = sorted(found)
    return dict(disks=disks, artifacts=sorted(artifacts, key=lambda o: (o["disk"], o["artifact_id"])),
                referenced=referenced)


def validate_inventory(snapshot, *, expected_root=None):
    """Validate four-disk inventory structure and return (root, latest_version, complete_by_id, referenced_set)."""
    disks = snapshot["disks"]
    verify(isinstance(disks, list) and len(disks) == 4)
    first = disks[0]
    root = (first["bucket"], first["dataset"])
    verify(root[0] is not None and re.fullmatch(recovery.PATTERN, root[0]) and lance_evidence.UUID.fullmatch(root[1]))
    if expected_root is not None:
        verify(root == expected_root)
    for slot, entry in enumerate(disks):
        verify(entry["disk"] == slot and (entry["bucket"], entry["dataset"]) == root
               and entry["data_files"] == first["data_files"] and entry["versions"] == first["versions"])
    verify(first["data_files"] == sorted(set(first["data_files"]))
           and all(LANCE_FILE.fullmatch(name) for name in first["data_files"]))
    version_nums = []
    for entry in first["versions"]:
        commit, name = entry.split("/")
        verify(lance_evidence.UUID.fullmatch(commit) and MANIFEST_FILE.fullmatch(name))
        version_nums.append(int(name.split(".")[0]))
    verify(version_nums and len(set(version_nums)) == len(version_nums))

    seen = set()
    by_id = {}
    for item in snapshot["artifacts"]:
        slot = item["disk"]
        uid = item["artifact_id"]
        verify(type(slot) is int and slot in range(4) and (item["bucket"], item["dataset"]) == root
               and lance_evidence.UUID.fullmatch(uid) and (slot, uid) not in seen
               and item["magic"] == "RFSVINV1" and item["format_version"] == RFTS_VERSION
               and item["footer_valid"] is True and item["table_id"] == root[1]
               and lance_evidence.UUID.fullmatch(item["bucket_incarnation"])
               and item["field_name"] in FIELD_LANG and item["language"] == FIELD_LANG[item["field_name"]]
               and type(item["field_config_version"]) is int and item["field_config_version"] >= 1
               and type(item["fragment_id"]) is int and item["fragment_id"] >= 0
               and type(item["physical_rows"]) is int and item["physical_rows"] > 0
               and type(item["live_rows"]) is int and 0 <= item["live_rows"] <= item["physical_rows"]
               and type(item["num_docs"]) is int and 0 <= item["num_docs"] <= item["live_rows"]
               and type(item["total_tokens"]) is int and item["total_tokens"] >= 0
               and type(item["term_count"]) is int and item["term_count"] >= 0
               and type(item["size_bytes"]) is int and item["size_bytes"] > 64
               and type(item["xl_size"]) is int and item["xl_size"] >= item["size_bytes"]
               and HEX64.fullmatch(item["file_sha256"]) and HEX64.fullmatch(item["footer_sha256"])
               and HEX64.fullmatch(item["xl_sha256"]))
        deletion = item["deletion"]
        if deletion is not None:
            verify(isinstance(deletion, dict) and deletion["file_kind"] in ("arrow_array", "bitmap")
                   and type(deletion["read_version"]) is int and deletion["read_version"] > 0
                   and type(deletion["id"]) is int and deletion["id"] >= 0
                   and type(deletion["num_deleted_rows"]) is int
                   and 0 < deletion["num_deleted_rows"] <= item["physical_rows"])
        seen.add((slot, uid))
        by_id.setdefault(uid, []).append(item)

    complete = {}
    compare_keys = ("magic", "format_version", "bucket_incarnation", "table_id", "field_name", "language",
                    "field_config_version", "fragment_id", "physical_rows", "deletion", "live_rows",
                    "num_docs", "total_tokens", "term_count", "size_bytes", "file_sha256", "footer_sha256",
                    "footer_valid")
    for uid, replicas in by_id.items():
        if len(replicas) == 4:
            first_rep = replicas[0]
            verify(all(all(r[k] == first_rep[k] for k in compare_keys) for r in replicas[1:]))
            complete[uid] = {k: first_rep[k] for k in ("artifact_id", *compare_keys)}

    referenced = snapshot["referenced"]
    verify(isinstance(referenced, list) and referenced == sorted(set(referenced))
           and all(uid in complete for uid in referenced))
    return root, max(version_nums), complete, set(referenced)


def record_inventory(a, host, label, *, expected_root=None):
    snap = inventory(host) if host else a.data["checks"][label]["result"]
    root, latest, complete, referenced = validate_inventory(snap, expected_root=expected_root)
    save(a, label, snap)
    return root, latest, complete, referenced


def start(a, host, phase):
    write_flag, fleet_flag, maintenance = PHASE_CONFIG[phase]
    if host:
        settings = {
            "RUSTFS_S3VECTORS_INVERTED_INDEX_WRITE": write_flag,
            "RUSTFS_S3VECTORS_INVERTED_INDEX_FLEET_CONFIRMED": fleet_flag,
            "RUSTFS_S3VECTORS_MAINTENANCE_ENABLE": maintenance,
        }
        if maintenance == "on":
            settings.update(RUSTFS_SCANNER_CYCLE="2", RUSTFS_SCANNER_START_DELAY_SECS="0")
        host.start(phase, settings_override=settings)
        host.report["processes"][-1].update(
            inverted_write=write_flag, fleet_confirmed=fleet_flag, maintenance=maintenance)
    else:
        record = a.data["processes"][PHASES.index(phase)]
        verify(record["phase"] == phase
               and record["inverted_write"] == write_flag
               and record["fleet_confirmed"] == fleet_flag
               and record["maintenance"] == maintenance
               and record["request_start"] == len(a.data["requests"]) - len(a.trace.pending))


def verify_queries(a, target, label, rows, *, active_fields=None):
    """Run exact BM25 and hybrid RRF queries covering Latin stemmers, CJK, arrays, filters and 255/256-byte tokens."""
    enabled = set(FIELD_LANG) if active_fields is None else set(active_fields)
    probes = [
        ("raw-cafe", dict(topK=6, queryTexts=[dict(metadataKey="raw", text="CAFÉ")],
                          returnScores=True, returnMetadata=True)),
        ("raw-255", dict(topK=4, queryTexts=[dict(metadataKey="raw", text=TOKEN_255)],
                         returnScores=True, returnMetadata=True)),
        ("raw-256", dict(topK=4, queryTexts=[dict(metadataKey="raw", text=TOKEN_256)],
                         returnScores=True, returnMetadata=True)),
        ("en-stem", dict(topK=6, queryTexts=[dict(metadataKey="en_body", text="running fox")],
                         returnScores=True, returnMetadata=True)),
        ("en-filtered", dict(topK=6, queryTexts=[dict(metadataKey="en_body", text="running fox")],
                             filter={"group": {"$eq": "included"}},
                             returnScores=True, returnMetadata=True)),
        ("ja-cjk", dict(topK=6, queryTexts=[dict(metadataKey="ja_body", text="桜 山")],
                        returnScores=True, returnMetadata=True)),
        ("multi-field", dict(topK=6,
                             queryTexts=[dict(metadataKey="en_body", text="birch"),
                                         dict(metadataKey="ja_body", text="桜")],
                             filter={"group": {"$eq": "included"}},
                             returnScores=True, returnMetadata=True)),
        ("hybrid", dict(topK=5,
                        queryVector={"float32": [0.0, 0.0]},
                        queryTexts=[dict(metadataKey="en_body", text="running quartz"),
                                    dict(metadataKey="ja_body", text="桜")],
                        filter={"group": {"$eq": "included"}},
                        returnDistance=True, returnScores=True, returnMetadata=True)),
    ]
    if "de_body" in enabled:
        probes.append(("de-stem", dict(topK=6, queryTexts=[dict(metadataKey="de_body", text="Häuser Baum")],
                                       filter={"group": {"$eq": "included"}},
                                       returnScores=True, returnMetadata=True)))
    for name, params in probes:
        expected = reference(rows, params)
        if name == "raw-255":
            require([r["key"] for r in expected] == ["seed-1"], "255-byte token oracle mismatch")
        elif name == "raw-256":
            require(expected == [], "256-byte token must be excluded")
        reply = a.call(f"{label}-{name}", 0, "QueryVectors", target | params)
        check_reply(reply, expected, f"{label}-{name}")


def readback(a, target, label, rows):
    keys = sorted(rows)
    reply = a.call(label + "-get", 0, "GetVectors", dict(target, keys=keys, **READ))
    check_vectors("GetVectors", reply["vectors"], rows)
    listed = a.call(label + "-list", 0, "ListVectors", dict(target, maxResults=100, **READ))
    check_vectors("ListVectors", listed["vectors"], rows)


def wait_active(a, target, label, expected_fields):
    wanted = sorted([dict(f, status="ACTIVE") for f in expected_fields], key=lambda f: f["metadataKey"])
    for i in range(TEXT_BUILD_POLLS):
        info = a.call(f"{label}-poll-{i}", 0, "GetIndex", target)["index"]
        current = sorted(info["metadataConfiguration"].get("textSearchConfigurations", []),
                         key=lambda f: f["metadataKey"])
        if current == wanted:
            return
        require(all(f["status"] in ("BUILDING", "ACTIVE") for f in current)
                and [f["metadataKey"] for f in current] == [f["metadataKey"] for f in wanted],
                "Unexpected text configuration while waiting for ACTIVE", phase=label)
        if a.nodes is not None:
            time.sleep(0.5)
    require(False, "Text configuration did not reach ACTIVE", phase=label)


def tamper_artifact(host, root, artifact_id):
    """Flip one bit inside the inline RFSVINV1 body on all four disks while keeping XL2 metadata intact."""
    backup_dir = host.root / "rfts-backup"
    backup_dir.mkdir(exist_ok=True)
    disks = []
    for slot, disk in enumerate(host.disks):
        path = disk / root[0] / ".rustfs-table" / root[1] / "dataset" / "_indices" / artifact_id / "inverted.rfts" / "xl.meta"
        original = path.read_bytes()
        orig_sha = hashlib.sha256(original).hexdigest()
        inline = parse_xl2_inline(original)
        require(inline is not None, "Cannot tamper non-inline inverted artifact", disk=slot, artifact_id=artifact_id)
        payload_offset, payload = inline
        parse_rfts(payload)
        backup = backup_dir / f"disk{slot}-xl.meta"
        backup.write_bytes(original)
        # Flip one bit in the RFSVINV1 body (after 8-byte magic + 4-byte version/flags, before 32-byte footer).
        flip_offset = payload_offset + 12
        require(flip_offset < payload_offset + len(payload) - 32, "RFSVINV1 body too short to tamper")
        damaged = bytearray(original)
        before_byte = damaged[flip_offset]
        damaged[flip_offset] ^= 0x01
        after_byte = damaged[flip_offset]
        with path.open("wb") as stream:
            stream.write(damaged)
            stream.flush()
            os.fsync(stream.fileno())
        recheck = path.read_bytes()
        recheck_inline = parse_xl2_inline(recheck)
        require(recheck_inline is not None, "Tampering broke XL2 envelope")
        try:
            parse_rfts(recheck_inline[1])
        except ValueError:
            pass
        else:
            require(False, "Tampered RFSVINV1 artifact unexpectedly passed SHA-256 verification")
        disks.append(dict(disk=slot, offset=flip_offset, before_byte=before_byte, after_byte=after_byte,
                          original_sha256=orig_sha, tampered_sha256=hashlib.sha256(recheck).hexdigest()))
    return dict(artifact_id=artifact_id, disks=disks)


def restore_artifact(host, root, artifact_id, tamper_record):
    backup_dir = host.root / "rfts-backup"
    restored = []
    for slot, disk in enumerate(host.disks):
        path = disk / root[0] / ".rustfs-table" / root[1] / "dataset" / "_indices" / artifact_id / "inverted.rfts" / "xl.meta"
        backup = backup_dir / f"disk{slot}-xl.meta"
        original = backup.read_bytes()
        with path.open("wb") as stream:
            stream.write(original)
            stream.flush()
            os.fsync(stream.fileno())
        current = path.read_bytes()
        sha = hashlib.sha256(current).hexdigest()
        require(sha == tamper_record["disks"][slot]["original_sha256"], "Restored xl.meta digest mismatch", disk=slot)
        inline = parse_xl2_inline(current)
        require(inline is not None, "Restored xl.meta missing inline payload")
        parse_rfts(inline[1])
        restored.append(dict(disk=slot, restored_sha256=sha))
    return dict(artifact_id=artifact_id, disks=restored)


def fail_closed_query(a, label, params, phase_name):
    """Verify QueryVectors fails closed with HTTP 500 InternalServerException without falling back to scan."""
    if a.nodes is not None:
        from botocore.exceptions import ClientError

        history = a.data["requests"]
        start_len = len(history)
        try:
            reply = activity.invoke(a.nodes[0], "QueryVectors", params)
        except ClientError as exc:
            ev = response_evidence(exc.response)
            require(ev.get("http_status") == 500 and ev.get("error_code") == "InternalServerException",
                    "Corrupted .rfts query did not return HTTP 500 InternalServerException",
                    phase=label, **ev)
            require("vectors" not in exc.response, "Failed query disclosed vectors", phase=label)
        else:
            require(False, "Corrupted .rfts query silently succeeded instead of failing closed",
                    phase=label, response_keys=sorted(reply.keys()))
        require(len(history) == start_len + 1, "Unexpected SDK retries on fail-closed query", phase=label)
        event = history.pop()
    else:
        event = a.data["checks"][label]["result"]
        proc = a.data["processes"][PHASES.index(phase_name)]
        verify(isinstance(event, dict)
               and type(event.get("start_ns")) is int and type(event.get("end_ns")) is int
               and proc["ready_ns"] <= event["start_ns"] < event["end_ns"] <= proc["stop_requested_ns"]
               and a.trace.end <= event["start_ns"])
        a.trace.end = event["end_ns"]
    save(a, label, event)
    require(event.get("node") == a.endpoints[0]
            and event.get("operation") == "QueryVectors"
            and event.get("method") == "POST"
            and event.get("path") == "/QueryVectors"
            and event.get("body_sha256") == digest(**params)
            and event.get("http_status") == 500
            and event.get("error_code") == "InternalServerException"
            and event.get("retries") == 0
            and isinstance(event.get("request_id"), str) and bool(REQUEST_ID.fullmatch(event["request_id"]))
            and all(r["request_id"] != event["request_id"] for r in a.data["requests"]),
            "Invalid fail-closed query receipt", phase=label)
    return event


def _live_by_field(complete, referenced):
    by_field = {}
    for uid in referenced:
        art = complete[uid]
        by_field.setdefault(art["field_name"], []).append(art)
    return by_field


def exercise(a, host=None):
    target = dict(vectorBucketName=a.name, indexName=INDEX)
    meta_cfg = {"nonFilterableMetadataKeys": NON_FILTERABLE, "textSearchConfigurations": FIELDS}

    # Phase 1a: both inverted index flags OFF -> pure scan path, zero .rfts artifacts on all 4 disks.
    start(a, host, "flags-off")
    with a.fixture(0), a.fixture(0, INDEX, dimension=DIMENSION, metadataConfiguration=meta_cfg):
        info = a.call("initial-config", 0, "GetIndex", target)["index"]
        active = sorted(info["metadataConfiguration"]["textSearchConfigurations"], key=lambda f: f["metadataKey"])
        require(info["indexMode"] == "ENHANCED"
                and info["metadataConfiguration"].get("nonFilterableMetadataKeys") == NON_FILTERABLE
                and active == sorted([dict(f, status="ACTIVE") for f in FIELDS], key=lambda f: f["metadataKey"]),
                "Unexpected initial text configuration")

        a.call("seed-put", 0, "PutVectors", dict(target, vectors=SEED_BATCH))
        rows = {r["key"]: r for r in SEED_BATCH}
        readback(a, target, "flags-off", rows)
        root, _, complete, referenced = record_inventory(a, host, "inv-flags-off")
        require(not complete and not referenced, "No .rfts artifacts may exist when inverted flags are off")
        verify_queries(a, target, "scan-off", rows)

        # Phase 1b: only RUSTFS_S3VECTORS_INVERTED_INDEX_WRITE=true (fleet confirmation still false) -> still scan!
        start(a, host, "write-only")
        a.call("gate-put", 0, "PutVectors", dict(target, vectors=GATE_BATCH))
        rows.update({r["key"]: r for r in GATE_BATCH})
        readback(a, target, "write-only", rows)
        _, _, complete, referenced = record_inventory(a, host, "inv-write-only", expected_root=root)
        require(not complete and not referenced,
                "Inverted index must remain inactive without RUSTFS_S3VECTORS_INVERTED_INDEX_FLEET_CONFIRMED=true")
        verify_queries(a, target, "scan-gate", rows)

        # Phase 2: BOTH flags true -> newly written fragment gets .rfts artifacts while legacy fragments stay uncovered (partial path).
        start(a, host, "activated")
        a.call("activated-put", 0, "PutVectors", dict(target, vectors=ACTIVATED_BATCH))
        rows.update({r["key"]: r for r in ACTIVATED_BATCH})
        readback(a, target, "activated", rows)
        _, _, complete_act, ref_act = record_inventory(a, host, "inv-activated", expected_root=root)
        live_act = _live_by_field(complete_act, ref_act)
        require(set(live_act) == set(FIELD_LANG)
                and all(len(arts) == 1 for arts in live_act.values()),
                "Expected exactly one covered fragment per field after activation")
        covered_frags = {arts[0]["fragment_id"] for arts in live_act.values()}
        require(len(covered_frags) == 1, "All four fields must cover the same post-rollout fragment")
        frag_act = next(iter(covered_frags))
        require(frag_act >= 2 and all(arts[0]["deletion"] is None and arts[0]["live_rows"] == len(ACTIVATED_BATCH)
                                      for arts in live_act.values()),
                "Post-rollout .rfts fragment coverage metadata mismatch")
        # Verify partial-path queries spanning uncovered legacy fragments + covered post-rollout fragment.
        verify_queries(a, target, "partial", rows)

        # Phase 3a: Delete & overwrite rows in the covered fragment -> triggers deletion-vector .rfts rebuild + new fragment .rfts.
        a.call("delete-covered", 0, "DeleteVectors", dict(target, keys=["inv-del"]))
        del rows["inv-del"]
        a.call("overwrite-covered", 0, "PutVectors", dict(target, vectors=[UPDATED_INV_UPD]))
        rows[UPDATED_INV_UPD["key"]] = UPDATED_INV_UPD
        readback(a, target, "after-mutation", rows)
        _, _, complete_mut, ref_mut = record_inventory(a, host, "inv-after-mutation", expected_root=root)
        live_mut = _live_by_field(complete_mut, ref_mut)
        require(set(live_mut) == set(FIELD_LANG), "All four fields must remain covered after delete/overwrite")
        for field_name, arts in live_mut.items():
            old_art = live_act[field_name][0]
            rebuilt = [art for art in arts if art["fragment_id"] == frag_act]
            newer = [art for art in arts if art["fragment_id"] > frag_act]
            require(len(rebuilt) == 1 and len(newer) >= 1,
                    "Expected rebuilt covered fragment and new overwrite fragment", field=field_name)
            require(rebuilt[0]["artifact_id"] != old_art["artifact_id"]
                    and rebuilt[0]["deletion"] is not None
                    and rebuilt[0]["deletion"]["num_deleted_rows"] >= 2
                    and rebuilt[0]["live_rows"] == len(ACTIVATED_BATCH) - 2
                    and rebuilt[0]["field_config_version"] == old_art["field_config_version"],
                    "Covered fragment did not rebuild .rfts on deletion-vector update", field=field_name)
        verify_queries(a, target, "partial-mutated", rows)

        # Phase 3b: Enable maintenance compaction -> merges uncovered + covered fragments into full inverted coverage!
        start(a, host, "compact")
        compacted_inv = None
        for i in range(COMPACT_POLLS):
            snap = inventory(host) if host else a.data["checks"][f"compact-poll-{i}"]["result"]
            _, _, comp_all, comp_ref = validate_inventory(snap, expected_root=root)
            save(a, f"compact-poll-{i}", snap)
            by_field = _live_by_field(comp_all, comp_ref)
            if (set(by_field) == set(FIELD_LANG)
                    and all(len(arts) == 1 and arts[0]["deletion"] is None
                            and arts[0]["live_rows"] == len(rows)
                            and arts[0]["fragment_id"] > frag_act for arts in by_field.values())):
                compacted_inv = (comp_all, comp_ref, by_field)
                break
            if host:
                time.sleep(2)
        require(compacted_inv is not None, "Compaction did not produce full inverted coverage over live rows")
        _, _, live_compact = compacted_inv
        de_version_before = live_compact["de_body"][0]["field_config_version"]
        de_artifact_before = live_compact["de_body"][0]["artifact_id"]
        en_artifact_compact = live_compact["en_body"][0]["artifact_id"]
        verify_queries(a, target, "inverted-compacted", rows)
        readback(a, target, "compacted", rows)

        # Phase 3c: Remove and re-add de_body -> metadata preserved, removed field rejected (400),
        # re-added field advances field_config_version with a fresh .rfts artifact (no stale reuse).
        a.call("remove-de", 0, "UpdateMetadataConfiguration",
               dict(target, delete={"textSearchConfigurations": [{"metadataKey": "de_body"}]}))
        a.call("removed-de-query", 0, "QueryVectors",
               dict(target, topK=4, queryTexts=[dict(metadataKey="de_body", text="Häuser")]), 400)
        readback(a, target, "after-remove-de", rows)
        verify_queries(a, target, "without-de", rows, active_fields=("raw", "en_body", "ja_body"))
        _, _, comp_no_de, ref_no_de = record_inventory(a, host, "inv-without-de", expected_root=root)
        live_no_de = _live_by_field(comp_no_de, ref_no_de)
        require(set(live_no_de) == {"raw", "en_body", "ja_body"}
                and live_no_de["en_body"][0]["artifact_id"] == en_artifact_compact,
                "Removing de_body must retire de_body coverage while reusing untouched field artifacts")

        a.call("readd-de", 0, "UpdateMetadataConfiguration",
               dict(target, add={"textSearchConfigurations": [{"metadataKey": "de_body", "language": "de"}]}))
        wait_active(a, target, "readd-de", FIELDS)
        a.call("readd-put", 0, "PutVectors", dict(target, vectors=READD_BATCH))
        rows.update({r["key"]: r for r in READD_BATCH})
        readback(a, target, "after-readd-de", rows)
        _, _, comp_readd, ref_readd = record_inventory(a, host, "inv-after-readd-de", expected_root=root)
        live_readd = _live_by_field(comp_readd, ref_readd)
        require(set(live_readd) == set(FIELD_LANG), "All four fields must be covered after de_body re-add")
        de_after = live_readd["de_body"]
        require(all(art["field_config_version"] > de_version_before for art in de_after)
                and all(art["artifact_id"] != de_artifact_before for art in de_after),
                "Re-added text field must advance field_config_version without reusing stale artifacts")
        verify_queries(a, target, "inverted-readded", rows)

        # Phase 4: Stop server so background maintenance is quiescent, capture the frozen live
        # artifact inventory, tamper 1 bit inside the live referenced en_body .rfts payload on all 4 disks,
        # restart, and verify pure vector QueryVectors still works while text & hybrid QueryVectors fail closed!
        if host:
            host.stop()
        _, _, comp_frozen, ref_frozen = record_inventory(a, host, "inv-before-tamper", expected_root=root)
        live_frozen = _live_by_field(comp_frozen, ref_frozen)
        require("en_body" in live_frozen and live_frozen["en_body"], "Missing live en_body .rfts before tamper")
        en_live = sorted(live_frozen["en_body"], key=lambda art: (-art["live_rows"], art["fragment_id"]))
        tamper_target_id = en_live[0]["artifact_id"]
        require(en_live[0]["live_rows"] > 0, "Selected en_body .rfts target has zero live rows")

        if host:
            tamper_rec = tamper_artifact(host, root, tamper_target_id)
        else:
            tamper_rec = a.data["checks"]["tamper-artifact"]["result"]
        verify(isinstance(tamper_rec, dict) and tamper_rec["artifact_id"] == tamper_target_id
               and len(tamper_rec["disks"]) == 4
               and all(d["disk"] == i and type(d["offset"]) is int and d["offset"] > 0
                       and type(d["before_byte"]) is int and type(d["after_byte"]) is int
                       and d["after_byte"] == (d["before_byte"] ^ 0x01)
                       and HEX64.fullmatch(d["original_sha256"]) and HEX64.fullmatch(d["tampered_sha256"])
                       and d["original_sha256"] != d["tampered_sha256"]
                       for i, d in enumerate(tamper_rec["disks"])))
        save(a, "tamper-artifact", tamper_rec)

        start(a, host, "tampered")
        # Pure vector query (no queryTexts) and point reads must still work!
        readback(a, target, "tampered", rows)
        vec_params = dict(topK=5, queryVector={"float32": [0.0, 0.0]},
                          filter={"group": {"$eq": "included"}},
                          returnDistance=True, returnMetadata=True)
        vec_reply = a.call("tampered-vector-only", 0, "QueryVectors", target | vec_params)
        check_reply(vec_reply, reference(rows, vec_params), "tampered-vector-only")

        # Text-only and hybrid queries referencing the tampered en_body .rfts MUST fail closed (HTTP 500).
        text_params = dict(target, topK=5, queryTexts=[dict(metadataKey="en_body", text="running fox")],
                           returnScores=True, returnMetadata=True)
        fail_closed_query(a, "tampered-text-query", text_params, "tampered")
        hybrid_params = dict(target, topK=5, queryVector={"float32": [0.0, 0.0]},
                             queryTexts=[dict(metadataKey="en_body", text="running quartz")],
                             returnDistance=True, returnScores=True, returnMetadata=True)
        fail_closed_query(a, "tampered-hybrid-query", hybrid_params, "tampered")

        # Phase 5: Stop server, restore original .rfts bytes on all 4 disks, restart, verify recovery and clean teardown.
        if host:
            host.stop()
            restore_rec = restore_artifact(host, root, tamper_target_id, tamper_rec)
        else:
            restore_rec = a.data["checks"]["restore-artifact"]["result"]
        verify(isinstance(restore_rec, dict) and restore_rec["artifact_id"] == tamper_target_id
               and len(restore_rec["disks"]) == 4
               and all(d["disk"] == i and d["restored_sha256"] == tamper_rec["disks"][i]["original_sha256"]
                       for i, d in enumerate(restore_rec["disks"])))
        save(a, "restore-artifact", restore_rec)

        start(a, host, "restored")
        verify_queries(a, target, "restored", rows)
        readback(a, target, "restored", rows)
    if host:
        a.nodes[0].close()
        host.stop()


def complete(data):
    return recovery.windows(data, PHASES) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
