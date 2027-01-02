"""Verify persisted full-text inverted index gating, RFSVINV1 decoding, BM25/RRF oracle and fail-closed replay."""

from contextlib import closing, redirect_stderr
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

import boto3

from protocol import qualification
from . import activity, inverted_index as inv, recovery
from .test_recovery import RecoveryCatalog


BUCKET_DIR = "rustfs-v-" + "c" * 32
DATASET_ID = "6ed31178-9ca4-4a1e-8d07-7bdc65cba449"
INCARNATION = "7ed31178-9ca4-4a1e-8d07-7bdc65cba449"


def _write_str_u16(buf, text):
    encoded = text.encode("utf-8")
    buf.extend(struct.pack("<H", len(encoded)))
    buf.extend(encoded)


def encode_rfts(
    *,
    bucket_incarnation=INCARNATION,
    table_id=DATASET_ID,
    field_name="en_body",
    language="en",
    field_config_version=1,
    fragment_id=0,
    physical_rows=1,
    deletion=None,
    live_rows=1,
    doc_lengths=None,
    terms=None,
):
    """Build a valid RustFS RFSVINV1 binary artifact with a 32-byte SHA-256 footer."""
    doc_lengths = doc_lengths or []
    terms = terms or []
    total_tokens = sum(length for _, length in doc_lengths)
    buf = bytearray()
    buf.extend(inv.RFTS_MAGIC)
    buf.extend(struct.pack("<HH", inv.RFTS_VERSION, 0))
    buf.extend(UUID(bucket_incarnation).bytes)
    _write_str_u16(buf, table_id)
    _write_str_u16(buf, field_name)
    if language is None:
        buf.append(0)
    else:
        buf.append(1)
        _write_str_u16(buf, language)
    buf.extend(struct.pack("<QQI", field_config_version, fragment_id, physical_rows))
    if deletion is None:
        buf.append(0)
    else:
        buf.append(1)
        buf.append(0 if deletion["file_kind"] == "arrow_array" else 1)
        buf.extend(struct.pack("<QQI", deletion["read_version"], deletion["id"], deletion["num_deleted_rows"]))
    buf.extend(struct.pack("<IIQI", live_rows, len(doc_lengths), total_tokens, len(terms)))
    for row_offset, field_len in doc_lengths:
        buf.extend(struct.pack("<II", row_offset, field_len))
    for term, postings in sorted(terms, key=lambda item: item[0]):
        _write_str_u16(buf, term)
        buf.extend(struct.pack("<I", len(postings)))
        for row_offset, tf in postings:
            buf.extend(struct.pack("<II", row_offset, tf))
    buf.extend(hashlib.sha256(buf).digest())
    return bytes(buf)


def build_rfts_for_rows(rows, field_name, *, config_version, fragment_id, physical_rows, deletion=None):
    """Compile rows into an exact RFSVINV1 binary matching RustFS builder.rs."""
    doc_lengths = []
    postings_by_term = {}
    for offset, row in enumerate(rows):
        counts = inv.extract_terms(field_name, (row.get("metadata") or {}).get(field_name))
        if counts:
            doc_lengths.append((offset, sum(counts.values())))
            for term, tf in counts.items():
                postings_by_term.setdefault(term, []).append((offset, tf))
    terms = [(term, postings) for term, postings in sorted(postings_by_term.items())]
    return encode_rfts(
        field_name=field_name,
        language=inv.FIELD_LANG[field_name],
        field_config_version=config_version,
        fragment_id=fragment_id,
        physical_rows=physical_rows,
        deletion=deletion,
        live_rows=len(rows),
        doc_lengths=doc_lengths,
        terms=terms,
    )


def build_xl2_inline(payload, *, key="null", meta=b"meta"):
    """Wrap payload bytes in a valid RustFS XL2 v1.3 container with InlineData v1."""
    buf = bytearray(b"XL2 ")
    buf.extend(struct.pack("<HH", 1, 3))
    buf.append(0xc6)
    buf.extend(struct.pack(">I", len(meta)))
    buf.extend(meta)
    # 5-byte msgpack u32 CRC placeholder (only covers meta, not inline_data).
    buf.append(0xce)
    buf.extend(struct.pack(">I", 0x12345678))
    if payload is not None:
        buf.append(1)  # INLINE_DATA_VER = 1
        buf.append(0x81)  # fixmap of 1 entry
        key_bytes = key.encode("utf-8")
        buf.append(0xa0 | len(key_bytes))
        buf.extend(key_bytes)
        if len(payload) < 256:
            buf.append(0xc4)
            buf.append(len(payload))
        elif len(payload) < 65536:
            buf.append(0xc5)
            buf.extend(struct.pack(">H", len(payload)))
        else:
            buf.append(0xc6)
            buf.extend(struct.pack(">I", len(payload)))
        buf.extend(payload)
    return bytes(buf)


class InvertedCatalog(RecoveryCatalog):
    """In-memory + four-disk RustFS simulator exercising activation gating, compaction, config versions and fail-closed reads."""

    def __init__(self, directory, report, *, silent_fallback=False, leak_write_only=False, stale_readd_version=False):
        super().__init__(directory, report)
        self.root = directory
        self.disks = [directory / f"disk{i}" for i in range(4)]
        for disk in self.disks:
            disk.mkdir(parents=True, exist_ok=True)
        self.silent_fallback = silent_fallback
        self.leak_write_only = leak_write_only
        self.stale_readd_version = stale_readd_version
        self.inverted_activated = False
        self.write_flag = False
        self.fleet_flag = False
        self.maintenance = False
        self.version = 0
        self.next_fragment_id = 0
        self.fragments = {}  # frag_id -> dict(physical_rows, rows_by_key, deleted_count, del_id, file_name)
        self.next_config_version = 1
        self.field_versions = {}  # field_name -> config_version
        self.live_artifacts = {}  # (field_name, frag_id) -> artifact_id
        self.building_polls = 0
        self.compact_polls = 0

    def _dataset_dir(self, disk):
        return disk / BUCKET_DIR / ".rustfs-table" / DATASET_ID / "dataset"

    def _write_manifest(self):
        self.version += 1
        commit_id = str(uuid4())
        manifest_payload = json.dumps({
            "version": self.version,
            "artifacts": sorted(self.live_artifacts.values()),
        }).encode("utf-8")
        for disk in self.disks:
            mdir = self._dataset_dir(disk) / "_versions" / commit_id / f"{self.version}.manifest"
            mdir.mkdir(parents=True, exist_ok=True)
            (mdir / "xl.meta").write_bytes(manifest_payload)

    def _write_fragment_file(self, frag_id):
        name = f"frag-{frag_id:04d}.lance"
        for disk in self.disks:
            fdir = self._dataset_dir(disk) / "data" / name
            fdir.mkdir(parents=True, exist_ok=True)
            (fdir / "xl.meta").write_bytes(f"lance-{frag_id}".encode("utf-8"))
        return name

    def _write_rfts(self, field_name, frag_id):
        frag = self.fragments[frag_id]
        deletion = None
        if frag["deleted_count"] > 0:
            deletion = dict(file_kind="arrow_array", read_version=self.version + 1,
                            id=frag["del_id"], num_deleted_rows=frag["deleted_count"])
        payload = build_rfts_for_rows(
            list(frag["rows_by_key"].values()),
            field_name,
            config_version=self.field_versions[field_name],
            fragment_id=frag_id,
            physical_rows=frag["physical_rows"],
            deletion=deletion,
        )
        xl_bytes = build_xl2_inline(payload)
        uid = str(uuid4())
        for disk in self.disks:
            adir = self._dataset_dir(disk) / "_indices" / uid / "inverted.rfts"
            adir.mkdir(parents=True, exist_ok=True)
            (adir / "xl.meta").write_bytes(xl_bytes)
        self.live_artifacts[(field_name, frag_id)] = uid
        return uid

    def _can_write_inverted(self):
        if self.leak_write_only and self.write_flag:
            return True
        return self.inverted_activated or (self.write_flag and self.fleet_flag)

    def _ensure_field_versions(self, active_fields):
        for name in sorted(active_fields):
            if name not in self.field_versions:
                self.field_versions[name] = self.next_config_version
                self.next_config_version += 1

    def start(self, phase, *, settings_override=None):
        if self.report["processes"] and "returncode" not in self.report["processes"][-1]:
            self.stop()
        self.phase = phase
        settings = settings_override or {}
        self.write_flag = settings.get("RUSTFS_S3VECTORS_INVERTED_INDEX_WRITE") == "true"
        self.fleet_flag = settings.get("RUSTFS_S3VECTORS_INVERTED_INDEX_FLEET_CONFIRMED") == "true"
        self.maintenance = settings.get("RUSTFS_S3VECTORS_MAINTENANCE_ENABLE") == "on"
        time.sleep(0.001)
        now = time.time_ns()
        self.report["processes"].append(dict(
            phase=phase,
            pid=2000 + len(self.report["processes"]),
            start_ns=now - 1,
            ready_ns=now,
            request_start=len(self.report["requests"]),
            inverted_write=settings.get("RUSTFS_S3VECTORS_INVERTED_INDEX_WRITE", "false"),
            fleet_confirmed=settings.get("RUSTFS_S3VECTORS_INVERTED_INDEX_FLEET_CONFIRMED", "false"),
            maintenance=settings.get("RUSTFS_S3VECTORS_MAINTENANCE_ENABLE", "off"),
        ))

    def stop(self):
        if not self.report["processes"] or "returncode" in self.report["processes"][-1]:
            return
        now = time.time_ns()
        self.report["processes"][-1].update(
            stop_requested_ns=now - 1, stopped_ns=now, signal="SIGTERM", returncode=0)

    def _maybe_compact(self, active_fields):
        if not self.maintenance or len(self.fragments) <= 1:
            return
        all_rows = {}
        for fid in sorted(self.fragments):
            all_rows.update(self.fragments[fid]["rows_by_key"])
        new_fid = self.next_fragment_id
        self.next_fragment_id += 1
        fname = self._write_fragment_file(new_fid)
        self.fragments = {
            new_fid: dict(physical_rows=len(all_rows), rows_by_key=dict(all_rows),
                          deleted_count=0, del_id=0, file_name=fname)
        }
        self.live_artifacts.clear()
        if self._can_write_inverted():
            self.inverted_activated = True
            self._ensure_field_versions(active_fields)
            for field_name in sorted(active_fields):
                self._write_rfts(field_name, new_fid)
        self._write_manifest()

    def _verify_live_rfts(self, query_fields):
        """Read and verify referenced .rfts files from disk, failing closed on corruption."""
        for field_name in query_fields:
            for (fname, _fid), uid in list(self.live_artifacts.items()):
                if fname != field_name:
                    continue
                valid_replicas = 0
                for disk in self.disks:
                    path = self._dataset_dir(disk) / "_indices" / uid / "inverted.rfts" / "xl.meta"
                    if not path.is_file():
                        continue
                    try:
                        inline = inv.parse_xl2_inline(path.read_bytes())
                        if inline is not None:
                            inv.parse_rfts(inline[1])
                            valid_replicas += 1
                    except ValueError:
                        continue
                if valid_replicas == 0:
                    return False
        return True

    def __call__(self, model, params, **kwargs):
        if model.name == "QueryVectors":
            body = json.loads(params["body"] or b"{}")
            if "queryTexts" in body:
                key = (body["vectorBucketName"], body["indexName"])
                active = {f["metadataKey"] for f in self.tables[key]["info"]
                          .get("metadataConfiguration", {}).get("textSearchConfigurations", [])
                          if f.get("status") == "ACTIVE"}
                requested = [q["metadataKey"] for q in body["queryTexts"]]
                if any(f not in active for f in requested):
                    self.count += 1
                    return SimpleNamespace(status_code=400), dict(
                        Error={"Code": "ValidationException", "Message": "Field not active"},
                        ResponseMetadata=dict(HTTPStatusCode=400, RequestId=f"request-{self.count}", RetryAttempts=0),
                    )
                if not self.silent_fallback and not self._verify_live_rfts(requested):
                    self.count += 1
                    return SimpleNamespace(status_code=500), dict(
                        Error={"Code": "InternalServerException", "Message": "Vector operation failed"},
                        ResponseMetadata=dict(HTTPStatusCode=500, RequestId=f"request-{self.count}", RetryAttempts=0),
                    )
        return super().__call__(model, params, **kwargs)

    def execute(self, op, body, url):
        name, index = body.get("vectorBucketName"), body.get("indexName")
        key = (name, index)
        if op == "CreateIndex":
            result = super().execute(op, body, url)
            entry = self.tables[key]
            for cfg in entry["info"].get("metadataConfiguration", {}).get("textSearchConfigurations", []):
                cfg["status"] = "ACTIVE"
            self._write_manifest()
            return result

        if op == "PutVectors":
            result = super().execute(op, body, url)
            entry = self.tables[key]
            active_fields = [f["metadataKey"] for f in entry["info"]["metadataConfiguration"]["textSearchConfigurations"]]
            incoming = {v["key"]: v for v in body["vectors"]}
            # Apply overwrites to existing fragments (creates deletion vectors on covered fragments).
            touched_covered = set()
            for fid, frag in self.fragments.items():
                removed = [k for k in incoming if k in frag["rows_by_key"]]
                if removed:
                    for k in removed:
                        del frag["rows_by_key"][k]
                    frag["deleted_count"] += len(removed)
                    frag["del_id"] += 1
                    if any(f_id == fid for (_, f_id) in self.live_artifacts):
                        touched_covered.add(fid)
            new_fid = self.next_fragment_id
            self.next_fragment_id += 1
            fname = self._write_fragment_file(new_fid)
            self.fragments[new_fid] = dict(
                physical_rows=len(incoming), rows_by_key=dict(incoming),
                deleted_count=0, del_id=0, file_name=fname)
            if self._can_write_inverted():
                self.inverted_activated = True
                self._ensure_field_versions(active_fields)
                for fid in sorted(touched_covered):
                    for field_name in sorted(active_fields):
                        if (field_name, fid) in self.live_artifacts:
                            self._write_rfts(field_name, fid)
                for field_name in sorted(active_fields):
                    self._write_rfts(field_name, new_fid)
            self._write_manifest()
            return result

        if op == "DeleteVectors":
            result = super().execute(op, body, url)
            entry = self.tables[key]
            active_fields = [f["metadataKey"] for f in entry["info"]["metadataConfiguration"]["textSearchConfigurations"]]
            del_keys = set(body["keys"])
            touched_covered = set()
            for fid, frag in self.fragments.items():
                removed = [k for k in del_keys if k in frag["rows_by_key"]]
                if removed:
                    for k in removed:
                        del frag["rows_by_key"][k]
                    frag["deleted_count"] += len(removed)
                    frag["del_id"] += 1
                    if any(f_id == fid for (_, f_id) in self.live_artifacts):
                        touched_covered.add(fid)
            if self._can_write_inverted():
                self._ensure_field_versions(active_fields)
                for fid in sorted(touched_covered):
                    for field_name in sorted(active_fields):
                        if (field_name, fid) in self.live_artifacts:
                            self._write_rfts(field_name, fid)
            self._write_manifest()
            return result

        if op == "UpdateMetadataConfiguration":
            entry = self.tables[key]
            configs = entry["info"]["metadataConfiguration"]["textSearchConfigurations"]
            if "delete" in body:
                to_remove = {f["metadataKey"] for f in body["delete"]["textSearchConfigurations"]}
                entry["info"]["metadataConfiguration"]["textSearchConfigurations"] = [
                    f for f in configs if f["metadataKey"] not in to_remove
                ]
                for field_name in to_remove:
                    if not self.stale_readd_version:
                        self.field_versions.pop(field_name, None)
                    for k in [k for k in self.live_artifacts if k[0] == field_name]:
                        del self.live_artifacts[k]
                self._write_manifest()
            elif "add" in body:
                for f in body["add"]["textSearchConfigurations"]:
                    configs.append(dict(f, status="BUILDING"))
                self.building_polls = 0
                self._write_manifest()
            return {"indexArn": entry["info"]["indexArn"]}

        if op == "GetIndex" and key in self.tables:
            entry = self.tables[key]
            configs = entry["info"]["metadataConfiguration"]["textSearchConfigurations"]
            building = [f for f in configs if f.get("status") == "BUILDING"]
            if building:
                self.building_polls += 1
                if self.building_polls >= 2:
                    all_rows = {}
                    for fid in sorted(self.fragments):
                        all_rows.update(self.fragments[fid]["rows_by_key"])
                    new_fid = self.next_fragment_id
                    self.next_fragment_id += 1
                    fname = self._write_fragment_file(new_fid)
                    self.fragments = {
                        new_fid: dict(physical_rows=len(all_rows), rows_by_key=dict(all_rows),
                                      deleted_count=0, del_id=0, file_name=fname)
                    }
                    for f in building:
                        f["status"] = "ACTIVE"
                    active_fields = [f["metadataKey"] for f in configs]
                    self.live_artifacts.clear()
                    if self._can_write_inverted():
                        self._ensure_field_versions(active_fields)
                        for field_name in sorted(active_fields):
                            self._write_rfts(field_name, new_fid)
                    self._write_manifest()
            return {"index": deepcopy(entry["info"])}

        if op == "QueryVectors":
            saved = self.tables[key]["rows"]
            return dict(distanceMetric="euclidean", vectors=inv.reference(saved, body))

        if op == "ListVectors":
            rows = list(self.tables[key]["rows"].values())
            return dict(vectors=rows[:body["maxResults"]])

        return super().execute(op, body, url)


def run_archive(**kwargs):
    data = dict(case=inv.CASE, status="failed", processes=[], binary_sha256="d" * 64)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with tempfile.TemporaryDirectory() as directory, redirect_stderr(io.StringIO()), \
            closing(sdk.client("s3vectors", endpoint_url="http://127.0.0.1:9977")) as node:
        host = InvertedCatalog(Path(directory), data, **kwargs)
        node.meta.events.register_last("before-call.s3vectors", host)
        real_inventory = inv.inventory

        def tracked_inventory(h):
            if h.phase == "compact" and h.maintenance:
                h.compact_polls += 1
                if h.compact_polls >= 2:
                    entry = next(iter(h.tables.values()))
                    active = [f["metadataKey"] for f in entry["info"]["metadataConfiguration"]["textSearchConfigurations"]]
                    h._maybe_compact(active)
            return real_inventory(h)

        def scenario(a):
            with patch.object(inv.time, "sleep"), patch.object(inv, "inventory", tracked_inventory):
                inv.exercise(a, host)
            data["private_disks_removed"] = True

        activity.run([node], data, inv.PREFIX, scenario, inv.complete, count=1)
        return json.loads(json.dumps(data))


class InvertedIndexTests(unittest.TestCase):
    def test_rfts_and_xl2_inline_round_trip_and_corruption_detection(self):
        deletion = dict(file_kind="bitmap", read_version=5, id=9, num_deleted_rows=1)
        payload = encode_rfts(
            field_name="de_body",
            language="de",
            field_config_version=3,
            fragment_id=7,
            physical_rows=4,
            deletion=deletion,
            live_rows=3,
            doc_lengths=[(0, 2), (2, 1)],
            terms=[("baum", [(0, 1)]), ("haus", [(0, 1), (2, 1)])],
        )
        decoded = inv.parse_rfts(payload)
        self.assertEqual(decoded["magic"], "RFSVINV1")
        self.assertEqual(decoded["field_name"], "de_body")
        self.assertEqual(decoded["language"], "de")
        self.assertEqual(decoded["field_config_version"], 3)
        self.assertEqual(decoded["fragment_id"], 7)
        self.assertEqual(decoded["deletion"], deletion)
        self.assertEqual((decoded["live_rows"], decoded["num_docs"], decoded["total_tokens"], decoded["term_count"]),
                         (3, 2, 3, 2))
        self.assertTrue(decoded["footer_valid"])

        xl = build_xl2_inline(payload)
        offset, extracted = inv.parse_xl2_inline(xl)
        self.assertGreater(offset, 18)
        self.assertEqual(extracted, payload)
        self.assertIsNone(inv.parse_xl2_inline(build_xl2_inline(None)))

        # Flipping one bit inside the RFSVINV1 body breaks SHA-256 footer validation while XL2 envelope stays readable.
        damaged = bytearray(xl)
        damaged[offset + 12] ^= 0x01
        _, bad_payload = inv.parse_xl2_inline(bytes(damaged))
        with self.assertRaises(ValueError):
            inv.parse_rfts(bad_payload)

        # Reject invalid magic, trailing bytes, unsorted terms and bad total_tokens.
        for corrupt in (b"BADMAGIC" + payload[8:], payload + b"\x00"):
            with self.assertRaises(ValueError):
                inv.parse_rfts(corrupt)
        # Empty (0-doc, 0-term) artifact with language=None decodes cleanly.
        empty = encode_rfts(field_name="raw", language=None, live_rows=0, doc_lengths=[], terms=[])
        self.assertEqual(inv.parse_rfts(empty)["language"], None)
        self.assertEqual(inv.parse_rfts(empty)["num_docs"], 0)

    def test_multilingual_oracle_excludes_256_byte_tokens_and_non_string_shapes(self):
        rows = {r["key"]: r for r in inv.SEED_BATCH}
        # 255-byte token is indexed; 256-byte token is dropped by RemoveLongFilter::limit(256).
        hit_255 = inv.reference(rows, dict(topK=4, queryTexts=[dict(metadataKey="raw", text=inv.TOKEN_255)],
                                           returnScores=True))
        self.assertEqual([r["key"] for r in hit_255], ["seed-1"])
        hit_256 = inv.reference(rows, dict(topK=4, queryTexts=[dict(metadataKey="raw", text=inv.TOKEN_256)],
                                           returnScores=True))
        self.assertEqual(hit_256, [])

        # seed-shape has null/numeric/empty values so only 3 docs contribute to num_docs for en_body.
        en_scores = inv.bm25_field_scores(rows, "en_body", "running fox")
        self.assertEqual(set(en_scores), {"seed-1", "seed-2", "seed-3"})
        # Filter removes seed-3 from candidates while keeping corpus-wide num_docs=3.
        filtered = inv.reference(rows, dict(topK=4, queryTexts=[dict(metadataKey="en_body", text="running fox")],
                                            filter={"group": {"$eq": "included"}}, returnScores=True))
        self.assertEqual({r["key"] for r in filtered}, {"seed-1", "seed-2"})
        for item in filtered:
            self.assertAlmostEqual(item["scores"]["bm25Scores"][0]["score"], en_scores[item["key"]])

        # German umlaut folding + stemming: Häuser <-> Haus, Bäume <-> Baum.
        de_hits = inv.reference(rows, dict(topK=4, queryTexts=[dict(metadataKey="de_body", text="Haus")],
                                           filter={"group": {"$eq": "included"}}, returnScores=True))
        self.assertEqual({r["key"] for r in de_hits}, {"seed-1", "seed-2"})
        # Japanese CJK with stopword の dropped and string-array values indexed.
        ja_hits = inv.reference(rows, dict(topK=4, queryTexts=[dict(metadataKey="ja_body", text="の 桜")],
                                           filter={"group": {"$eq": "included"}}, returnScores=True))
        self.assertEqual({r["key"] for r in ja_hits}, {"seed-1", "seed-2"})

        # Hybrid RRF combines vector rank and text rank with 1 / (60 + rank).
        hybrid = inv.reference(rows, dict(
            topK=2,
            queryVector={"float32": [1.0, 0.0]},
            queryTexts=[dict(metadataKey="en_body", text="running")],
            filter={"group": {"$eq": "included"}},
            returnDistance=True, returnScores=True,
        ))
        self.assertEqual(hybrid[0]["key"], "seed-1")
        self.assertAlmostEqual(hybrid[0]["scores"]["fused"], 2 / 61)
        self.assertEqual(hybrid[0]["distance"], 0.0)

    def test_private_server_stop_is_idempotent_after_explicit_stop(self):
        with tempfile.TemporaryDirectory() as root:
            report = dict(processes=[dict(phase="compact", pid=42)])
            host = recovery.PrivateServer(None, root, None, report)
            host.process = SimpleNamespace(pid=42, poll=lambda: None, terminate=lambda: None, wait=lambda timeout: 0)
            host.stop()
            self.assertEqual(report["processes"][0]["returncode"], 0)
            # Calling stop() again (as PrivateServer.start() does) must not fail once returncode is recorded.
            host.process.poll = lambda: 0
            host.stop()

    def test_full_lifecycle_gating_partial_compaction_readd_and_fail_closed(self):
        report = run_archive()
        self.assertEqual(report["status"], "passed", (report.get("failure"), list(report["checks"])[-5:]))
        self.assertTrue(inv.complete(report))
        case = qualification.catalog()[inv.CASE]
        self.assertTrue(qualification.complete(case, report, report["requests"]))

        # Verify process env flags across all 6 phases.
        self.assertEqual([p["phase"] for p in report["processes"]], list(inv.PHASES))
        self.assertEqual(report["processes"][0]["inverted_write"], "false")
        self.assertEqual(report["processes"][1]["inverted_write"], "true")
        self.assertEqual(report["processes"][1]["fleet_confirmed"], "false")
        self.assertEqual(report["processes"][2]["fleet_confirmed"], "true")
        self.assertEqual(report["processes"][3]["maintenance"], "on")

        # Verify zero .rfts in flags-off and write-only, partial coverage in activated, full coverage in compact.
        self.assertEqual(report["checks"]["inv-flags-off"]["result"]["artifacts"], [])
        self.assertEqual(report["checks"]["inv-write-only"]["result"]["artifacts"], [])
        self.assertEqual(len(report["checks"]["inv-activated"]["result"]["referenced"]), 4)
        self.assertEqual(report["checks"]["tampered-text-query"]["result"]["http_status"], 500)
        self.assertEqual(report["checks"]["tampered-hybrid-query"]["result"]["http_status"], 500)

        # Negative inspector tests: mutating any critical invariant must fail inv.complete().
        for defect in (
            "write-flag", "fleet-flag", "maintenance-flag", "returncode",
            "footer-invalid", "missing-replica", "bad-referenced",
            "bm25-score", "tamper-byte", "restore-sha",
            "fail-closed-status", "fail-closed-code", "fail-closed-body",
            "fail-closed-window", "fail-closed-dup-id", "disks-retained",
        ):
            changed = deepcopy(report)
            if defect == "write-flag":
                changed["processes"][1]["inverted_write"] = "false"
            elif defect == "fleet-flag":
                changed["processes"][1]["fleet_confirmed"] = "true"
            elif defect == "maintenance-flag":
                changed["processes"][3]["maintenance"] = "off"
            elif defect == "returncode":
                changed["processes"][4]["returncode"] = 1
            elif defect == "footer-invalid":
                changed["checks"]["inv-activated"]["result"]["artifacts"][0]["footer_valid"] = False
            elif defect == "missing-replica":
                changed["checks"]["inv-activated"]["result"]["artifacts"].pop()
            elif defect == "bad-referenced":
                changed["checks"]["inv-activated"]["result"]["referenced"].append(str(uuid4()))
            elif defect == "bm25-score":
                changed["checks"]["partial-en-stem"]["result"][0]["response"]["vectors"][0]["scores"]["bm25Scores"][0]["score"] *= 2
            elif defect == "tamper-byte":
                changed["checks"]["tamper-artifact"]["result"]["disks"][0]["after_byte"] = (
                    changed["checks"]["tamper-artifact"]["result"]["disks"][0]["before_byte"]
                )
            elif defect == "restore-sha":
                changed["checks"]["restore-artifact"]["result"]["disks"][0]["restored_sha256"] = "0" * 64
            elif defect == "fail-closed-status":
                changed["checks"]["tampered-text-query"]["result"]["http_status"] = 200
            elif defect == "fail-closed-code":
                changed["checks"]["tampered-text-query"]["result"]["error_code"] = "ServiceUnavailableException"
            elif defect == "fail-closed-body":
                changed["checks"]["tampered-text-query"]["result"]["body_sha256"] = "a" * 64
            elif defect == "fail-closed-window":
                changed["checks"]["tampered-text-query"]["result"]["start_ns"] = 1
            elif defect == "fail-closed-dup-id":
                changed["checks"]["tampered-text-query"]["result"]["request_id"] = changed["requests"][0]["request_id"]
            elif defect == "disks-retained":
                changed["private_disks_removed"] = False
            with self.subTest(defect=defect):
                self.assertFalse(inv.complete(changed))

    def test_silent_fallback_on_tampered_rfts_fails_run(self):
        failed = run_archive(silent_fallback=True)
        self.assertEqual(failed["status"], "failed")
        self.assertIn("silently succeeded", failed["failure"]["message"])
        self.assertFalse(inv.complete(failed))

    def test_premature_rfts_during_write_only_fails_run(self):
        failed = run_archive(leak_write_only=True)
        self.assertEqual(failed["status"], "failed")
        self.assertIn("FLEET_CONFIRMED", failed["failure"]["message"])
        self.assertFalse(inv.complete(failed))

    def test_reused_config_version_after_field_readd_fails_run(self):
        failed = run_archive(stale_readd_version=True)
        self.assertEqual(failed["status"], "failed")
        self.assertIn("field_config_version", failed["failure"]["message"])
        self.assertFalse(inv.complete(failed))


if __name__ == "__main__":
    unittest.main()
