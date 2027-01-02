"""Offline unit tests for protocol, filter, metadata, tag, pagination and addressing boundaries."""

import base64
from copy import deepcopy
import hashlib
import hmac
import io
import json
import math
import re
from contextlib import redirect_stderr
import unittest

from .bounds import (
    FILTER_POSITIVE_CASES, FILTER_REJECTED_CASES, MAX_FILTER_CONSTRAINTS, MAX_FILTERABLE_METADATA_BYTES,
    MAX_FILTERABLE_STRING_BYTES, MAX_METADATA_KEYS, MAX_SEARCH_FIELDS, MAX_TAGS, MAX_TOTAL_METADATA_BYTES,
    NON_FINITE_FLOATS, check_control_and_pagination_bounds, check_filters, check_optional_metadata_rows,
    check_vector_metadata_bounds, combined_metadata, compact_json_size, sized_filterable_metadata, tamper_token,
)
from .qualification import bounds as run_bounds, temporary_index
from .smoke import VectorMismatch, vector
from .test_smoke import NotFoundException, ValidationException, client_with_index, ok

SUPPORTED_LANGUAGES = {"en", "fr", "es", "pt", "it", "de", "nl", "zh", "ja", "ko"}
TAG_PATTERN = re.compile(r"\A[0-9A-Za-z _.:/=+\-@]*\Z")


def _is_finite_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _is_primitive(value):
    return isinstance(value, (str, bool)) or _is_finite_number(value)


def _validate_and_parse_filter(filt, non_filterable):
    """Mirror RustFS crates/vector-lance/src/filter.rs validation and semantics."""
    constraints = 0

    def parse_node(node):
        nonlocal constraints
        if not isinstance(node, dict) or not node:
            raise ValidationException()
        if len(node) > MAX_FILTER_CONSTRAINTS:
            raise ValidationException()
        checks = []
        for field, value in node.items():
            if field in ("$and", "$or"):
                if not isinstance(value, list) or not value:
                    raise ValidationException()
                if len(value) > MAX_FILTER_CONSTRAINTS:
                    raise ValidationException()
                sub = [parse_node(item) for item in value]
                checks.append((field, sub))
                continue
            if field.startswith("$") or field in non_filterable:
                raise ValidationException()
            if isinstance(value, dict):
                if not value or len(value) > MAX_FILTER_CONSTRAINTS:
                    raise ValidationException()
                ops = [parse_op(op, operand) for op, operand in value.items()]
                checks.append(("$field", field, ops))
            else:
                checks.append(("$field", field, [parse_op("$eq", value)]))
        return ("$and", checks)

    def parse_op(op, operand):
        nonlocal constraints
        if op in ("$eq", "$ne"):
            if not _is_primitive(operand):
                raise ValidationException()
            constraints += 1
        elif op in ("$gt", "$gte", "$lt", "$lte"):
            if not _is_finite_number(operand):
                raise ValidationException()
            constraints += 1
        elif op in ("$in", "$nin"):
            if not isinstance(operand, list) or not operand or not all(_is_primitive(v) for v in operand):
                raise ValidationException()
            constraints += len(operand)
        elif op == "$exists":
            if type(operand) is not bool:
                raise ValidationException()
            constraints += 1
        elif op == "$startsWith":
            if not isinstance(operand, str):
                raise ValidationException()
            constraints += 1
        else:
            raise ValidationException()
        if constraints > MAX_FILTER_CONSTRAINTS:
            raise ValidationException()
        return (op, operand)

    return parse_node(filt)


def _scalar_eq(actual, expected):
    if type(actual) is bool or type(expected) is bool:
        return type(actual) is type(expected) and actual == expected
    if type(actual) in (int, float) and type(expected) in (int, float):
        return actual == expected
    return type(actual) is type(expected) and actual == expected


def _value_eq(actual, expected):
    if isinstance(actual, list):
        return any(_scalar_eq(item, expected) for item in actual)
    return _scalar_eq(actual, expected)


def _eval_filter(ast, metadata):
    kind = ast[0]
    if kind == "$and":
        return all(_eval_filter(item, metadata) for item in ast[1])
    if kind == "$or":
        return any(_eval_filter(item, metadata) for item in ast[1])
    _, field, ops = ast
    present = field in metadata
    actual = metadata.get(field)
    for op, expected in ops:
        if op == "$exists":
            if present != expected:
                return False
            continue
        if not present or actual is None:
            return False
        if op == "$eq" and not _value_eq(actual, expected):
            return False
        if op == "$ne" and _value_eq(actual, expected):
            return False
        if op == "$in" and not any(_value_eq(actual, item) for item in expected):
            return False
        if op == "$nin" and any(_value_eq(actual, item) for item in expected):
            return False
        if op in ("$gt", "$gte", "$lt", "$lte"):
            if not _is_finite_number(actual):
                return False
            ok_cmp = {
                "$gt": actual > expected,
                "$gte": actual >= expected,
                "$lt": actual < expected,
                "$lte": actual <= expected,
            }[op]
            if not ok_cmp:
                return False
        if op == "$startsWith":
            if not isinstance(actual, str) or not actual.startswith(expected):
                return False
    return True


def _validate_metadata(metadata, non_filterable):
    if not isinstance(metadata, dict) or len(metadata) > MAX_METADATA_KEYS:
        raise ValidationException()
    for key, value in metadata.items():
        if not isinstance(key, str) or not 1 <= len(key) <= 63:
            raise ValidationException()
        if key in non_filterable:
            continue
        if isinstance(value, list):
            for item in value:
                if not _is_primitive(item):
                    raise ValidationException()
                if isinstance(item, str) and len(item.encode("utf-8")) > MAX_FILTERABLE_STRING_BYTES:
                    raise ValidationException()
        else:
            if not _is_primitive(value):
                raise ValidationException()
            if isinstance(value, str) and len(value.encode("utf-8")) > MAX_FILTERABLE_STRING_BYTES:
                raise ValidationException()
    if compact_json_size(metadata) > MAX_TOTAL_METADATA_BYTES:
        raise ValidationException()
    filterable = {k: v for k, v in metadata.items() if k not in non_filterable}
    if compact_json_size(filterable) > MAX_FILTERABLE_METADATA_BYTES:
        raise ValidationException()


def _validate_vector_values(values, dimension, metric):
    if not isinstance(values, list) or len(values) != dimension:
        raise ValidationException()
    for value in values:
        if not _is_finite_number(value):
            raise ValidationException()
        try:
            import struct
            packed = struct.unpack("<f", struct.pack("<f", float(value)))[0]
            if not math.isfinite(packed):
                raise ValidationException()
        except OverflowError as exc:
            raise ValidationException() from exc
    if metric == "cosine" and all(float(v) == 0.0 for v in values):
        raise ValidationException()


def _make_signed_token(secret, claims):
    payload = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode().rstrip("=")
    tag = base64.urlsafe_b64encode(hmac.new(secret, payload.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return f"{payload}.{tag}"


def _verify_signed_token(secret, token):
    if not isinstance(token, str) or "." not in token:
        raise ValidationException()
    payload, tag = token.split(".", 1)
    expected = base64.urlsafe_b64encode(hmac.new(secret, payload.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    if not hmac.compare_digest(tag, expected):
        raise ValidationException()
    padded = payload + "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode()).decode())


def _make_resource_token(secret, body):
    raw = json.dumps(body, separators=(",", ":")).encode()
    mac = base64.urlsafe_b64encode(hmac.new(secret, raw, hashlib.sha256).digest()).decode().rstrip("=")
    cursor = body | {"mac": mac}
    return base64.urlsafe_b64encode(json.dumps(cursor, separators=(",", ":")).encode()).decode().rstrip("=")


def _verify_resource_token(secret, token):
    if not isinstance(token, str) or "." in token:
        raise ValidationException()
    try:
        padded = token + "=" * (-len(token) % 4)
        cursor = json.loads(base64.urlsafe_b64decode(padded.encode()).decode())
    except Exception as exc:
        raise ValidationException() from exc
    if not isinstance(cursor, dict) or not isinstance(cursor.get("mac"), str):
        raise ValidationException()
    body = {k: v for k, v in cursor.items() if k != "mac"}
    raw = json.dumps(body, separators=(",", ":")).encode()
    expected = base64.urlsafe_b64encode(hmac.new(secret, raw, hashlib.sha256).digest()).decode().rstrip("=")
    if not hmac.compare_digest(cursor["mac"], expected):
        raise ValidationException()
    return body


def bounds_client():
    """In-memory S3 Vectors client implementing RustFS filter, metadata, tag, pagination and ARN contracts."""
    client = client_with_index()
    client.meta.endpoint_url = "http://bounds-node:9000"
    region = client.meta.region_name
    secret = b"bounds-test-hmac-secret"
    indexes = {}
    rows = {}
    tags_by_arn = {}
    sessions = {}

    def parse_index_arn(arn):
        prefix = f"arn:aws:s3vectors:{region}::bucket/"
        if not isinstance(arn, str) or not arn.startswith(prefix):
            raise ValidationException()
        rest = arn.removeprefix(prefix)
        parts = rest.split("/")
        if len(parts) != 3 or parts[1] != "index" or not parts[0] or not parts[2]:
            raise ValidationException()
        return parts[0], parts[2]

    def resolve_index(params):
        bucket = params.get("vectorBucketName")
        name = params.get("indexName")
        arn = params.get("indexArn")
        if arn is not None:
            if bucket is not None or name is not None:
                raise ValidationException()
            bucket, name = parse_index_arn(arn)
        else:
            if bucket is None or name is None:
                raise ValidationException()
        if (bucket, name) not in indexes:
            raise NotFoundException()
        return (bucket, name), indexes[(bucket, name)]

    def resolve_bucket(params):
        bucket = params.get("vectorBucketName")
        arn = params.get("vectorBucketArn")
        if (bucket is None) == (arn is None):
            raise ValidationException()
        if arn is not None:
            prefix = f"arn:aws:s3vectors:{region}::bucket/"
            if not arn.startswith(prefix) or "/" in arn.removeprefix(prefix):
                raise ValidationException()
            bucket = arn.removeprefix(prefix)
        return bucket

    def create_index(**params):
        bucket = resolve_bucket(params)
        name = params["indexName"]
        if params.get("dataType") != "float32" or not 1 <= params.get("dimension", 0) <= 4096:
            raise ValidationException()
        arn = f"arn:aws:s3vectors:{region}::bucket/{bucket}/index/{name}"
        meta_cfg = deepcopy(params.get("metadataConfiguration") or {})
        non_filt = set(meta_cfg.get("nonFilterableMetadataKeys") or [])
        text_cfgs = [dict(item, status="ACTIVE") for item in meta_cfg.get("textSearchConfigurations") or []]
        if len(text_cfgs) > MAX_SEARCH_FIELDS:
            raise ValidationException()
        entry = {
            "vectorBucketName": bucket,
            "indexName": name,
            "indexArn": arn,
            "dataType": params["dataType"],
            "dimension": params["dimension"],
            "distanceMetric": params["distanceMetric"],
            "metadataConfiguration": {
                "nonFilterableMetadataKeys": sorted(non_filt),
                "textSearchConfigurations": text_cfgs,
            },
        }
        indexes[(bucket, name)] = entry
        rows[(bucket, name)] = {}
        tags_by_arn[arn] = dict(params.get("tags") or {})
        return ok(indexArn=arn)

    def get_index(**params):
        _, entry = resolve_index(params)
        return ok(index=deepcopy(entry))

    def delete_index(**params):
        key, entry = resolve_index(params)
        del indexes[key]
        del rows[key]
        tags_by_arn.pop(entry["indexArn"], None)
        return ok()

    def list_indexes(**params):
        bucket = resolve_bucket(params)
        prefix = params.get("prefix") or ""
        max_results = params.get("maxResults", 500)
        if not 1 <= max_results <= 500:
            raise ValidationException()
        after = ""
        if "nextToken" in params:
            cursor = _verify_resource_token(secret, params["nextToken"])
            if cursor.get("op") != "ListIndexes" or cursor.get("bucket") != bucket or cursor.get("prefix") != prefix:
                raise ValidationException()
            after = cursor["after"]
        matching = sorted(
            (name, entry) for (b, name), entry in indexes.items()
            if b == bucket and name.startswith(prefix) and name > after
        )
        page = matching[:max_results]
        result = ok(indexes=[
            {"vectorBucketName": bucket, "indexName": name, "indexArn": entry["indexArn"]}
            for name, entry in page
        ])
        if len(matching) > max_results:
            result["nextToken"] = _make_resource_token(secret, {
                "op": "ListIndexes", "bucket": bucket, "prefix": prefix, "after": page[-1][0],
            })
        return result

    def update_metadata_configuration(**params):
        _, entry = resolve_index(params)
        add = params.get("add")
        delete = params.get("delete")
        if (add is None) == (delete is None):
            raise ValidationException()
        current = {f["metadataKey"]: f for f in entry["metadataConfiguration"]["textSearchConfigurations"]}
        if add is not None:
            items = add.get("textSearchConfigurations")
            if not isinstance(items, list) or not 1 <= len(items) <= MAX_SEARCH_FIELDS:
                raise ValidationException()
            seen = set()
            for item in items:
                key = item.get("metadataKey")
                if not isinstance(key, str) or not 1 <= len(key) <= 63 or key in seen:
                    raise ValidationException()
                if "status" in item:
                    raise ValidationException()
                if "language" in item and item["language"] not in SUPPORTED_LANGUAGES:
                    raise ValidationException()
                if key in current:
                    raise ValidationException()
                seen.add(key)
            if len(current) + len(seen) > MAX_SEARCH_FIELDS:
                raise ValidationException()
            for item in items:
                current[item["metadataKey"]] = dict(item, status="ACTIVE")
        else:
            items = delete.get("textSearchConfigurations")
            if not isinstance(items, list) or not 1 <= len(items) <= MAX_SEARCH_FIELDS:
                raise ValidationException()
            seen = set()
            for item in items:
                key = item.get("metadataKey")
                if not isinstance(key, str) or key in seen or key not in current:
                    raise ValidationException()
                seen.add(key)
            for key in seen:
                del current[key]
        entry["metadataConfiguration"]["textSearchConfigurations"] = list(current.values())
        return ok(indexArn=entry["indexArn"])

    def list_tags(**params):
        arn = params["resourceArn"]
        if arn not in tags_by_arn:
            raise NotFoundException()
        return ok(tags=dict(tags_by_arn[arn]))

    def tag_resource(**params):
        arn = params["resourceArn"]
        tags = params["tags"]
        if not isinstance(tags, dict) or len(tags) > MAX_TAGS:
            raise ValidationException()
        for k, v in tags.items():
            if not isinstance(k, str) or not 1 <= len(k) <= 128 or not TAG_PATTERN.match(k):
                raise ValidationException()
            if not isinstance(v, str) or len(v) > 256 or not TAG_PATTERN.match(v):
                raise ValidationException()
        existing = tags_by_arn[arn]
        merged = existing | tags
        if len(merged) > MAX_TAGS:
            raise ValidationException()
        tags_by_arn[arn] = merged
        return ok()

    def put_vectors(**params):
        key, entry = resolve_index(params)
        batch = params["vectors"]
        if not 1 <= len(batch) <= 500:
            raise ValidationException()
        seen = set()
        non_filt = set(entry["metadataConfiguration"]["nonFilterableMetadataKeys"])
        validated = []
        for item in batch:
            row_key = item["key"]
            if row_key in seen:
                raise ValidationException()
            seen.add(row_key)
            _validate_vector_values(item["data"]["float32"], entry["dimension"], entry["distanceMetric"])
            if "metadata" in item:
                _validate_metadata(item["metadata"], non_filt)
            validated.append(deepcopy(item))
        for item in validated:
            rows[key][item["key"]] = item
        return ok()

    def get_vectors(**params):
        key, _ = resolve_index(params)
        keys = params["keys"]
        if not 1 <= len(keys) <= 100:
            raise ValidationException()
        result = []
        for k in keys:
            if k in rows[key]:
                stored = rows[key][k]
                out = {"key": k}
                if params.get("returnData"):
                    out["data"] = deepcopy(stored["data"])
                if params.get("returnMetadata") and "metadata" in stored:
                    out["metadata"] = deepcopy(stored["metadata"])
                result.append(out)
        return ok(vectors=result)

    def delete_vectors(**params):
        key, _ = resolve_index(params)
        keys = params["keys"]
        if not 1 <= len(keys) <= 500:
            raise ValidationException()
        for k in keys:
            rows[key].pop(k, None)
        return ok()

    def list_vectors(**params):
        key, _ = resolve_index(params)
        max_results = params.get("maxResults", 500)
        if not 1 <= max_results <= 1000:
            raise ValidationException()
        seg_count = params.get("segmentCount")
        seg_index = params.get("segmentIndex")
        if (seg_count is None) != (seg_index is None):
            raise ValidationException()
        if seg_count is not None and not (1 <= seg_count <= 16 and 0 <= seg_index < seg_count):
            raise ValidationException()
        binding = {"op": "ListVectors", "index": list(key), "seg": [seg_count, seg_index],
                   "data": bool(params.get("returnData")), "meta": bool(params.get("returnMetadata"))}
        if "nextToken" in params:
            claims = _verify_signed_token(secret, params["nextToken"])
            if claims.get("binding") != binding or claims["sid"] not in sessions:
                raise ValidationException()
            all_rows, pos = sessions[claims["sid"]], claims["pos"]
        else:
            all_rows = list(rows[key].values())
            if seg_count is not None:
                all_rows = all_rows[seg_index::seg_count]
            pos = 0
        chunk = all_rows[pos:pos + max_results]
        out = []
        for stored in chunk:
            item = {"key": stored["key"]}
            if params.get("returnData"):
                item["data"] = deepcopy(stored["data"])
            if params.get("returnMetadata") and "metadata" in stored:
                item["metadata"] = deepcopy(stored["metadata"])
            out.append(item)
        reply = ok(vectors=out)
        if pos + max_results < len(all_rows):
            sid = f"list-{len(sessions)}"
            sessions[sid] = deepcopy(all_rows)
            reply["nextToken"] = _make_signed_token(secret, {"sid": sid, "binding": binding, "pos": pos + max_results})
        return reply

    def query_vectors(**params):
        key, entry = resolve_index(params)
        top_k = params["topK"]
        if not 1 <= top_k <= 10000:
            raise ValidationException()
        qv = params["queryVector"]["float32"]
        _validate_vector_values(qv, entry["dimension"], entry["distanceMetric"])
        non_filt = set(entry["metadataConfiguration"]["nonFilterableMetadataKeys"])
        filt = params.get("filter")
        ast = _validate_and_parse_filter(filt, non_filt) if filt is not None else None
        binding = {"op": "QueryVectors", "index": list(key), "topK": top_k, "qv": qv, "filter": filt,
                   "dist": bool(params.get("returnDistance")), "meta": bool(params.get("returnMetadata"))}
        if "nextToken" in params:
            claims = _verify_signed_token(secret, params["nextToken"])
            if claims.get("binding") != binding or claims["sid"] not in sessions:
                raise ValidationException()
            ranked, pos = sessions[claims["sid"]], claims["pos"]
        else:
            ranked = []
            for stored in rows[key].values():
                if ast is not None and not _eval_filter(ast, stored.get("metadata") or {}):
                    continue
                vals = stored["data"]["float32"]
                if entry["distanceMetric"] == "cosine":
                    dot = sum(a * b for a, b in zip(qv, vals, strict=True))
                    dist = 1.0 - dot / (math.hypot(*qv) * math.hypot(*vals))
                else:
                    dist = math.dist(qv, vals)
                ranked.append((dist, stored["key"].encode("utf-8"), stored))
            ranked.sort(key=lambda item: (item[0], item[1]))
            ranked = ranked[:top_k]
            pos = 0
        page = ranked[pos:pos + 100]
        vectors = []
        for dist, _, stored in page:
            item = {"key": stored["key"]}
            if params.get("returnDistance"):
                item["distance"] = dist
            if params.get("returnMetadata") and "metadata" in stored:
                item["metadata"] = deepcopy(stored["metadata"])
            vectors.append(item)
        reply = ok(distanceMetric=entry["distanceMetric"], vectors=vectors)
        if pos + 100 < len(ranked):
            sid = f"query-{len(sessions)}"
            sessions[sid] = ranked
            reply["nextToken"] = _make_signed_token(secret, {"sid": sid, "binding": binding, "pos": pos + 100})
        return reply

    client.create_index.side_effect = create_index
    client.get_index.side_effect = get_index
    client.delete_index.side_effect = delete_index
    client.list_indexes.side_effect = list_indexes
    client.update_metadata_configuration.side_effect = update_metadata_configuration
    client.list_tags_for_resource.side_effect = list_tags
    client.tag_resource.side_effect = tag_resource
    client.put_vectors.side_effect = put_vectors
    client.get_vectors.side_effect = get_vectors
    client.delete_vectors.side_effect = delete_vectors
    client.list_vectors.side_effect = list_vectors
    client.query_vectors.side_effect = query_vectors
    return client


class BoundsHelperTests(unittest.TestCase):
    def test_metadata_size_builders_hit_exact_compact_json_boundaries(self):
        for size in (MAX_FILTERABLE_METADATA_BYTES, MAX_FILTERABLE_METADATA_BYTES + 1):
            meta = sized_filterable_metadata(size)
            self.assertEqual(compact_json_size(meta), size)
            self.assertLessEqual(len(meta), MAX_METADATA_KEYS)
            self.assertTrue(all(len(v) <= MAX_FILTERABLE_STRING_BYTES for v in meta.values()))
        for total in (MAX_TOTAL_METADATA_BYTES, MAX_TOTAL_METADATA_BYTES + 1):
            meta = combined_metadata(total)
            self.assertEqual(compact_json_size(meta), total)
            filterable = {k: v for k, v in meta.items() if k != "private"}
            self.assertEqual(compact_json_size(filterable), MAX_FILTERABLE_METADATA_BYTES)

    def test_tamper_token_mutates_mac_for_session_cursor_and_plain_tokens(self):
        secret = b"test-key"
        session = _make_signed_token(secret, {"sid": "s1", "pos": 100})
        tampered_session = tamper_token(session)
        self.assertEqual(tampered_session.split(".")[0], session.split(".")[0])
        self.assertNotEqual(tampered_session, session)
        with self.assertRaises(ValidationException):
            _verify_signed_token(secret, tampered_session)

        cursor = _make_resource_token(secret, {"op": "ListIndexes", "after": "a"})
        tampered_cursor = tamper_token(cursor)
        self.assertNotEqual(tampered_cursor, cursor)
        with self.assertRaises(ValidationException):
            _verify_resource_token(secret, tampered_cursor)

        self.assertNotEqual(tamper_token("opaque-token"), "opaque-token")

    def test_optional_metadata_check_distinguishes_empty_dict_from_omitted(self):
        empty = {"key": "empty", "data": {"float32": [1.0]}, "metadata": {}}
        omitted = {"key": "omitted", "data": {"float32": [2.0]}}
        expected = {"empty": empty, "omitted": omitted}
        check_optional_metadata_rows("GetVectors", [empty, omitted], expected)
        for bad in (
            [{"key": "empty", "data": {"float32": [1.0]}}, omitted],
            [empty, {"key": "omitted", "data": {"float32": [2.0]}, "metadata": {}}],
            [empty, {"key": "omitted", "data": {"float32": [2.0]}, "metadata": None}],
        ):
            with self.assertRaises(VectorMismatch):
                check_optional_metadata_rows("GetVectors", bad, expected)

    def test_full_bounds_case_passes_against_contract_client(self):
        client = bounds_client()
        report = {}
        with redirect_stderr(io.StringIO()):
            run_bounds([client], "bucket", report, None)
        self.assertEqual(report["filters"]["positive"], {k: list(v) for k, _, v in FILTER_POSITIVE_CASES})
        self.assertEqual(report["filters"]["rejected"], {k: 400 for k, _ in FILTER_REJECTED_CASES})
        self.assertEqual(report["vector_metadata_bounds"]["cosine"]["non_finite_put"],
                         {k: 400 for k, _ in NON_FINITE_FLOATS})
        self.assertEqual(report["vector_metadata_bounds"]["metadata"]["empty_vs_omitted"],
                         {"get_count": 2, "list_count": 10, "list_pages": 1})
        self.assertEqual(report["control_pagination_bounds"]["metadata_config"]["preserved_count"], MAX_SEARCH_FIELDS)
        self.assertEqual(report["control_pagination_bounds"]["pagination"]["list_indexes_changed_max_results"], 200)
        self.assertEqual(report["control_pagination_bounds"]["pagination"]["genuine_query_resumed"], 200)
        self.assertTrue(all(r["cleanup"] == "passed" for r in report["resources"]))

    def test_filter_checks_catch_wrong_matches_and_accepted_invalid_filters(self):
        for defect in ("i64_loss", "bool_as_int", "array_gt", "accept_101", "accept_non_filterable", "accept_empty"):
            with self.subTest(defect=defect), redirect_stderr(io.StringIO()):
                client = bounds_client()
                original = client.query_vectors.side_effect

                def broken_query(**params):
                    filt = params.get("filter")
                    if defect == "i64_loss" and filt == {"val": 9007199254740993}:
                        return original(**(params | {"filter": {"val": {"$in": [9007199254740992, 9007199254740993]}}}))
                    if defect == "bool_as_int" and filt == {"val": 1}:
                        return original(**(params | {"filter": {"$or": [{"val": 1}, {"val": True}]}}))
                    if defect == "array_gt" and filt == {"scores": {"$gt": 5}}:
                        return original(**(params | {"filter": {"genre": "documentary"}}))
                    if defect == "accept_101" and filt == {"rating": {"$in": list(range(MAX_FILTER_CONSTRAINTS + 1))}}:
                        return ok(distanceMetric="euclidean", vectors=[])
                    if defect == "accept_non_filterable" and filt == {"private": {"$eq": "secret-arr"}}:
                        return ok(distanceMetric="euclidean", vectors=[])
                    if defect == "accept_empty" and filt == {}:
                        return ok(distanceMetric="euclidean", vectors=[])
                    return original(**params)

                client.query_vectors.side_effect = broken_query
                report = {}
                with self.assertRaises(VectorMismatch):
                    check_filters(client, "bucket", report, temporary_index)
                self.assertEqual(report["resources"][0]["cleanup"], "passed")

    def test_vector_and_metadata_bounds_catch_atomicity_nonfinite_and_empty_omitted_defects(self):
        for defect in (
            "accept_cosine_zero_put", "accept_cosine_zero_query", "accept_nan_put", "accept_inf_query",
            "partial_duplicate_batch", "accept_51_keys", "accept_2049_str", "accept_40961_filt",
            "accept_102401_total", "accept_filterable_null", "synthesize_omitted_metadata", "drop_empty_metadata",
        ):
            with self.subTest(defect=defect), redirect_stderr(io.StringIO()):
                client = bounds_client()
                put = client.put_vectors.side_effect
                get = client.get_vectors.side_effect
                query = client.query_vectors.side_effect

                def broken_put(**params):
                    rows = params["vectors"]
                    keys = [r["key"] for r in rows]
                    if defect == "accept_cosine_zero_put" and keys == ["zero"] and rows[0]["metadata"] == {"group": "zero"}:
                        if client.create_index.call_count == 1:
                            return ok()
                    if defect == "accept_nan_put" and keys == ["bad-nan"]:
                        return ok()
                    if defect == "partial_duplicate_batch" and len(keys) == 3 and keys[1] == keys[2] == "dup":
                        put(**(params | {"vectors": [rows[0]]}))
                        raise ValidationException()
                    if defect == "accept_51_keys" and keys == ["meta-51"]:
                        return ok()
                    if defect == "accept_2049_str" and keys == ["meta-str-2049"]:
                        return ok()
                    if defect == "accept_40961_filt" and keys == ["meta-filt-40961"]:
                        return ok()
                    if defect == "accept_102401_total" and keys == ["meta-total-102401"]:
                        return ok()
                    if defect == "accept_filterable_null" and keys == ["bad-filterable_null"]:
                        return ok()
                    return put(**params)

                def broken_query(**params):
                    vals = params["queryVector"]["float32"]
                    if defect == "accept_cosine_zero_query" and vals == [0.0, 0.0] and client.create_index.call_count == 1:
                        return ok(distanceMetric="cosine", vectors=[])
                    if defect == "accept_inf_query" and vals[0] == float("inf"):
                        return ok(distanceMetric="cosine", vectors=[])
                    return query(**params)

                def broken_get(**params):
                    reply = get(**params)
                    for row in reply["vectors"]:
                        if defect == "synthesize_omitted_metadata" and row["key"] == "meta-omitted":
                            row["metadata"] = {}
                        if defect == "drop_empty_metadata" and row["key"] == "meta-empty":
                            row.pop("metadata", None)
                    return reply

                client.put_vectors.side_effect = broken_put
                client.query_vectors.side_effect = broken_query
                client.get_vectors.side_effect = broken_get
                report = {}
                with self.assertRaises(VectorMismatch):
                    check_vector_metadata_bounds(client, "bucket", report, temporary_index)
                self.assertTrue(all(r["cleanup"] == "passed" for r in report["resources"]))

    def test_control_and_pagination_bounds_catch_validation_and_token_defects(self):
        for defect in (
            "accept_bucket_conflict", "accept_cross_region_arn", "accept_empty_add",
            "accept_client_status", "accept_bad_lang", "accept_51_tags", "accept_long_tag_key",
            "accept_tampered_query_token", "accept_cross_op_token", "accept_filter_drift",
            "accept_bad_segment", "reject_changed_max_results", "short_changed_max_results",
        ):
            with self.subTest(defect=defect), redirect_stderr(io.StringIO()):
                client = bounds_client()
                list_idx = client.list_indexes.side_effect
                get_idx = client.get_index.side_effect
                update_cfg = client.update_metadata_configuration.side_effect
                tag_res = client.tag_resource.side_effect
                query = client.query_vectors.side_effect
                list_vec = client.list_vectors.side_effect

                def broken_list_indexes(**params):
                    if defect == "accept_bucket_conflict" and "vectorBucketArn" in params:
                        return ok(indexes=[])
                    if defect == "reject_changed_max_results" and params.get("maxResults") == 2 and "nextToken" in params:
                        raise ValidationException()
                    if defect == "short_changed_max_results" and params.get("maxResults") == 2 and "nextToken" in params:
                        reply = list_idx(**params)
                        reply["indexes"] = reply["indexes"][:1]
                        return reply
                    return list_idx(**params)

                def broken_get_index(**params):
                    if defect == "accept_cross_region_arn" and "us-west-2" in (params.get("indexArn") or ""):
                        return ok(index={})
                    return get_idx(**params)

                def broken_update(**params):
                    if defect == "accept_empty_add" and params.get("add") == {"textSearchConfigurations": []}:
                        return ok()
                    if defect == "accept_client_status" and params.get("add", {}).get("textSearchConfigurations") == [
                        {"metadataKey": "extra", "status": "ACTIVE"}
                    ]:
                        return ok()
                    if defect == "accept_bad_lang" and params.get("add", {}).get("textSearchConfigurations") == [
                        {"metadataKey": "extra", "language": "xx"}
                    ]:
                        return ok()
                    return update_cfg(**params)

                def broken_tag(**params):
                    if defect == "accept_51_tags" and len(params["tags"]) == MAX_TAGS + 1:
                        return ok()
                    if defect == "accept_long_tag_key" and any(len(k) == 129 for k in params["tags"]):
                        return ok()
                    return tag_res(**params)

                def broken_query(**params):
                    if defect == "accept_tampered_query_token" and "nextToken" in params:
                        return ok(distanceMetric="euclidean", vectors=[])
                    if defect == "accept_cross_op_token" and "nextToken" in params and "." in params["nextToken"]:
                        try:
                            return query(**params)
                        except ValidationException:
                            if client.query_vectors.call_count == 4:
                                return ok(distanceMetric="euclidean", vectors=[])
                            raise
                    if defect == "accept_filter_drift" and params.get("filter") == {"group": {"$eq": "other"}}:
                        return ok(distanceMetric="euclidean", vectors=[])
                    return query(**params)

                def broken_list_vectors(**params):
                    if defect == "accept_bad_segment" and params.get("segmentCount") == 2 and params.get("segmentIndex") == 2:
                        return ok(vectors=[])
                    return list_vec(**params)

                client.list_indexes.side_effect = broken_list_indexes
                client.get_index.side_effect = broken_get_index
                client.update_metadata_configuration.side_effect = broken_update
                client.tag_resource.side_effect = broken_tag
                client.query_vectors.side_effect = broken_query
                client.list_vectors.side_effect = broken_list_vectors
                report = {}
                expected_exc = ValidationException if defect == "reject_changed_max_results" else VectorMismatch
                with self.assertRaises(expected_exc):
                    check_control_and_pagination_bounds(client, "bucket", report, temporary_index)
                self.assertTrue(all(r["cleanup"] == "passed" for r in report["resources"]))
