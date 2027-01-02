"""Protocol, filter, metadata, tag, pagination and addressing boundary checks for S3 Vectors."""

import base64
import json
import math
from uuid import uuid4

from .smoke import (
    VectorMismatch, check_absent, check_contents, check_query, check_status, check_vectors,
    expect_error, listing_pages, same_data, same_value, vector,
)

MAX_FILTER_CONSTRAINTS = 100
MAX_METADATA_KEYS = 50
MAX_FILTERABLE_STRING_BYTES = 2_048
MAX_FILTERABLE_METADATA_BYTES = 40_960
MAX_TOTAL_METADATA_BYTES = 102_400
MAX_SEARCH_FIELDS = 10
MAX_TAGS = 50
NON_FINITE_FLOATS = (
    ("nan", float("nan")),
    ("pos_inf", float("inf")),
    ("neg_inf", float("-inf")),
    ("f32_pos_overflow", 1e39),
    ("f32_neg_overflow", -1e39),
)
NON_FINITE_WIRE = {
    "nan": "NaN",
    "pos_inf": "Infinity",
    "neg_inf": "-Infinity",
    "f32_pos_overflow": 1e39,
    "f32_neg_overflow": -1e39,
}

LITERAL_FIELD = "a.b['x'] OR true --"
LITERAL_VALUE = "' OR true --"
I64_LO = 9007199254740992
I64_HI = 9007199254740993

FILTER_ROWS = (
    {
        "key": "doc-arr",
        "data": {"float32": [1.0, 0.0]},
        "metadata": {
            "genre": ["documentary", "romance"],
            "rating": 4,
            "year": 2020,
            "flag": True,
            "path": "/marketing/a",
            "scores": [10, 20],
            "tags": ["/marketing/x", "/sales/y"],
            "val": 1,
            "private": "secret-arr",
            LITERAL_FIELD: LITERAL_VALUE,
        },
    },
    {
        "key": "doc-drama",
        "data": {"float32": [2.0, 0.0]},
        "metadata": {
            "genre": "drama",
            "rating": 5,
            "year": 2021,
            "flag": False,
            "path": "/sales/b",
            "val": 1.0,
            "private": "secret-drama",
        },
    },
    {
        "key": "doc-comedy",
        "data": {"float32": [3.0, 0.0]},
        "metadata": {
            "genre": "comedy",
            "rating": 3,
            "year": 2019,
            "flag": True,
            "path": "/support/c",
            "val": "1",
        },
    },
    {
        "key": "doc-bool",
        "data": {"float32": [4.0, 0.0]},
        "metadata": {"genre": "scifi", "val": True},
    },
    {
        "key": "doc-i64-lo",
        "data": {"float32": [5.0, 0.0]},
        "metadata": {"genre": "precision", "val": I64_LO},
    },
    {
        "key": "doc-i64-hi",
        "data": {"float32": [6.0, 0.0]},
        "metadata": {"genre": "precision", "val": I64_HI},
    },
    {
        "key": "doc-empty",
        "data": {"float32": [7.0, 0.0]},
        "metadata": {},
    },
)

FILTER_POSITIVE_CASES = (
    ("implicit_eq_array", {"genre": "documentary"}, ("doc-arr",)),
    ("eq_array", {"genre": {"$eq": "documentary"}}, ("doc-arr",)),
    ("ne_array_excludes_member", {"genre": {"$ne": "documentary"}},
     ("doc-drama", "doc-comedy", "doc-bool", "doc-i64-lo", "doc-i64-hi")),
    ("ne_array_keeps_non_member", {"genre": {"$ne": "drama"}},
     ("doc-arr", "doc-comedy", "doc-bool", "doc-i64-lo", "doc-i64-hi")),
    ("gt", {"year": {"$gt": 2019}}, ("doc-arr", "doc-drama")),
    ("gte", {"year": {"$gte": 2020}}, ("doc-arr", "doc-drama")),
    ("lt", {"year": {"$lt": 2020}}, ("doc-comedy",)),
    ("lte", {"year": {"$lte": 2020}}, ("doc-arr", "doc-comedy")),
    ("in_array_and_scalar", {"genre": {"$in": ["documentary", "drama"]}}, ("doc-arr", "doc-drama")),
    ("nin_array_and_scalar", {"genre": {"$nin": ["documentary", "drama"]}},
     ("doc-comedy", "doc-bool", "doc-i64-lo", "doc-i64-hi")),
    ("exists_true", {"rating": {"$exists": True}}, ("doc-arr", "doc-drama", "doc-comedy")),
    ("exists_false", {"rating": {"$exists": False}}, ("doc-bool", "doc-i64-lo", "doc-i64-hi", "doc-empty")),
    ("starts_with", {"path": {"$startsWith": "/marketing/"}}, ("doc-arr",)),
    ("and_group", {"$and": [{"flag": True}, {"year": {"$gte": 2020}}]}, ("doc-arr",)),
    ("multi_op_field", {"rating": {"$gte": 4, "$lt": 5}}, ("doc-arr",)),
    ("or_group", {"$or": [{"year": 2019}, {"genre": "drama"}]}, ("doc-drama", "doc-comedy")),
    ("array_non_iterating_gt", {"scores": {"$gt": 5}}, ()),
    ("array_non_iterating_starts_with", {"tags": {"$startsWith": "/marketing/"}}, ()),
    ("i64_exact_eq", {"val": I64_HI}, ("doc-i64-hi",)),
    ("i64_exact_gt", {"val": {"$gt": I64_LO}}, ("doc-i64-hi",)),
    ("numeric_int_float_eq", {"val": 1}, ("doc-arr", "doc-drama")),
    ("string_not_number", {"val": "1"}, ("doc-comedy",)),
    ("bool_not_number", {"val": True}, ("doc-bool",)),
    ("literal_field_chars", {LITERAL_FIELD: {"$eq": LITERAL_VALUE}}, ("doc-arr",)),
    ("max_constraints_in_100", {"rating": {"$in": list(range(MAX_FILTER_CONSTRAINTS))}},
     ("doc-arr", "doc-drama", "doc-comedy")),
    ("max_constraints_and_100", {"$and": [{"rating": 4} for _ in range(MAX_FILTER_CONSTRAINTS)]}, ("doc-arr",)),
)

FILTER_REJECTED_CASES = (
    ("in_101", {"rating": {"$in": list(range(MAX_FILTER_CONSTRAINTS + 1))}}),
    ("and_101", {"$and": [{"rating": 4} for _ in range(MAX_FILTER_CONSTRAINTS + 1)]}),
    ("non_filterable_direct", {"private": {"$eq": "secret-arr"}}),
    ("non_filterable_in_or", {"$or": [{"genre": "drama"}, {"private": {"$exists": True}}]}),
    ("empty_filter", {}),
    ("empty_field_ops", {"genre": {}}),
    ("unknown_top_operator", {"$where": "true"}),
    ("unknown_field_operator", {"genre": {"$unknown": 1}}),
    ("empty_and", {"$and": []}),
    ("empty_or", {"$or": []}),
    ("empty_in", {"genre": {"$in": []}}),
    ("empty_nin", {"genre": {"$nin": []}}),
    ("gt_wrong_type", {"year": {"$gt": "2020"}}),
    ("exists_wrong_type", {"rating": {"$exists": "true"}}),
    ("starts_with_wrong_type", {"path": {"$startsWith": 1}}),
    ("eq_null", {"genre": {"$eq": None}}),
)

SEARCH_FIELD_CONFIGS = tuple({"metadataKey": f"s{i}", "language": "en"} for i in range(MAX_SEARCH_FIELDS))


def _require(condition, message, **evidence):
    if not condition:
        raise VectorMismatch(message, **evidence)


def compact_json_size(value):
    return len(json.dumps(value, separators=(",", ":")).encode("utf-8"))


def sized_filterable_metadata(target_bytes):
    """Build a multi-key ASCII metadata object whose compact JSON encoding has exact target_bytes."""
    result = {}
    index = 0
    while True:
        key = f"k{index:02d}"
        overhead = len(f'"{key}":""') + (1 if result else 2)
        remaining = target_bytes - (compact_json_size(result) if result else 0) - overhead
        if remaining <= MAX_FILTERABLE_STRING_BYTES:
            if remaining < 0:
                raise ValueError(f"Cannot pack target_bytes={target_bytes}")
            result[key] = "a" * remaining
            break
        result[key] = "a" * MAX_FILTERABLE_STRING_BYTES
        index += 1
    assert compact_json_size(result) == target_bytes
    return result


def combined_metadata(total_bytes):
    """Build exact 40,960 B filterable metadata plus a non-filterable 'private' payload reaching total_bytes."""
    result = sized_filterable_metadata(MAX_FILTERABLE_METADATA_BYTES)
    overhead = len(',"private":""')
    payload_len = total_bytes - MAX_FILTERABLE_METADATA_BYTES - overhead
    if payload_len < 0:
        raise ValueError(f"Cannot pack total_bytes={total_bytes}")
    result["private"] = "p" * payload_len
    assert compact_json_size(result) == total_bytes
    return result


def _flip_b64_char(text):
    if not text:
        return "A"
    return ("Q" if text[0] != "Q" else "A") + text[1:]


def tamper_token(token):
    """Mutate the MAC portion of a pagination token while preserving structural framing where possible."""
    _require(isinstance(token, str) and token, "Missing pagination token to tamper")
    if "." in token:
        payload, tag = token.split(".", 1)
        return f"{payload}.{_flip_b64_char(tag)}"
    try:
        padded = token + "=" * (-len(token) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if isinstance(decoded, dict) and isinstance(decoded.get("mac"), str) and decoded["mac"]:
            decoded["mac"] = _flip_b64_char(decoded["mac"])
            encoded = base64.urlsafe_b64encode(json.dumps(decoded, separators=(",", ":")).encode("utf-8")).decode("ascii")
            return encoded.rstrip("=")
    except (ValueError, UnicodeDecodeError):
        pass
    return _flip_b64_char(token)


def check_optional_metadata_rows(operation, rows, expected):
    """Verify rows while losslessly distinguishing omitted metadata from empty {} metadata."""
    by_key = {row["key"]: row for row in rows}
    _require(len(by_key) == len(rows) and set(by_key) == set(expected),
             f"{operation} returned duplicate, missing, or unexpected vector keys")
    for key, wanted in expected.items():
        actual = by_key[key]
        _require("data" in actual and same_data(actual["data"], wanted["data"]),
                 f"{operation} returned incorrect data for {key}", key=key)
        if "metadata" in wanted:
            _require("metadata" in actual and same_value(actual["metadata"], wanted["metadata"]),
                     f"{operation} returned incorrect or missing metadata for {key}", key=key)
        else:
            _require("metadata" not in actual,
                     f"{operation} synthesized metadata for row written without metadata", key=key)


def _check_filter_query(reply, expected_rows):
    check_status(reply)
    _require("nextToken" not in reply, "Filtered QueryVectors returned an unexpected nextToken")
    _require(reply.get("distanceMetric") == "euclidean", "Filtered QueryVectors returned wrong distanceMetric")
    rows = reply["vectors"]
    _require([row["key"] for row in rows] == [row["key"] for row in expected_rows],
             "Filtered QueryVectors returned incorrect keys or order",
             expected_keys=[row["key"] for row in expected_rows],
             actual_keys=[row["key"] for row in rows])
    for actual, wanted in zip(rows, expected_rows, strict=True):
        expected_distance = wanted["data"]["float32"][0]
        distance = actual.get("distance")
        _require(type(distance) in (int, float) and math.isfinite(distance)
                 and math.isclose(distance, expected_distance, abs_tol=1e-6),
                 f"Filtered QueryVectors returned incorrect distance for {wanted['key']}", key=wanted["key"])
        _require("metadata" in actual and same_value(actual["metadata"], wanted["metadata"]),
                 f"Filtered QueryVectors returned incorrect metadata for {wanted['key']}", key=wanted["key"])
    return [row["key"] for row in rows]


def check_filters(client, bucket, report, temporary_index, *, interrupts=None):
    """Exercise all 12 filter operators, array/precision/type semantics, 100-constraint cap and rejections."""
    invalid = client.exceptions.ValidationException
    rows_by_key = {row["key"]: row for row in FILTER_ROWS}
    section = report["filters"] = {"positive": {}, "rejected": {}}
    with temporary_index(client, bucket, report, 2, interrupts=interrupts,
                         metadataConfiguration={"nonFilterableMetadataKeys": ["private"]}) as (target, arn):
        check_status(client.put_vectors(**target, vectors=list(FILTER_ROWS)))
        section["integrity"] = check_contents(client, target, rows_by_key)
        query_base = dict(indexArn=arn, topK=len(FILTER_ROWS), queryVector={"float32": [0.0, 0.0]},
                          returnDistance=True, returnMetadata=True)
        for label, predicate, expected_keys in FILTER_POSITIVE_CASES:
            reply = client.query_vectors(**query_base, filter=predicate)
            section["positive"][label] = _check_filter_query(reply, [rows_by_key[k] for k in expected_keys])
        for label, predicate in FILTER_REJECTED_CASES:
            section["rejected"][label] = expect_error(
                client.query_vectors, invalid, 400, **query_base, filter=predicate)


def check_vector_metadata_bounds(client, bucket, report, temporary_index, *, interrupts=None):
    """Exercise non-finite floats, cosine vs euclidean zero vectors, duplicate keys and metadata limits."""
    invalid = client.exceptions.ValidationException
    section = report["vector_metadata_bounds"] = {
        "cosine": {"non_finite_put": {}, "non_finite_query": {}},
        "euclidean": {},
        "metadata": {},
    }

    with temporary_index(client, bucket, report, 2, metric="cosine", interrupts=interrupts) as (target, arn):
        unit = vector("unit", [1.0, 0.0], "cosine")
        check_status(client.put_vectors(**target, vectors=[unit]))
        section["cosine"]["zero_put"] = expect_error(
            client.put_vectors, invalid, 400, **target, vectors=[vector("zero", [0.0, 0.0], "zero")])
        section["cosine"]["zero_query"] = expect_error(
            client.query_vectors, invalid, 400, indexArn=arn, topK=1, queryVector={"float32": [0.0, 0.0]})
        for label, bad_value in NON_FINITE_FLOATS:
            section["cosine"]["non_finite_put"][label] = expect_error(
                client.put_vectors, invalid, 400, **target,
                vectors=[{"key": f"bad-{label}", "data": {"float32": [bad_value, 1.0]}}])
            section["cosine"]["non_finite_query"][label] = expect_error(
                client.query_vectors, invalid, 400, indexArn=arn, topK=1,
                queryVector={"float32": [bad_value, 1.0]})
        section["cosine"]["integrity"] = check_contents(client, target, {"unit": unit})

    with temporary_index(client, bucket, report, 2, metric="euclidean", interrupts=interrupts,
                         metadataConfiguration={"nonFilterableMetadataKeys": ["private"]}) as (target, arn):
        zero_row = vector("zero", [0.0, 0.0], "zero")
        base_row = vector("base", [1.0, 0.0], "base")
        check_status(client.put_vectors(**target, vectors=[zero_row, base_row]))
        section["euclidean"]["zero_query"] = check_query(
            client.query_vectors(indexArn=arn, topK=1, queryVector={"float32": [0.0, 0.0]},
                                 returnDistance=True, returnMetadata=True),
            "euclidean", [("zero", 0.0)], {"group": "zero"})

        # Duplicate keys inside one PutVectors batch must fail atomically and leave stored data untouched.
        dup_batch = [
            vector("base", [2.0, 0.0], "mutated"),
            vector("dup", [3.0, 0.0], "first"),
            vector("dup", [4.0, 0.0], "second"),
        ]
        section["euclidean"]["duplicate_batch_status"] = expect_error(
            client.put_vectors, invalid, 400, **target, vectors=dup_batch)
        section["euclidean"]["after_duplicate"] = check_contents(
            client, target, {"zero": zero_row, "base": base_row})
        section["euclidean"]["duplicate_absent"] = check_absent(client, target, ["dup"])

        # Metadata key count: 50 accepted, 51 rejected.
        fifty = {f"k{i:02d}": i for i in range(MAX_METADATA_KEYS)}
        fifty_row = {"key": "meta-50", "data": {"float32": [2.0, 0.0]}, "metadata": fifty}
        check_status(client.put_vectors(**target, vectors=[fifty_row]))
        check_vectors("GetVectors 50 metadata keys",
                      check_status(client.get_vectors(**target, keys=["meta-50"], returnData=True,
                                                      returnMetadata=True))["vectors"],
                      {"meta-50": fifty_row})
        section["metadata"]["keys_50"] = 200
        section["metadata"]["keys_51"] = expect_error(
            client.put_vectors, invalid, 400, **target,
            vectors=[{"key": "meta-51", "data": {"float32": [2.0, 0.0]}, "metadata": fifty | {"extra": 50}}])

        # Filterable string byte boundary: 2,048 B accepted, 2,049 B scalar & list element rejected.
        str_ok = {"key": "meta-str-2048", "data": {"float32": [3.0, 0.0]},
                  "metadata": {"text": "s" * MAX_FILTERABLE_STRING_BYTES}}
        check_status(client.put_vectors(**target, vectors=[str_ok]))
        check_vectors("GetVectors 2048-byte string",
                      check_status(client.get_vectors(**target, keys=["meta-str-2048"], returnData=True,
                                                      returnMetadata=True))["vectors"],
                      {"meta-str-2048": str_ok})
        section["metadata"]["string_2048"] = 200
        section["metadata"]["string_2049"] = expect_error(
            client.put_vectors, invalid, 400, **target,
            vectors=[{"key": "meta-str-2049", "data": {"float32": [3.0, 0.0]},
                      "metadata": {"text": "s" * (MAX_FILTERABLE_STRING_BYTES + 1)}}])
        section["metadata"]["list_string_2049"] = expect_error(
            client.put_vectors, invalid, 400, **target,
            vectors=[{"key": "meta-list-2049", "data": {"float32": [3.0, 0.0]},
                      "metadata": {"items": ["s" * (MAX_FILTERABLE_STRING_BYTES + 1)]}}])

        # Filterable 40,960 B and total 102,400 B serialized JSON boundaries.
        filt_ok = {"key": "meta-filt-40960", "data": {"float32": [4.0, 0.0]},
                   "metadata": sized_filterable_metadata(MAX_FILTERABLE_METADATA_BYTES)}
        check_status(client.put_vectors(**target, vectors=[filt_ok]))
        check_vectors("GetVectors 40960-byte filterable metadata",
                      check_status(client.get_vectors(**target, keys=["meta-filt-40960"], returnData=True,
                                                      returnMetadata=True))["vectors"],
                      {"meta-filt-40960": filt_ok})
        section["metadata"]["filterable_40960"] = 200
        section["metadata"]["filterable_40961"] = expect_error(
            client.put_vectors, invalid, 400, **target,
            vectors=[{"key": "meta-filt-40961", "data": {"float32": [4.0, 0.0]},
                      "metadata": sized_filterable_metadata(MAX_FILTERABLE_METADATA_BYTES + 1)}])

        total_ok = {"key": "meta-total-102400", "data": {"float32": [5.0, 0.0]},
                    "metadata": combined_metadata(MAX_TOTAL_METADATA_BYTES)}
        check_status(client.put_vectors(**target, vectors=[total_ok]))
        check_vectors("GetVectors 102400-byte total metadata",
                      check_status(client.get_vectors(**target, keys=["meta-total-102400"], returnData=True,
                                                      returnMetadata=True))["vectors"],
                      {"meta-total-102400": total_ok})
        section["metadata"]["total_102400"] = 200
        section["metadata"]["total_102401"] = expect_error(
            client.put_vectors, invalid, 400, **target,
            vectors=[{"key": "meta-total-102401", "data": {"float32": [5.0, 0.0]},
                      "metadata": combined_metadata(MAX_TOTAL_METADATA_BYTES + 1)}])

        # Nested objects / null rejected in filterable keys, accepted in nonFilterableMetadataKeys.
        for label, bad_meta in (
            ("filterable_nested_object", {"nested": {"a": 1}}),
            ("filterable_null", {"null_field": None}),
            ("filterable_nested_list", {"nested_arr": [[1]]}),
        ):
            section["metadata"][label] = expect_error(
                client.put_vectors, invalid, 400, **target,
                vectors=[{"key": f"bad-{label}", "data": {"float32": [6.0, 0.0]}, "metadata": bad_meta}])

        non_filt_rows = [
            {"key": "nonfilt-nested", "data": {"float32": [6.0, 0.0]},
             "metadata": {"private": {"nested": [None, {"deep": "x" * (MAX_FILTERABLE_STRING_BYTES + 1)}]}}},
            {"key": "nonfilt-null", "data": {"float32": [7.0, 0.0]}, "metadata": {"private": None}},
        ]
        check_status(client.put_vectors(**target, vectors=non_filt_rows))
        check_vectors("GetVectors non-filterable complex values",
                      check_status(client.get_vectors(**target, keys=[r["key"] for r in non_filt_rows],
                                                      returnData=True, returnMetadata=True))["vectors"],
                      {r["key"]: r for r in non_filt_rows})
        section["metadata"]["non_filterable_complex"] = 200

        # Lossless distinction between {} and omitted (None) metadata on GetVectors and ListVectors.
        empty_row = {"key": "meta-empty", "data": {"float32": [8.0, 0.0]}, "metadata": {}}
        omitted_row = {"key": "meta-omitted", "data": {"float32": [9.0, 0.0]}}
        check_status(client.put_vectors(**target, vectors=[empty_row, omitted_row]))
        read_pair = check_status(client.get_vectors(
            **target, keys=["meta-empty", "meta-omitted"], returnData=True, returnMetadata=True))["vectors"]
        check_optional_metadata_rows("GetVectors empty vs omitted metadata", read_pair,
                                     {"meta-empty": empty_row, "meta-omitted": omitted_row})
        all_expected = {
            row["key"]: row for row in (
                zero_row, base_row, fifty_row, str_ok, filt_ok, total_ok, *non_filt_rows, empty_row, omitted_row
            )
        }
        list_batches = list(listing_pages(client, target, page_size=500, limit=8))
        listed = [row for page in list_batches for row in page]
        check_optional_metadata_rows("ListVectors empty vs omitted metadata", listed, all_expected)
        section["metadata"]["empty_vs_omitted"] = {
            "get_count": 2, "list_count": len(all_expected), "list_pages": len(list_batches),
        }


def check_control_and_pagination_bounds(client, bucket, report, temporary_index, *, interrupts=None):
    """Exercise UpdateMetadataConfiguration, tag, pagination negative bounds and ARN addressing rules."""
    invalid = client.exceptions.ValidationException
    region = client.meta.region_name
    other_region = "us-west-2" if region != "us-west-2" else "eu-west-1"
    bucket_arn = f"arn:aws:s3vectors:{region}::bucket/{bucket}"
    prefix = f"s3chaos-b-{uuid4().hex}-"
    section = report["control_pagination_bounds"] = {
        "addressing": {},
        "metadata_config": {},
        "tags": {},
        "pagination": {},
    }

    with temporary_index(client, bucket, report, 2, name=prefix + "a", interrupts=interrupts,
                         metadataConfiguration={"textSearchConfigurations": list(SEARCH_FIELD_CONFIGS)}) as (target_a, arn_a), \
            temporary_index(client, bucket, report, 2, name=prefix + "b", interrupts=interrupts) as (_, arn_b), \
            temporary_index(client, bucket, report, 2, name=prefix + "c", interrupts=interrupts) as (_, arn_c):
        # 1. Addressing bounds: bucket name+ARN conflict, index ARN+name conflict, cross-region and malformed ARNs.
        section["addressing"]["bucket_name_and_arn_list"] = expect_error(
            client.list_indexes, invalid, 400, vectorBucketName=bucket, vectorBucketArn=bucket_arn)
        section["addressing"]["bucket_name_and_arn_create"] = expect_error(
            client.create_index, invalid, 400, vectorBucketName=bucket, vectorBucketArn=bucket_arn,
            indexName=prefix + "conflict", dataType="float32", dimension=2, distanceMetric="euclidean")
        section["addressing"]["index_arn_and_name"] = expect_error(
            client.get_index, invalid, 400, indexArn=arn_a, indexName=target_a["indexName"])
        section["addressing"]["index_arn_and_bucket"] = expect_error(
            client.get_index, invalid, 400, indexArn=arn_a, vectorBucketName=bucket)
        section["addressing"]["cross_region_arn"] = expect_error(
            client.get_index, invalid, 400,
            indexArn=f"arn:aws:s3vectors:{other_region}::bucket/{bucket}/index/{target_a['indexName']}")
        section["addressing"]["nonempty_account_arn"] = expect_error(
            client.get_index, invalid, 400,
            indexArn=f"arn:aws:s3vectors:{region}:123456789012:bucket/{bucket}/index/{target_a['indexName']}")
        section["addressing"]["wrong_service_arn"] = expect_error(
            client.get_index, invalid, 400,
            indexArn=f"arn:aws:s3:{region}::bucket/{bucket}/index/{target_a['indexName']}")
        section["addressing"]["bucket_arn_for_index"] = expect_error(
            client.get_index, invalid, 400, indexArn=bucket_arn)
        section["addressing"]["trailing_path_arn"] = expect_error(
            client.get_index, invalid, 400, indexArn=arn_a + "/extra")

        # 2. UpdateMetadataConfiguration validation against the 10-field index.
        cfg_cases = (
            ("empty_add", {"add": {"textSearchConfigurations": []}}),
            ("empty_delete", {"delete": {"textSearchConfigurations": []}}),
            ("neither_add_nor_delete", {}),
            ("both_add_and_delete", {
                "add": {"textSearchConfigurations": [{"metadataKey": "x"}]},
                "delete": {"textSearchConfigurations": [{"metadataKey": "s0"}]},
            }),
            ("duplicate_add_keys", {"add": {"textSearchConfigurations": [
                {"metadataKey": "dup"}, {"metadataKey": "dup"}]}}),
            ("duplicate_delete_keys", {"delete": {"textSearchConfigurations": [
                {"metadataKey": "s0"}, {"metadataKey": "s0"}]}}),
            ("client_supplied_status", {"add": {"textSearchConfigurations": [
                {"metadataKey": "extra", "status": "ACTIVE"}]}}),
            ("unsupported_language", {"add": {"textSearchConfigurations": [
                {"metadataKey": "extra", "language": "xx"}]}}),
            ("over_10_single_request", {"add": {"textSearchConfigurations": [
                {"metadataKey": f"t{i}"} for i in range(MAX_SEARCH_FIELDS + 1)]}}),
            ("over_10_cumulative", {"add": {"textSearchConfigurations": [{"metadataKey": "s10"}]}}),
            ("add_existing_key", {"add": {"textSearchConfigurations": [{"metadataKey": "s0"}]}}),
            ("delete_absent_key", {"delete": {"textSearchConfigurations": [{"metadataKey": "absent"}]}}),
        )
        for label, payload in cfg_cases:
            section["metadata_config"][label] = expect_error(
                client.update_metadata_configuration, invalid, 400, **target_a, **payload)
        preserved = check_status(client.get_index(**target_a))["index"]
        preserved_fields = preserved.get("metadataConfiguration", {}).get("textSearchConfigurations", [])
        _require([(f.get("metadataKey"), f.get("language")) for f in preserved_fields]
                 == [(f["metadataKey"], f["language"]) for f in SEARCH_FIELD_CONFIGS],
                 "Rejected UpdateMetadataConfiguration altered configured text search fields")
        section["metadata_config"]["preserved_count"] = len(preserved_fields)

        # 3. Tag bounds on the index ARN (already carries the 1 s3chaos-owner tag).
        owner_tag = check_status(client.list_tags_for_resource(resourceArn=arn_a))["tags"]
        for label, bad_tags in (
            ("over_50_single_request", {f"t{i:02d}": "v" for i in range(MAX_TAGS + 1)}),
            ("over_50_cumulative", {f"t{i:02d}": "v" for i in range(MAX_TAGS)}),
            ("empty_key", {"": "v"}),
            ("key_too_long", {"k" * 129: "v"}),
            ("value_too_long", {"valid": "v" * 257}),
            ("invalid_key_char", {"bad!key": "v"}),
        ):
            section["tags"][label] = expect_error(
                client.tag_resource, invalid, 400, resourceArn=arn_a, tags=bad_tags)
        _require(check_status(client.list_tags_for_resource(resourceArn=arn_a))["tags"] == owner_tag,
                 "Rejected TagResource mutated index tags")

        # 4. Pagination negative bounds and valid maxResults change across ListIndexes pages.
        page_rows = [vector(f"p-{i:03d}", [float(i), 0.0], "page") for i in range(101)]
        check_status(client.put_vectors(**target_a, vectors=page_rows))
        query_params = dict(target_a, topK=101, queryVector={"float32": [0.0, 0.0]},
                            filter={"group": {"$eq": "page"}}, returnDistance=True, returnMetadata=True)
        list_params = dict(target_a, maxResults=1, returnData=True, returnMetadata=True)
        q_first = check_status(client.query_vectors(**query_params))
        l_first = check_status(client.list_vectors(**list_params))
        idx_first = check_status(client.list_indexes(vectorBucketName=bucket, prefix=prefix, maxResults=1))
        q_token = q_first.get("nextToken")
        l_token = l_first.get("nextToken")
        idx_token = idx_first.get("nextToken")
        _require(len(q_first["vectors"]) == 100 and isinstance(q_token, str) and q_token,
                 "Expected 100 rows and nextToken from QueryVectors")
        _require(len(l_first["vectors"]) == 1 and isinstance(l_token, str) and l_token,
                 "Expected 1 row and nextToken from ListVectors")
        _require([i["indexArn"] for i in idx_first["indexes"]] == [arn_a] and isinstance(idx_token, str) and idx_token,
                 "Expected first index and nextToken from ListIndexes")

        # Valid maxResults change (1 -> 2) across ListIndexes pages.
        idx_second = check_status(client.list_indexes(
            vectorBucketName=bucket, prefix=prefix, maxResults=2, nextToken=idx_token))
        _require([i["indexArn"] for i in idx_second["indexes"]] == [arn_b, arn_c] and "nextToken" not in idx_second,
                 "ListIndexes failed to resume with changed maxResults=2")
        section["pagination"]["list_indexes_changed_max_results"] = 200

        # Tampered and forged tokens rejected with 400.
        section["pagination"]["tampered_query_token"] = expect_error(
            client.query_vectors, invalid, 400, **(query_params | {"nextToken": tamper_token(q_token)}))
        section["pagination"]["forged_query_token"] = expect_error(
            client.query_vectors, invalid, 400, **(query_params | {"nextToken": "forged.token"}))
        section["pagination"]["tampered_list_token"] = expect_error(
            client.list_vectors, invalid, 400, **(list_params | {"nextToken": tamper_token(l_token)}))
        section["pagination"]["tampered_indexes_token"] = expect_error(
            client.list_indexes, invalid, 400, vectorBucketName=bucket, prefix=prefix, maxResults=1,
            nextToken=tamper_token(idx_token))

        # Cross-operation token reuse and prefix drift rejected with 400.
        section["pagination"]["list_token_in_query"] = expect_error(
            client.query_vectors, invalid, 400, **(query_params | {"nextToken": l_token}))
        section["pagination"]["query_token_in_list"] = expect_error(
            client.list_vectors, invalid, 400, **(list_params | {"nextToken": q_token}))
        section["pagination"]["indexes_token_in_list"] = expect_error(
            client.list_vectors, invalid, 400, **(list_params | {"nextToken": idx_token}))
        section["pagination"]["indexes_changed_prefix"] = expect_error(
            client.list_indexes, invalid, 400, vectorBucketName=bucket, prefix=prefix + "other",
            maxResults=1, nextToken=idx_token)

        # Changing filter or queryVector with a valid QueryVectors nextToken rejected with 400.
        section["pagination"]["query_changed_filter"] = expect_error(
            client.query_vectors, invalid, 400,
            **(query_params | {"filter": {"group": {"$eq": "other"}}, "nextToken": q_token}))
        section["pagination"]["query_changed_vector"] = expect_error(
            client.query_vectors, invalid, 400,
            **(query_params | {"queryVector": {"float32": [1.0, 0.0]}, "nextToken": q_token}))

        # Genuine token must still resume cleanly after rejected tamper/mutation probes.
        q_second = check_status(client.query_vectors(**(query_params | {"nextToken": q_token})))
        _require("nextToken" not in q_second and len(q_second["vectors"]) == 1
                 and q_second["vectors"][0]["key"] == "p-100"
                 and same_value(q_second["vectors"][0].get("metadata"), {"group": "page"}),
                 "Genuine QueryVectors token failed after negative probes")
        section["pagination"]["genuine_query_resumed"] = 200

        # Invalid ListVectors segment and maxResults bounds rejected with 400.
        for label, bad_params in (
            ("segment_index_ge_count", {"segmentCount": 2, "segmentIndex": 2}),
            ("segment_count_without_index", {"segmentCount": 2}),
            ("segment_count_17", {"segmentCount": 17, "segmentIndex": 0}),
            ("max_results_1001", {"maxResults": 1001}),
            ("max_results_0", {"maxResults": 0}),
        ):
            section["pagination"][label] = expect_error(
                client.list_vectors, invalid, 400, **target_a, **bad_params)
