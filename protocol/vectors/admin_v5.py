"""Exercise Admin V5 vector endpoints, bucketSummaries kind filtering and consoleVectors on loopback."""

from contextlib import ExitStack, closing, contextmanager
from datetime import datetime
from hashlib import sha256
import json
import math
import os
import re
import secrets
import sys
import time
from types import SimpleNamespace
from urllib.parse import urlencode

from . import activity, recovery
from .controls import check_tags
from .expiration import save
from .qualification import require
from .serial_evidence import require as verify
from .smoke import response_evidence, same_value
from .text_search import ADD, FIELD


CASE = "vectors-admin-v5"
PREFIX = "s3chaos-v5-"
PHASES = ("admin-v5",)
INDEX = "records"
ABSENT_INDEX = "absent-index"
TAG_KEY = "console-tag"
TAG_VALUE = "v5-smoke"
MAX_CHECK_KEYS = 500
ROWS = [
    dict(key="src", data={"float32": [0.0, 0.0]}, metadata={"group": "source", "body": "pine"}),
    dict(key="excl-d", data={"float32": [0.5, 0.0]}, metadata={"group": "excluded", "body": "ember cedar"}),
    dict(key="near-a", data={"float32": [1.0, 0.0]}, metadata={"group": "included", "body": "ember cedar"}),
    dict(key="mid-b", data={"float32": [2.0, 0.0]}, metadata={"group": "included", "body": "ember oak"}),
    dict(key="far-c", data={"float32": [4.0, 0.0]}, metadata={"group": "included", "body": "ember"}),
]
EXPECTED = {row["key"]: row for row in ROWS}
VECTOR_ORDER = ["src", "excl-d", "near-a", "mid-b", "far-c"]
FILTERED_ORDER = ["near-a", "mid-b", "far-c"]
MUTATION_ROW = dict(key="extra-m", data={"float32": [9.0, 0.0]}, metadata={"group": "included", "body": "birch"})


def grant(resource, *actions):
    return dict(Effect="Allow", Action=["s3vectors:" + op for op in actions], Resource=resource)


def user_policy(bucket_arn, index_arn, role):
    if role == "reader":
        statements = [grant(index_arn, "GetVectors")]
    elif role == "query_only":
        statements = [grant(index_arn, "QueryVectors")]
    elif role == "both":
        statements = [
            grant("*", "ListVectorBuckets"),
            grant(bucket_arn, "GetVectorBucket"),
            grant(index_arn, "GetVectors", "QueryVectors"),
        ]
    else:
        raise ValueError(f"Unknown actor role: {role}")
    return dict(Version="2012-10-17", Statement=statements)


def management_origin(a, host):
    if host:
        endpoint = "http://" + host.iam_settings["RUSTFS_CONSOLE_ADDRESS"]
        a.data["management"] = endpoint
    else:
        endpoint = a.data["management"]
    verify(isinstance(endpoint, str)
           and re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", endpoint)
           and int(endpoint.rsplit(":", 1)[1]) <= 65535
           and endpoint not in a.data["endpoints"])
    return endpoint


def signed_request(endpoint, method, path, *, raw_body=b"", raw_query="", actor=None):
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    from protocol.oidc.provider import browser_session

    creds = (Credentials(actor["aws_access_key_id"], actor["aws_secret_access_key"], actor.get("aws_session_token"))
             if actor else Credentials(os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"],
                                       os.environ.get("AWS_SESSION_TOKEN")))
    url = endpoint + path + ("?" + raw_query if raw_query else "")
    req = AWSRequest(method=method, url=url, data=raw_body, headers={"Content-Type": "application/json"})
    S3SigV4Auth(creds, "s3", recovery.REGION).add_auth(req)
    with browser_session() as http:
        return http.request(method, url, data=raw_body, headers=dict(req.headers), timeout=(5, 20), allow_redirects=False)


def actor_digest(bucket, role):
    return sha256((bucket + ":" + role).encode()).hexdigest()


def encode_request(payload, raw_body, query, raw_query, token_value, token_field, token_in_query):
    if raw_body is not None:
        require(payload is None and (token_value is None or token_in_query), "raw_body cannot be combined with payload")
        body = raw_body
    elif payload is not None:
        body_obj = dict(payload)
        if token_value is not None and not token_in_query:
            body_obj[token_field] = token_value
        body = json.dumps(body_obj, separators=(",", ":"), sort_keys=True).encode()
    else:
        body = b""

    if raw_query is not None:
        require(query is None and (token_value is None or not token_in_query), "raw_query cannot be combined with query")
        qs = raw_query
    elif query is not None or (token_value is not None and token_in_query):
        pairs = list(query.items()) if isinstance(query, dict) else list(query or ())
        if token_value is not None and token_in_query:
            pairs.append((token_field, token_value))
        qs = urlencode(pairs)
    else:
        qs = ""
    return body, qs


def redact_response(reply):
    if not isinstance(reply, dict):
        return reply
    return {k: v for k, v in reply.items() if k != "nextPageToken"}


def check_v5_error(reply, status, reason, *, forbidden_substrings=()):
    require(isinstance(reply, dict) and set(reply) == {"error"}, "Unexpected V5 error envelope", reply=reply)
    err = reply["error"]
    require(isinstance(err, dict) and err.get("code") == status and isinstance(err.get("status"), str)
            and isinstance(err.get("message"), str), "Incomplete V5 error fields", err=err)
    details = err.get("details")
    require(isinstance(details, list) and len(details) >= 1 and isinstance(details[0], dict)
            and details[0].get("reason") == reason, "Unexpected V5 error reason", expected=reason, details=details)
    serialized = json.dumps(reply)
    for snippet in forbidden_substrings:
        require(snippet not in serialized, "V5 error leaked private request detail", snippet=snippet)


def admin_call(a, host, label, method, path, *, expected=200, payload=None, raw_body=None, query=None, raw_query=None,
               actor=None, role="root", v5_reason=None, forbidden=(), issue_token=None, use_token=None,
               token_field="pageToken", token_in_query=False):
    endpoint = management_origin(a, host)
    tokens = getattr(a, "admin_tokens", None)
    if tokens is None:
        tokens = a.admin_tokens = {}
    token_value = None
    if use_token is not None:
        require(use_token in tokens, "Unknown admin pagination token", phase=label, token=use_token)
        token_value = tokens[use_token]
    base_body, base_qs = encode_request(payload, raw_body, query, raw_query, None, token_field, token_in_query)
    wire_body, wire_qs = encode_request(payload, raw_body, query, raw_query, token_value, token_field, token_in_query)
    expected_record = dict(
        endpoint=endpoint,
        method=method,
        path=path,
        actor_sha256=actor_digest(a.name, role),
        signed=True,
        http_status=expected,
    )
    if use_token is None:
        expected_record["body_sha256"] = sha256(wire_body).hexdigest()
        expected_record["query_sha256"] = sha256(wire_qs.encode()).hexdigest()

    if host:
        event = dict(
            endpoint=endpoint,
            method=method,
            path=path,
            body_sha256=sha256(wire_body).hexdigest(),
            query_sha256=sha256(wire_qs.encode()).hexdigest(),
            actor_sha256=actor_digest(a.name, role),
            sent_ns=time.time_ns(),
        )
        a.data["checks"][label] = dict(status="failed", result=event)
        with signed_request(endpoint, method, path, raw_body=wire_body, raw_query=wire_qs, actor=actor) as response:
            raw_req = response.request
            event.update(
                finished_ns=time.time_ns(),
                http_status=response.status_code,
                signed=raw_req.headers.get("Authorization", "").startswith("AWS4-HMAC-SHA256 "),
            )
            require(raw_req.method == method and raw_req.url == endpoint + path + ("?" + wire_qs if wire_qs else "")
                    and (raw_req.body or b"") == wire_body and event["signed"],
                    "Signed management request did not match expected wire format", phase=label)
            body_json = response.json() if response.content else {}
            next_tok = body_json.get("nextPageToken") if isinstance(body_json, dict) else None
            if issue_token is not None:
                require(isinstance(next_tok, str) and bool(next_tok) and next_tok not in tokens.values(),
                        "Missing or repeated admin nextPageToken", phase=label)
                tokens[issue_token] = next_tok
                event["next_token_sha256"] = sha256(next_tok.encode()).hexdigest()
            else:
                require(next_tok is None, "Unexpected admin nextPageToken", phase=label)
            event["response"] = redact_response(body_json)
    else:
        event = a.data["checks"][label]["result"]
        verify(isinstance(event, dict))
        proc = a.data["processes"][0]
        verify(type(event["sent_ns"]) is int and type(event["finished_ns"]) is int
               and proc["ready_ns"] <= event["sent_ns"] < event["finished_ns"] <= proc["stop_requested_ns"]
               and a.trace.end <= event["sent_ns"])
        a.trace.end = event["finished_ns"]
        verify(re.fullmatch("[a-f0-9]{64}", event["body_sha256"])
               and re.fullmatch("[a-f0-9]{64}", event["query_sha256"]))
        if use_token is not None:
            if token_in_query:
                verify(event["query_sha256"] != sha256(base_qs.encode()).hexdigest()
                       and event["body_sha256"] == sha256(base_body).hexdigest())
            else:
                verify(event["body_sha256"] != sha256(base_body).hexdigest()
                       and event["query_sha256"] == sha256(base_qs.encode()).hexdigest())
        if issue_token is not None:
            digest = event.get("next_token_sha256")
            verify(isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest)
                   and issue_token not in tokens and digest not in tokens.values())
            tokens[issue_token] = digest
        else:
            verify("next_token_sha256" not in event)

    require(all(event.get(k) == v for k, v in expected_record.items()),
            "Unexpected management response metadata or HTTP status", phase=label,
            expected_status=expected, actual_status=event.get("http_status"))
    reply = event["response"]
    require(isinstance(reply, dict) and "nextPageToken" not in reply, "Opaque page token leaked into report", phase=label)
    if v5_reason is not None:
        check_v5_error(reply, expected, v5_reason, forbidden_substrings=forbidden)
    save(a, label, event)
    return reply


@contextmanager
def iam_actors(a, host, bucket_arn, index_arn):
    from protocol.s3.accounts import admin
    from protocol.s3.cycles import Flow

    label = "iam"
    receipt = {} if host else a.data["checks"][label]["result"]
    flow = Flow(a.data["endpoints"], a.name, receipt, calls=None if host else [])
    flow.region = recovery.REGION
    if host:
        a.data["checks"][label] = dict(status="failed", result=receipt)
        flow.host = SimpleNamespace(
            address=host.endpoint.removeprefix("http://"),
            child=host.process,
            settings=host.iam_settings,
        )
    roles = (("reader", "v5r"), ("query_only", "v5q"), ("both", "v5b"))
    credentials = {}
    with ExitStack() as stack:
        for role, tag in roles:
            account = tag + a.name[-12:]
            secret = secrets.token_hex(24) if host else None
            admin(flow, "add-canned-policy", account, policy=user_policy(bucket_arn, index_arn, role))
            stack.callback(admin, flow, "remove-canned-policy", account)
            admin(flow, "add-user", account, secret=secret)
            stack.callback(admin, flow, "remove-user", account)
            admin(flow, "idp/builtin/policy/attach", account)
            stack.callback(admin, flow, "detach", account)
            credentials[role] = (dict(aws_access_key_id=account, aws_secret_access_key=secret, aws_session_token=None)
                                 if host else None)
        yield credentials
    verify(len(receipt["probes"]) == len(roles) * 10)
    a.checks[label] = dict(status="passed", result=receipt)
    if host:
        a.data["checks"][label] = a.checks[label]


@contextmanager
def ordinary_bucket(a, host, name):
    label = "general-bucket"
    receipt = dict(bucket=name) if host else a.data["checks"][label]["result"]
    if host:
        import boto3
        from botocore.config import Config

        a.data["checks"][label] = dict(status="failed", result=receipt)
        config = Config(connect_timeout=5, read_timeout=30, retries={"total_max_attempts": 1},
                        s3={"addressing_style": "path"})
        with closing(boto3.client("s3", endpoint_url=host.endpoint, region_name=recovery.REGION, config=config)) as s3:
            receipt["create"] = response_evidence(s3.create_bucket(Bucket=name))
            try:
                yield name
            finally:
                receipt["delete"] = response_evidence(s3.delete_bucket(Bucket=name))
    else:
        yield name
    require(isinstance(receipt, dict) and receipt.get("bucket") == name, "Wrong ordinary control bucket", phase=label)
    create, delete = receipt.get("create"), receipt.get("delete")
    rid_pat = r"[A-Za-z0-9._:/+=-]{1,128}"
    require(isinstance(create, dict) and create.get("http_status") == 200
            and isinstance(create.get("request_id"), str) and bool(re.fullmatch(rid_pat, create["request_id"]))
            and isinstance(delete, dict) and delete.get("http_status") in (200, 204)
            and isinstance(delete.get("request_id"), str) and bool(re.fullmatch(rid_pat, delete["request_id"])),
            "Incomplete ordinary bucket lifecycle receipt", phase=label)
    save(a, label, receipt)


def check_rfc3339(value):
    require(isinstance(value, str)
            and bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})", value)),
            "Expected RFC3339 createTime", value=value)
    try:
        datetime.fromisoformat(value)
    except ValueError:
        require(False, "Invalid RFC3339 timestamp", value=value)


def check_capabilities(a, host):
    caps = admin_call(a, host, "v5-capabilities", "GET", "/rustfs/admin/v5/apiCapabilities")
    features = caps.get("features")
    methods = caps.get("methods")
    require(isinstance(features, list) and "BUCKET_KIND_FILTER" in features,
            "Admin V5 capabilities missing BUCKET_KIND_FILTER", features=features)
    require(isinstance(methods, list)
            and all(m in methods for m in ("CheckVectorKeys", "QueryVectorsByKey", "ListBucketSummaries")),
            "Admin V5 capabilities missing required vector/bucket methods", methods=methods)


def check_bucket_summaries(a, host, general_name, main, peer, actors):
    path = "/rustfs/admin/v5/bucketSummaries"
    p1 = admin_call(a, host, "summaries-vector-p1", "GET", path,
                    query={"kind": "VECTOR", "prefix": a.name, "pageSize": "1"},
                    issue_token="vec-summary-p1")
    rows1 = p1.get("bucketSummaries")
    require(isinstance(rows1, list) and len(rows1) == 1, "Expected one vector bucket on page 1", rows=rows1)
    row1 = rows1[0]
    require(row1.get("bucket") == main["bucket"] and row1.get("name") == "vectorBuckets/" + main["bucket"]
            and row1.get("kind") == "VECTOR" and row1.get("arn") == main["arn"],
            "Unexpected vector bucket summary on page 1", row=row1)
    check_rfc3339(row1.get("createTime"))

    p2 = admin_call(a, host, "summaries-vector-p2", "GET", path,
                    query={"kind": "VECTOR", "prefix": a.name, "pageSize": "1"},
                    use_token="vec-summary-p1", token_in_query=True)
    rows2 = p2.get("bucketSummaries")
    require(isinstance(rows2, list) and len(rows2) == 1, "Expected one vector bucket on page 2", rows=rows2)
    row2 = rows2[0]
    require(row2.get("bucket") == peer["bucket"] and row2.get("name") == "vectorBuckets/" + peer["bucket"]
            and row2.get("kind") == "VECTOR" and row2.get("arn") == peer["arn"],
            "Unexpected vector bucket summary on page 2", row=row2)
    check_rfc3339(row2.get("createTime"))

    # Forged page token must return INVALID_PAGE_TOKEN without echoing token.
    admin_call(a, host, "summaries-vector-forged-token", "GET", path, expected=400,
               query={"kind": "VECTOR", "prefix": a.name, "pageToken": "forged-summary-token"},
               v5_reason="INVALID_PAGE_TOKEN", forbidden=("forged-summary-token",))

    # Authorized IAM user with ListVectorBuckets succeeds; reader without it gets 403.
    both_page = admin_call(a, host, "summaries-vector-both", "GET", path,
                           query={"kind": "VECTOR", "prefix": a.name},
                           actor=actors["both"], role="both")
    require([r["bucket"] for r in both_page.get("bucketSummaries", [])] == [main["bucket"], peer["bucket"]],
            "IAM user with ListVectorBuckets saw wrong vector bucket summaries", reply=both_page)
    admin_call(a, host, "summaries-vector-denied", "GET", path, expected=403,
               query={"kind": "VECTOR", "view": "BASIC"},
               actor=actors["reader"], role="reader", v5_reason="ACCESS_DENIED")

    # kind=GENERAL includes ordinary S3 bucket and excludes vector buckets and physical volumes.
    general = admin_call(a, host, "summaries-general", "GET", path, query={"kind": "GENERAL", "view": "BASIC"})
    g_rows = general.get("bucketSummaries")
    require(isinstance(g_rows, list), "Missing bucketSummaries for kind=GENERAL", reply=general)
    names = [row["bucket"] for row in g_rows]
    require(general_name in names and all(row.get("kind") == "GENERAL" for row in g_rows)
            and main["bucket"] not in names and peer["bucket"] not in names
            and not any(re.fullmatch(recovery.PATTERN, name) for name in names),
            "kind=GENERAL leaked vector bucket or missed ordinary bucket", names=names)

    # Negative validation on bucketSummaries query parameters.
    invalid_queries = (
        ("summaries-err-general-prefix", f"kind=GENERAL&prefix={a.name}"),
        ("summaries-err-vector-catalog", "kind=VECTOR&view=CATALOG"),
        ("summaries-err-vector-filter", 'kind=VECTOR&filter=bucket%3D%22alpha%22'),
        ("summaries-err-vector-order-desc", "kind=VECTOR&orderBy=name%20desc"),
        ("summaries-err-unknown-param", "kind=VECTOR&extra=1"),
        ("summaries-err-duplicate-kind", "kind=VECTOR&kind=GENERAL"),
        ("summaries-err-invalid-kind", "kind=DIRECTORY"),
    )
    for label, raw_query in invalid_queries:
        admin_call(a, host, label, "GET", path, expected=400, raw_query=raw_query, v5_reason="INVALID_REQUEST")


def check_key_presence(a, host, actors, parent, index_arn):
    path = f"/rustfs/admin/v5/vectorBuckets/{a.name}/indexes/{INDEX}/vectors:checkKeys"

    # Mixed present/absent keys preserving exact input order.
    mixed = ["missing-0", "src", "missing-1", "far-c", "near-a", "missing-2"]
    reply = admin_call(a, host, "check-keys-mixed", "POST", path, payload={"keys": mixed})
    require(set(reply) == {"present"} and reply["present"] == [False, True, False, True, True, False],
            "checkKeys did not preserve exact presence order", reply=reply)

    # 500-key batch boundary preserving exact order.
    batch_500 = ["src"] + [f"absent-{i}" for i in range(1, 250)] + ["mid-b"] + [f"absent-{i}" for i in range(251, 499)] + ["far-c"]
    verify(len(batch_500) == MAX_CHECK_KEYS)
    reply_500 = admin_call(a, host, "check-keys-500", "POST", path, payload={"keys": batch_500})
    present_500 = reply_500.get("present")
    require(set(reply_500) == {"present"} and isinstance(present_500, list) and len(present_500) == MAX_CHECK_KEYS
            and [i for i, flag in enumerate(present_500) if flag] == [0, 250, 499],
            "500-key checkKeys batch returned wrong positions")

    # Negative validation -> 400 INVALID_REQUEST.
    admin_call(a, host, "check-keys-empty", "POST", path, expected=400, payload={"keys": []},
               v5_reason="INVALID_REQUEST")
    admin_call(a, host, "check-keys-dup", "POST", path, expected=400, payload={"keys": ["src", "src"]},
               v5_reason="INVALID_REQUEST")
    admin_call(a, host, "check-keys-dup-escaped", "POST", path, expected=400,
               raw_body=b'{"keys":["src","\\u0073rc"]}', v5_reason="INVALID_REQUEST")
    admin_call(a, host, "check-keys-501", "POST", path, expected=400,
               payload={"keys": [f"k-{i}" for i in range(MAX_CHECK_KEYS + 1)]}, v5_reason="INVALID_REQUEST")
    admin_call(a, host, "check-keys-unknown-field", "POST", path, expected=400,
               payload={"keys": ["src"], "returnData": True}, v5_reason="INVALID_REQUEST")
    admin_call(a, host, "check-keys-query-param", "POST", path, expected=400,
               payload={"keys": ["src"]}, raw_query="view=FULL", v5_reason="INVALID_REQUEST")

    # Missing index and missing bucket -> 404 NOT_FOUND (for authorized root).
    missing_idx_path = f"/rustfs/admin/v5/vectorBuckets/{a.name}/indexes/{ABSENT_INDEX}/vectors:checkKeys"
    missing_bkt_path = f"/rustfs/admin/v5/vectorBuckets/{a.name}-absent/indexes/{INDEX}/vectors:checkKeys"
    admin_call(a, host, "check-keys-missing-index", "POST", missing_idx_path, expected=404,
               payload={"keys": ["src"]}, v5_reason="NOT_FOUND")
    admin_call(a, host, "check-keys-missing-bucket", "POST", missing_bkt_path, expected=404,
               payload={"keys": ["src"]}, v5_reason="NOT_FOUND")

    # IAM authorization: reader (GetVectors) succeeds, query_only (no GetVectors) gets 403,
    # and reader on unauthorized missing index gets 403 (not 404).
    reader_reply = admin_call(a, host, "check-keys-reader-allow", "POST", path,
                              payload={"keys": ["src", "missing-0"]}, actor=actors["reader"], role="reader")
    require(reader_reply == {"present": [True, False]}, "Authorized reader checkKeys failed", reply=reader_reply)
    admin_call(a, host, "check-keys-query-only-deny", "POST", path, expected=403,
               payload={"keys": ["src"]}, actor=actors["query_only"], role="query_only",
               v5_reason="ACCESS_DENIED", forbidden=("src", "present", "GetVectors"))
    admin_call(a, host, "check-keys-reader-other-index-deny", "POST", missing_idx_path, expected=403,
               payload={"keys": ["src"]}, actor=actors["reader"], role="reader",
               v5_reason="ACCESS_DENIED", forbidden=(ABSENT_INDEX, "src"))

    # Bucket policy explicit Deny on GetVectors blocks reader, then removing policy restores access.
    deny_doc = json.dumps(dict(Version="2012-10-17", Statement=[
        dict(Effect="Deny", Principal="*", Action=["s3vectors:GetVectors"], Resource=index_arn),
    ]))
    a.call("deny-get-policy-put", 0, "PutVectorBucketPolicy", dict(parent, policy=deny_doc))
    try:
        admin_call(a, host, "check-keys-bucket-policy-deny", "POST", path, expected=403,
                   payload={"keys": ["src"]}, actor=actors["reader"], role="reader",
                   v5_reason="ACCESS_DENIED")
    finally:
        a.call("deny-get-policy-del", 0, "DeleteVectorBucketPolicy", parent)
    restored = admin_call(a, host, "check-keys-restored", "POST", path,
                          payload={"keys": ["src", "missing-0"]}, actor=actors["reader"], role="reader")
    require(restored == {"present": [True, False]}, "Reader checkKeys did not recover after policy removal")


def validate_matches(matches, expected_keys, *, with_metadata, hybrid=False):
    require(isinstance(matches, list) and [m.get("key") for m in matches] == expected_keys,
            "Unexpected queryByKey match order", expected=expected_keys, actual=matches)
    last_distance = -1.0
    for row in matches:
        key = row["key"]
        require("data" not in row, "queryByKey must never expose vector coordinates", key=key)
        dist = row.get("distance")
        require(type(dist) in (int, float) and math.isfinite(dist) and dist >= 0.0,
                "Invalid queryByKey distance", key=key, distance=dist)
        if not hybrid:
            require(dist >= last_distance and "bm25" not in row and "fused" not in row,
                    "Vector-only queryByKey returned non-monotonic distances or unexpected text scores", row=row)
            last_distance = float(dist)
        else:
            bm25, fused = row.get("bm25"), row.get("fused")
            require(type(bm25) in (int, float) and math.isfinite(bm25) and bm25 > 0.0
                    and type(fused) in (int, float) and math.isfinite(fused) and fused > 0.0,
                    "Hybrid queryByKey missing finite positive bm25/fused scores", row=row)
        if with_metadata:
            require(same_value(row.get("metadata"), EXPECTED[key]["metadata"]),
                    "queryByKey metadata mismatch", key=key, row=row)
        else:
            require("metadata" not in row, "queryByKey returned metadata when returnMetadata=false", row=row)


def check_query_by_key(a, host, actors, parent, target, index_arn):
    path = f"/rustfs/admin/v5/vectorBuckets/{a.name}/indexes/{INDEX}/vectors:queryByKey"

    # 1. Vector-only queries (returnMetadata=false and returnMetadata=true).
    vec_no_meta = admin_call(a, host, "qbk-vector-no-meta", "POST", path,
                             payload={"key": "src", "topK": 5, "returnMetadata": False})
    require(vec_no_meta.get("distanceMetric") == "euclidean", "Wrong distanceMetric", reply=vec_no_meta)
    validate_matches(vec_no_meta.get("matches"), VECTOR_ORDER, with_metadata=False)
    require(vec_no_meta["matches"][0]["distance"] == 0.0, "Source vector must have zero self-distance")

    vec_with_meta = admin_call(a, host, "qbk-vector-meta", "POST", path,
                               payload={"key": "src", "topK": 5, "returnMetadata": True})
    require(vec_with_meta.get("distanceMetric") == "euclidean", "Wrong distanceMetric", reply=vec_with_meta)
    validate_matches(vec_with_meta.get("matches"), VECTOR_ORDER, with_metadata=True)

    # 2. Metadata-filtered query.
    filtered = admin_call(a, host, "qbk-filtered", "POST", path,
                          payload={"key": "src", "topK": 5, "filter": {"group": "included"}, "returnMetadata": True})
    require(filtered.get("distanceMetric") == "euclidean", "Wrong distanceMetric", reply=filtered)
    validate_matches(filtered.get("matches"), FILTERED_ORDER, with_metadata=True)

    # 3. Hybrid queries (vector + text clause + metadata filter), with and without metadata.
    hybrid_payload = {
        "key": "src",
        "topK": 3,
        "filter": {"group": "included"},
        "text": {"metadataKey": "body", "text": "ember"},
        "returnMetadata": True,
    }
    hybrid_meta = admin_call(a, host, "qbk-hybrid-meta", "POST", path, payload=hybrid_payload)
    require(hybrid_meta.get("distanceMetric") == "euclidean", "Wrong distanceMetric", reply=hybrid_meta)
    hybrid_keys = [row["key"] for row in hybrid_meta.get("matches", [])]
    require(sorted(hybrid_keys) == sorted(FILTERED_ORDER) and len(hybrid_keys) == len(FILTERED_ORDER),
            "Hybrid queryByKey missed filtered text matches", keys=hybrid_keys)
    validate_matches(hybrid_meta["matches"], hybrid_keys, with_metadata=True, hybrid=True)

    hybrid_no_meta = admin_call(a, host, "qbk-hybrid-no-meta", "POST", path,
                                payload=dict(hybrid_payload, returnMetadata=False))
    require(hybrid_no_meta.get("distanceMetric") == "euclidean", "Wrong distanceMetric", reply=hybrid_no_meta)
    validate_matches(hybrid_no_meta.get("matches"), hybrid_keys, with_metadata=False, hybrid=True)

    # 4. QueryCursor pagination across 3 pages + tampered token + scope change + mutation invalidation.
    page_req = {"key": "src", "topK": 5, "pageSize": 2, "returnMetadata": False}
    p1 = admin_call(a, host, "qbk-page-1", "POST", path, payload=page_req, issue_token="qbk-p1")
    validate_matches(p1.get("matches"), VECTOR_ORDER[:2], with_metadata=False)
    p2 = admin_call(a, host, "qbk-page-2", "POST", path, payload=page_req,
                    use_token="qbk-p1", issue_token="qbk-p2")
    validate_matches(p2.get("matches"), VECTOR_ORDER[2:4], with_metadata=False)
    p3 = admin_call(a, host, "qbk-page-3", "POST", path, payload=page_req, use_token="qbk-p2")
    validate_matches(p3.get("matches"), VECTOR_ORDER[4:], with_metadata=False)

    admin_call(a, host, "qbk-forged-token", "POST", path, expected=400,
               payload=dict(page_req, pageToken="forged-query-cursor"),
               v5_reason="INVALID_PAGE_TOKEN", forbidden=("forged-query-cursor",))
    admin_call(a, host, "qbk-scope-mismatch", "POST", path, expected=400,
               payload=dict(page_req, returnMetadata=True),
               use_token="qbk-p1", v5_reason="INVALID_PAGE_TOKEN")

    # Mutation invalidation: open a fresh cursor, mutate index via SDK, verify cursor fails.
    pre_mut = admin_call(a, host, "qbk-mut-page-1", "POST", path, payload=page_req, issue_token="qbk-mut")
    validate_matches(pre_mut.get("matches"), VECTOR_ORDER[:2], with_metadata=False)
    a.call("qbk-mutate-put", 0, "PutVectors", dict(target, vectors=[MUTATION_ROW]))
    try:
        admin_call(a, host, "qbk-mut-invalidated", "POST", path, expected=400,
                   payload=page_req, use_token="qbk-mut", v5_reason="INVALID_PAGE_TOKEN")
    finally:
        a.call("qbk-mutate-cleanup", 0, "DeleteVectors", dict(target, keys=[MUTATION_ROW["key"]]))

    # 5. Missing source key -> 404 NOT_FOUND.
    admin_call(a, host, "qbk-missing-key", "POST", path, expected=404,
               payload={"key": "absent-source", "topK": 3}, v5_reason="NOT_FOUND")

    # 6. Dual authorization: requires BOTH QueryVectors AND GetVectors.
    both_ok = admin_call(a, host, "qbk-authz-both-allow", "POST", path,
                         payload={"key": "src", "topK": 3, "returnMetadata": False},
                         actor=actors["both"], role="both")
    validate_matches(both_ok.get("matches"), VECTOR_ORDER[:3], with_metadata=False)
    admin_call(a, host, "qbk-authz-query-only-deny", "POST", path, expected=403,
               payload={"key": "src", "topK": 3}, actor=actors["query_only"], role="query_only",
               v5_reason="ACCESS_DENIED", forbidden=("src", "GetVectors", "QueryVectors", "matches"))
    admin_call(a, host, "qbk-authz-reader-only-deny", "POST", path, expected=403,
               payload={"key": "src", "topK": 3}, actor=actors["reader"], role="reader",
               v5_reason="ACCESS_DENIED", forbidden=("src", "GetVectors", "QueryVectors", "matches"))

    deny_get = json.dumps(dict(Version="2012-10-17", Statement=[
        dict(Effect="Deny", Principal="*", Action=["s3vectors:GetVectors"], Resource=index_arn),
    ]))
    a.call("qbk-deny-policy-put", 0, "PutVectorBucketPolicy", dict(parent, policy=deny_get))
    try:
        admin_call(a, host, "qbk-authz-bucket-deny", "POST", path, expected=403,
                   payload={"key": "src", "topK": 3}, actor=actors["both"], role="both",
                   v5_reason="ACCESS_DENIED")
    finally:
        a.call("qbk-deny-policy-del", 0, "DeleteVectorBucketPolicy", parent)

    # 7. Negative validation -> 400 INVALID_REQUEST.
    deep_filter = '{"key":"src","topK":3,"filter":{"value":' + "[" * 33 + "1" + "]" * 33 + "}}"
    invalid_bodies = (
        ("qbk-err-empty-filter", b'{"key":"src","topK":3,"filter":{}}'),
        ("qbk-err-dup-body-key", b'{"key":"src","key":"near-a","topK":3}'),
        ("qbk-err-dup-filter-key", b'{"key":"src","topK":3,"filter":{"$and":[{"group":"included","\\u0067roup":"excluded"}]}}'),
        ("qbk-err-deep-filter", deep_filter.encode()),
        ("qbk-err-unknown-field", b'{"key":"src","topK":3,"queryVector":{"float32":[0.0,0.0]}}'),
        ("qbk-err-nonfinite-num", b'{"key":"src","topK":3,"filter":{"score":1e309}}'),
        ("qbk-err-nan-literal", b'{"key":"src","topK":3,"filter":{"score":NaN}}'),
    )
    for label, body in invalid_bodies:
        admin_call(a, host, label, "POST", path, expected=400, raw_body=body, v5_reason="INVALID_REQUEST")
    admin_call(a, host, "qbk-err-query-param", "POST", path, expected=400,
               payload={"key": "src", "topK": 3}, raw_query="pageSize=1", v5_reason="INVALID_REQUEST")


def check_console_vectors(a, host, main, index, actors):
    prefix = "/rustfs/admin/consoleVectors"

    # GetVectorBucket as root and authorized IAM user; denied for reader without GetVectorBucket.
    bkt = admin_call(a, host, "cv-get-bucket-root", "POST", prefix + "/GetVectorBucket",
                     payload={"vectorBucketName": main["bucket"]})
    vb = bkt.get("vectorBucket")
    require(isinstance(vb, dict) and vb.get("vectorBucketName") == main["bucket"]
            and vb.get("vectorBucketArn") == main["arn"],
            "consoleVectors GetVectorBucket returned wrong bucket", reply=bkt)

    bkt_both = admin_call(a, host, "cv-get-bucket-both", "POST", prefix + "/GetVectorBucket",
                          payload={"vectorBucketName": main["bucket"]},
                          actor=actors["both"], role="both")
    require(bkt_both.get("vectorBucket", {}).get("vectorBucketArn") == main["arn"],
            "consoleVectors GetVectorBucket failed for authorized IAM user", reply=bkt_both)

    admin_call(a, host, "cv-get-bucket-denied", "POST", prefix + "/GetVectorBucket", expected=403,
               payload={"vectorBucketName": main["bucket"]}, actor=actors["reader"], role="reader")

    # GetIndex on management listener.
    idx = admin_call(a, host, "cv-get-index", "POST", prefix + "/GetIndex",
                     payload={"vectorBucketName": main["bucket"], "indexName": INDEX})
    info = idx.get("index")
    require(isinstance(info, dict) and info.get("indexName") == INDEX and info.get("indexArn") == index["arn"]
            and info.get("dimension") == 2 and info.get("distanceMetric") == "euclidean",
            "consoleVectors GetIndex returned unexpected metadata", reply=idx)

    # TagResource / ListTagsForResource / UntagResource through consoleVectors JSON bodies.
    admin_call(a, host, "cv-tag-resource", "POST", prefix + "/TagResource",
               payload={"resourceArn": index["arn"], "tags": {TAG_KEY: TAG_VALUE}})
    listed = admin_call(a, host, "cv-list-tags-after-add", "POST", prefix + "/ListTagsForResource",
                        payload={"resourceArn": index["arn"]})
    expected_tags = dict(index["ownership_tag"], **{TAG_KEY: TAG_VALUE})
    require(listed.get("tags") == expected_tags,
            "consoleVectors ListTagsForResource did not reflect added tag", reply=listed)

    admin_call(a, host, "cv-untag-resource", "POST", prefix + "/UntagResource",
               payload={"resourceArn": index["arn"], "tagKeys": [TAG_KEY]})
    after_untag = admin_call(a, host, "cv-list-tags-after-remove", "POST", prefix + "/ListTagsForResource",
                             payload={"resourceArn": index["arn"]})
    require(after_untag.get("tags") == index["ownership_tag"],
            "consoleVectors UntagResource did not remove tag cleanly", reply=after_untag)

    # Confirm via native S3Vectors SDK that tags match cleanly before cleanup.
    check_tags(a, "cv-native-tags-verify", 0, index)

    # Query strings are forbidden on consoleVectors management routes.
    admin_call(a, host, "cv-err-query-param", "POST", prefix + "/GetVectorBucket", expected=400,
               payload={"vectorBucketName": main["bucket"]}, raw_query="extra=1", v5_reason="INVALID_REQUEST")


def exercise(a, host=None):
    if host:
        from protocol.s3.restart import management_settings

        host.iam_settings = management_settings([host.endpoint.removeprefix("http://")])
        host.start(PHASES[0], settings_override=host.iam_settings)
    else:
        verify(a.data["processes"][0]["request_start"] == 0)

    parent = dict(vectorBucketName=a.name)
    target = dict(parent, indexName=INDEX)
    general_name = a.name + "-general"

    with (ordinary_bucket(a, host, general_name),
          a.fixture(0) as main,
          a.fixture(0, suffix="-peer") as peer,
          a.fixture(0, INDEX) as index):
        # Activate text search on empty index so hybrid queryByKey is immediately ACTIVE.
        meta_reply = a.call("enable-text-field", 0, "UpdateMetadataConfiguration", dict(target, add=ADD))
        require(meta_reply["indexArn"] == index["arn"], "Unexpected UpdateMetadataConfiguration ARN")
        idx_info = a.call("text-field-active", 0, "GetIndex", target)["index"]
        require(idx_info["metadataConfiguration"]["textSearchConfigurations"] == [dict(FIELD, status="ACTIVE")],
                "Text search configuration did not become ACTIVE on empty index")
        a.call("seed-vectors", 0, "PutVectors", dict(target, vectors=ROWS))

        with iam_actors(a, host, main["arn"], index["arn"]) as actors:
            check_capabilities(a, host)
            check_bucket_summaries(a, host, general_name, main, peer, actors)
            check_key_presence(a, host, actors, parent, index["arn"])
            check_query_by_key(a, host, actors, parent, target, index["arn"])
            check_console_vectors(a, host, main, index, actors)

    if host:
        host.stop()


def complete(data):
    return recovery.windows(data, PHASES) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
