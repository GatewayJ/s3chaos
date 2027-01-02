"""Exercise Admin V5 vector endpoints, bucketSummaries and consoleVectors over a real loopback HTTP fixture."""

from contextlib import closing, redirect_stderr
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import math
import os
import re
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

import boto3

from . import activity, admin_v5
from .smoke import VectorMismatch
from .test_activity import ControlsCatalog


ROOT_KEY = "root-fixture-key"
ROOT_SECRET = "root-fixture-secret"
CREATED_TIME = "2026-01-01T00:00:00.123456789Z"


def v5_error(status, reason, message="error"):
    status_name = {
        400: "INVALID_ARGUMENT",
        403: "PERMISSION_DENIED",
        404: "NOT_FOUND",
    }.get(status, "INTERNAL")
    return status, {
        "error": {
            "code": status,
            "status": status_name,
            "message": message,
            "details": [{
                "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                "domain": "admin.rustfs.com",
                "reason": reason,
            }],
        }
    }


def strict_json_loads(raw_bytes):
    def reject_duplicate_keys(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate key")
            obj[k] = v
        return obj

    def reject_constant(token):
        raise ValueError(f"non-finite literal: {token}")

    def check_finite(value):
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("non-finite float")
        if isinstance(value, dict):
            for v in value.values():
                check_finite(v)
        elif isinstance(value, list):
            for v in value:
                check_finite(v)

    text = raw_bytes.decode("utf-8")
    if not text.lstrip().startswith("{"):
        raise ValueError("expected JSON object")
    parsed = json.loads(text, object_pairs_hook=reject_duplicate_keys, parse_constant=reject_constant)
    check_finite(parsed)
    return parsed


def max_depth(value, depth=0):
    if isinstance(value, dict):
        if not value:
            return depth
        return max(max_depth(v, depth + 1) for v in value.values())
    if isinstance(value, list):
        if not value:
            return depth
        return max(max_depth(v, depth + 1) for v in value)
    return depth


class AdminV5Fixture(ControlsCatalog):
    """Combined S3Vectors/S3 botocore fixture and stateful backing for the loopback management HTTP server."""

    def __init__(self, data, endpoint):
        super().__init__()
        self.data = data
        self.endpoint = endpoint
        self.process = SimpleNamespace(poll=lambda: None)
        self.iam_settings = {}
        self.ordinary_buckets = set()
        self.iam_policies = {}
        self.iam_users = {}
        self.user_policies = {}
        self.index_revisions = {}
        self.summary_cursors = {}
        self.query_cursors = {}
        self.issued_tokens = []
        self.issued_secrets = []

    def start(self, label, *, settings_override=None):
        now = time.time_ns()
        self.data["processes"].append(dict(phase=label, pid=77, request_start=0, start_ns=now - 1, ready_ns=now))

    def stop(self):
        now = time.time_ns()
        self.data["processes"][-1].update(returncode=0, signal="SIGTERM", stop_requested_ns=now - 1, stopped_ns=now)

    def _bump_revision(self, bucket, index):
        key = (bucket, index)
        self.index_revisions[key] = self.index_revisions.get(key, 0) + 1

    def execute(self, op, body, url):
        if op == "UpdateMetadataConfiguration":
            name, idx = body["vectorBucketName"], body["indexName"]
            table = self.tables[idx][name]
            fields = [dict(item, status="ACTIVE") for item in body.get("add", {}).get("textSearchConfigurations", [])]
            table["info"]["metadataConfiguration"] = dict(textSearchConfigurations=fields)
            return dict(indexArn=table["info"]["indexArn"])
        if op in ("PutVectors", "DeleteVectors"):
            self._bump_revision(body["vectorBucketName"], body["indexName"])
        return super().execute(op, body, url)

    def s3_client_hook(self, model, params, **kwargs):
        self.count += 1
        bucket = urlsplit(params["url"]).path.strip("/")
        op = model.name
        if op == "CreateBucket":
            self.ordinary_buckets.add(bucket)
            status = 200
        elif op == "DeleteBucket":
            self.ordinary_buckets.discard(bucket)
            status = 204
        else:
            raise AssertionError(f"Unexpected S3 operation in fixture: {op}")
        meta = dict(HTTPStatusCode=status, RequestId=f"s3-req-{self.count}", RetryAttempts=0)
        return SimpleNamespace(status_code=status), dict(ResponseMetadata=meta)

    def client(self, service, **kwargs):
        node = boto3.Session(aws_access_key_id=ROOT_KEY, aws_secret_access_key=ROOT_SECRET,
                             region_name="us-east-1").client(service, **kwargs)
        if service == "s3":
            node.meta.events.register_last("before-call.s3", self.s3_client_hook)
            return node
        node.meta.events.register_last("before-call.s3vectors", self)
        return node

    def authorize_vector(self, access_key, actions, resource):
        if access_key == ROOT_KEY:
            return True
        if access_key not in self.iam_users:
            return False
        # Evaluate bucket policy explicit Deny first (if bucket exists).
        m = re.match(r"^arn:aws:s3vectors:[^:]+::bucket/([^/]+)", resource)
        if m:
            bkt = self.buckets.get(m.group(1))
            if bkt and bkt.get("policy"):
                doc = json.loads(bkt["policy"])
                for stmt in doc.get("Statement", []):
                    if stmt.get("Effect") != "Deny":
                        continue
                    stmt_actions = stmt.get("Action", [])
                    if isinstance(stmt_actions, str):
                        stmt_actions = [stmt_actions]
                    res = stmt.get("Resource")
                    resources = [res] if isinstance(res, str) else list(res or [])
                    if resource in resources and any(a in stmt_actions for a in actions):
                        return False
        # Evaluate attached IAM policies: every required action must be allowed.
        attached = self.user_policies.get(access_key, [])
        for required in actions:
            allowed = False
            for pol_ref in attached:
                doc = self.iam_policies.get(pol_ref)
                if not doc:
                    continue
                for stmt in doc.get("Statement", []):
                    if stmt.get("Effect") != "Allow":
                        continue
                    stmt_actions = stmt.get("Action", [])
                    if isinstance(stmt_actions, str):
                        stmt_actions = [stmt_actions]
                    res = stmt.get("Resource")
                    resources = [res] if isinstance(res, str) else list(res or [])
                    if required in stmt_actions and (resource in resources or "*" in resources):
                        allowed = True
                        break
                if allowed:
                    break
            if not allowed:
                return False
        return True

    def handle_management(self, method, raw_target, headers, body_bytes):
        auth = headers.get("Authorization", "")
        if not auth.startswith("AWS4-HMAC-SHA256 "):
            return v5_error(401, "INVALID_CREDENTIALS")
        cred_match = re.search(r"Credential=([^/]+)/", auth)
        if not cred_match:
            return v5_error(401, "INVALID_CREDENTIALS")
        access_key = cred_match.group(1)

        split = urlsplit(raw_target)
        path, raw_query = split.path, split.query

        if path == "/rustfs/admin/v5/apiCapabilities" and method == "GET":
            return 200, {
                "features": ["BUCKET_KIND_FILTER"],
                "methods": ["CheckVectorKeys", "QueryVectorsByKey", "ListBucketSummaries"],
            }

        if path.startswith("/rustfs/admin/v5/policies") or path.startswith("/rustfs/admin/v5/users"):
            return self._handle_iam(method, path, raw_query, body_bytes)

        if path == "/rustfs/admin/v5/bucketSummaries" and method == "GET":
            return self._handle_bucket_summaries(access_key, raw_query)

        m_check = re.fullmatch(r"/rustfs/admin/v5/vectorBuckets/([^/]+)/indexes/([^/]+)/vectors:checkKeys", path)
        if m_check and method == "POST":
            return self._handle_check_keys(access_key, m_check.group(1), m_check.group(2), raw_query, body_bytes)

        m_qbk = re.fullmatch(r"/rustfs/admin/v5/vectorBuckets/([^/]+)/indexes/([^/]+)/vectors:queryByKey", path)
        if m_qbk and method == "POST":
            return self._handle_query_by_key(access_key, m_qbk.group(1), m_qbk.group(2), raw_query, body_bytes)

        if path.startswith("/rustfs/admin/consoleVectors/") and method == "POST":
            op = path.removeprefix("/rustfs/admin/consoleVectors/")
            return self._handle_console_vector(access_key, op, raw_query, body_bytes)

        return v5_error(404, "NOT_FOUND")

    def _handle_iam(self, method, path, raw_query, body_bytes):
        query = dict(parse_qsl(raw_query, keep_blank_values=True))
        body = json.loads(body_bytes.decode()) if body_bytes else {}
        resource = path.removeprefix("/rustfs/admin/v5/")
        if resource == "policies" and method == "POST":
            ref = "policies/" + query["policyId"]
            self.iam_policies[ref] = body["document"]
            return 200, {"name": ref, "etag": "pol-rev"}
        if resource.startswith("policies/"):
            if method == "GET":
                return 200, {"name": resource, "etag": "pol-rev"}
            if method == "DELETE":
                self.iam_policies.pop(resource, None)
                return 200, {}
        if resource == "users" and method == "POST":
            uid = query["userId"]
            self.iam_users[uid] = body["secretKey"]
            self.issued_secrets.append(body["secretKey"])
            self.user_policies.setdefault(uid, [])
            return 200, {"name": "users/" + uid, "etag": "usr-rev"}
        if resource.endswith(":setAccess") and method == "POST":
            uid = resource.removeprefix("users/").removesuffix(":setAccess")
            self.user_policies[uid] = list(body["policies"])
            return 200, {"name": "users/" + uid, "accessEtag": "acc-rev", "policies": self.user_policies[uid]}
        if resource.startswith("users/"):
            uid = resource.removeprefix("users/")
            if method == "GET":
                if query.get("view") == "DETAIL":
                    return 200, {"name": resource, "accessEtag": "acc-rev", "policies": list(self.user_policies.get(uid, []))}
                return 200, {"name": resource, "etag": "usr-rev"}
            if method == "DELETE":
                self.iam_users.pop(uid, None)
                self.user_policies.pop(uid, None)
                return 200, {}
        return v5_error(404, "NOT_FOUND")

    def _handle_bucket_summaries(self, access_key, raw_query):
        if raw_query and any(part == "" for part in raw_query.split("&")):
            return v5_error(400, "INVALID_REQUEST")
        allowed_keys = {"view", "kind", "prefix", "filter", "orderBy", "pageSize", "pageToken"}
        params = {}
        for k, v in parse_qsl(raw_query, keep_blank_values=True):
            if k not in allowed_keys or k in params:
                return v5_error(400, "INVALID_REQUEST")
            params[k] = v
        kind = params.get("kind")
        if kind is not None and kind not in ("GENERAL", "TABLE", "VECTOR"):
            return v5_error(400, "INVALID_REQUEST")
        view = params.get("view", "FULL")
        if view not in ("BASIC", "FULL", "CATALOG"):
            return v5_error(400, "INVALID_REQUEST")
        order = params.get("orderBy", "name")
        if kind == "VECTOR":
            if view == "CATALOG" or order not in ("name", "name asc", "bucket", "bucket asc") or "filter" in params:
                return v5_error(400, "INVALID_REQUEST")
            if not self.authorize_vector(access_key, ["s3vectors:ListVectorBuckets"], "*"):
                return v5_error(403, "ACCESS_DENIED")
            prefix = params.get("prefix", "")
            page_size = int(params.get("pageSize", "50"))
            scope = (access_key, kind, view, prefix, order)
            start = 0
            if "pageToken" in params:
                cursor = self.summary_cursors.get(params["pageToken"])
                if not cursor or cursor[0] != scope:
                    return v5_error(400, "INVALID_PAGE_TOKEN", "Invalid page token.")
                start = cursor[1]
            names = sorted(b for b in self.buckets if b.startswith(prefix))
            batch = names[start:start + page_size]
            rows = [{
                "name": f"vectorBuckets/{b}",
                "bucket": b,
                "kind": "VECTOR",
                "arn": self.buckets[b]["vectorBucketArn"],
                "createTime": CREATED_TIME,
            } for b in batch]
            reply = {"bucketSummaries": rows}
            if start + page_size < len(names):
                tok = "vs-" + uuid4().hex
                self.summary_cursors[tok] = (scope, start + page_size)
                self.issued_tokens.append(tok)
                reply["nextPageToken"] = tok
            return 200, reply
        if "prefix" in params:
            return v5_error(400, "INVALID_REQUEST")
        rows = [{
            "name": f"buckets/{b}",
            "bucket": b,
            "kind": "GENERAL",
            "createTime": CREATED_TIME,
        } for b in sorted(self.ordinary_buckets)]
        return 200, {"bucketSummaries": rows}

    def _handle_check_keys(self, access_key, bucket, index, raw_query, body_bytes):
        if raw_query:
            return v5_error(400, "INVALID_REQUEST")
        try:
            body = strict_json_loads(body_bytes)
        except ValueError:
            return v5_error(400, "INVALID_REQUEST")
        if set(body) != {"keys"}:
            return v5_error(400, "INVALID_REQUEST")
        keys = body["keys"]
        if (not isinstance(keys, list) or not (1 <= len(keys) <= 500)
                or any(not isinstance(k, str) or not k for k in keys)
                or len(set(keys)) != len(keys)):
            return v5_error(400, "INVALID_REQUEST")
        arn = f"arn:aws:s3vectors:us-east-1::bucket/{bucket}/index/{index}"
        if not self.authorize_vector(access_key, ["s3vectors:GetVectors"], arn):
            return v5_error(403, "ACCESS_DENIED")
        table = self.tables.get(index, {}).get(bucket)
        if not table:
            return v5_error(404, "NOT_FOUND")
        rows = table["rows"]
        return 200, {"present": [k in rows for k in keys]}

    def _handle_query_by_key(self, access_key, bucket, index, raw_query, body_bytes):
        if raw_query:
            return v5_error(400, "INVALID_REQUEST")
        try:
            body = strict_json_loads(body_bytes)
        except ValueError:
            return v5_error(400, "INVALID_REQUEST")
        allowed = {"key", "topK", "filter", "text", "returnMetadata", "pageSize", "pageToken"}
        if not set(body) <= allowed or "key" not in body or "topK" not in body:
            return v5_error(400, "INVALID_REQUEST")
        key = body["key"]
        top_k = body["topK"]
        if not isinstance(key, str) or not key or type(top_k) is not int or not (1 <= top_k <= 10000):
            return v5_error(400, "INVALID_REQUEST")
        filt = body.get("filter")
        if "filter" in body:
            if not isinstance(filt, dict) or not filt or max_depth(filt) > 32:
                return v5_error(400, "INVALID_REQUEST")
        text = body.get("text")
        if "text" in body:
            if (not isinstance(text, dict) or set(text) != {"metadataKey", "text"}
                    or not isinstance(text["metadataKey"], str) or not isinstance(text["text"], str)):
                return v5_error(400, "INVALID_REQUEST")
        return_meta = body.get("returnMetadata", False)
        if type(return_meta) is not bool:
            return v5_error(400, "INVALID_REQUEST")
        page_size = body.get("pageSize", 0)
        if type(page_size) is not int or page_size < 0:
            return v5_error(400, "INVALID_REQUEST")
        limit = 50 if page_size == 0 else min(page_size, 500)
        page_token = body.get("pageToken")
        if "pageToken" in body and not isinstance(page_token, str):
            return v5_error(400, "INVALID_REQUEST")

        # Scope-check token before existence/execution (matches PageScope::decode in vector_query_v5.rs).
        scope = json.dumps({
            "caller": access_key, "bucket": bucket, "index": index,
            "key": key, "topK": top_k, "filter": filt, "text": text, "returnMetadata": return_meta,
        }, sort_keys=True)
        offset = 0
        expected_rev = None
        if page_token is not None:
            saved = self.query_cursors.get(page_token)
            if not saved or saved["scope"] != scope:
                return v5_error(400, "INVALID_PAGE_TOKEN", "Invalid page token.")
            offset = saved["offset"]
            expected_rev = saved["rev"]

        arn = f"arn:aws:s3vectors:us-east-1::bucket/{bucket}/index/{index}"
        if not self.authorize_vector(access_key, ["s3vectors:GetVectors", "s3vectors:QueryVectors"], arn):
            return v5_error(403, "ACCESS_DENIED")
        table = self.tables.get(index, {}).get(bucket)
        if not table or key not in table["rows"]:
            return v5_error(404, "NOT_FOUND")
        current_rev = self.index_revisions.get((bucket, index), 0)
        if expected_rev is not None and expected_rev != current_rev:
            return v5_error(400, "INVALID_PAGE_TOKEN", "Query snapshot changed.")

        src_vec = table["rows"][key]["data"]["float32"]
        candidates = []
        for row in table["rows"].values():
            meta = row.get("metadata") or {}
            if filt and any(meta.get(k) != v for k, v in filt.items()):
                continue
            vec = row["data"]["float32"]
            dist = sum((a - b) ** 2 for a, b in zip(src_vec, vec))
            entry = {"key": row["key"], "distance": float(dist)}
            if text is not None:
                field_val = str(meta.get(text["metadataKey"], ""))
                if text["text"] not in field_val:
                    continue
                entry["bm25"] = round(1.5 / (1 + len(field_val.split())), 6)
            if return_meta:
                entry["metadata"] = deepcopy(meta)
            candidates.append(entry)

        candidates.sort(key=lambda r: (r["distance"], r["key"]))
        if text is not None:
            by_bm25 = sorted(candidates, key=lambda r: (-r["bm25"], r["key"]))
            bm25_rank = {r["key"]: i + 1 for i, r in enumerate(by_bm25)}
            for i, row in enumerate(candidates):
                row["fused"] = round(1.0 / (60 + i + 1) + 1.0 / (60 + bm25_rank[row["key"]]), 8)
            candidates.sort(key=lambda r: (-r["fused"], r["key"]))

        ranked = candidates[:top_k]
        page = ranked[offset:offset + limit]
        reply = {"matches": page, "distanceMetric": table["info"]["distanceMetric"]}
        if offset + limit < len(ranked):
            tok = "qk-" + uuid4().hex
            self.query_cursors[tok] = {"scope": scope, "rev": current_rev, "offset": offset + limit}
            self.issued_tokens.append(tok)
            reply["nextPageToken"] = tok
        return 200, reply

    def _handle_console_vector(self, access_key, op, raw_query, body_bytes):
        if raw_query:
            return v5_error(400, "INVALID_REQUEST")
        body = json.loads(body_bytes.decode()) if body_bytes else {}
        if op == "GetVectorBucket":
            name = body["vectorBucketName"]
            arn = f"arn:aws:s3vectors:us-east-1::bucket/{name}"
            if not self.authorize_vector(access_key, ["s3vectors:GetVectorBucket"], arn):
                return 403, {"message": "AccessDenied"}
            bkt = self.buckets.get(name)
            if not bkt:
                return 404, {"message": "NotFound"}
            return 200, {"vectorBucket": dict(bkt)}
        if op == "GetIndex":
            name, idx = body["vectorBucketName"], body["indexName"]
            arn = f"arn:aws:s3vectors:us-east-1::bucket/{name}/index/{idx}"
            if not self.authorize_vector(access_key, ["s3vectors:GetIndex"], arn):
                return 403, {"message": "AccessDenied"}
            table = self.tables.get(idx, {}).get(name)
            if not table:
                return 404, {"message": "NotFound"}
            return 200, {"index": dict(table["info"])}
        if op in ("TagResource", "ListTagsForResource", "UntagResource"):
            arn = body["resourceArn"]
            if not self.authorize_vector(access_key, [f"s3vectors:{op}"], arn):
                return 403, {"message": "AccessDenied"}
            tags = self.tags.setdefault(arn, {})
            if op == "TagResource":
                tags.update(body["tags"])
                return 200, {}
            if op == "UntagResource":
                for k in body["tagKeys"]:
                    tags.pop(k, None)
                return 200, {}
            return 200, {"tags": dict(tags)}
        return v5_error(400, "INVALID_REQUEST")


def start_management_server(fixture):
    class Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""
            status, payload = fixture.handle_management(method, self.path, self.headers, body)
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_PATCH(self):
            self._dispatch("PATCH")

        def do_DELETE(self):
            self._dispatch("DELETE")

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"127.0.0.1:{server.server_port}"


def archive():
    data = dict(case=admin_v5.CASE, status="failed", processes=[], binary_sha256="e" * 64)
    sdk = boto3.Session(aws_access_key_id=ROOT_KEY, aws_secret_access_key=ROOT_SECRET, region_name="us-east-1")
    with (redirect_stderr(io.StringIO()),
          closing(sdk.client("s3vectors", endpoint_url="http://127.0.0.1:9988")) as node):
        host = AdminV5Fixture(data, node.meta.endpoint_url)
        node.meta.events.register_last("before-call.s3vectors", host)
        server, mgmt_addr = start_management_server(host)
        try:
            def run_case(a):
                admin_v5.exercise(a, host)
                data["private_disks_removed"] = True

            env = {
                "AWS_ACCESS_KEY_ID": ROOT_KEY,
                "AWS_SECRET_ACCESS_KEY": ROOT_SECRET,
                "AWS_DEFAULT_REGION": "us-east-1",
                "NO_PROXY": "*",
            }
            with (patch.dict(os.environ, env, clear=False),
                  patch("protocol.s3.restart.management_settings",
                        return_value=dict(RUSTFS_CONSOLE_ADDRESS=mgmt_addr, RUSTFS_ADMIN_LEGACY_ON_S3="false")),
                  patch.object(boto3, "client", host.client)):
                activity.run([node], data, admin_v5.PREFIX, run_case, admin_v5.complete, count=1)
        finally:
            server.shutdown()
            server.server_close()
    return json.loads(json.dumps(data)), host


class AdminV5Tests(unittest.TestCase):
    def test_end_to_end_and_no_secret_or_token_leakage(self):
        data, fixture = archive()
        self.assertEqual(data["status"], "passed", (data.get("failure"), list(data["checks"])[-5:]))
        self.assertTrue(admin_v5.complete(data))
        serialized = json.dumps(data)
        self.assertNotIn("secretKey", serialized)
        self.assertNotIn(ROOT_SECRET, serialized)
        for secret in fixture.issued_secrets:
            self.assertNotIn(secret, serialized)
        self.assertTrue(fixture.issued_tokens)
        for token in fixture.issued_tokens:
            self.assertNotIn(token, serialized)

    def test_offline_inspector_rejects_tampered_evidence(self):
        data, _ = archive()
        self.assertTrue(admin_v5.complete(data))

        # Capability regression.
        altered = deepcopy(data)
        altered["checks"]["v5-capabilities"]["result"]["response"]["features"] = []
        self.assertFalse(admin_v5.complete(altered))

        # bucketSummaries kind=VECTOR and kind=GENERAL tampering.
        altered = deepcopy(data)
        altered["checks"]["summaries-vector-p1"]["result"]["response"]["bucketSummaries"][0]["kind"] = "GENERAL"
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["summaries-vector-p1"]["result"]["response"]["bucketSummaries"][0]["createTime"] = "not-a-time"
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["summaries-vector-p1"]["result"]["response"]["nextPageToken"] = "leaked-token"
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["summaries-general"]["result"]["response"]["bucketSummaries"].append(
            {"name": "buckets/" + data["bucket"], "bucket": data["bucket"], "kind": "GENERAL", "createTime": CREATED_TIME})
        self.assertFalse(admin_v5.complete(altered))

        # checkKeys order, 500-key boundary and authz checks.
        altered = deepcopy(data)
        altered["checks"]["check-keys-mixed"]["result"]["response"]["present"][1] = False
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["check-keys-500"]["result"]["response"]["present"].pop()
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["check-keys-query-only-deny"]["result"]["http_status"] = 200
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["check-keys-query-only-deny"]["result"]["response"]["error"]["message"] = "missing GetVectors"
        self.assertFalse(admin_v5.complete(altered))

        # queryByKey ranking, metadata suppression, hybrid scores, cursor invalidation and dual authz.
        altered = deepcopy(data)
        altered["checks"]["qbk-vector-no-meta"]["result"]["response"]["matches"][0]["metadata"] = {"group": "source"}
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["qbk-vector-meta"]["result"]["response"]["matches"][0]["data"] = {"float32": [0.0, 0.0]}
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        del altered["checks"]["qbk-hybrid-meta"]["result"]["response"]["matches"][0]["fused"]
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["qbk-mut-invalidated"]["result"]["response"]["error"]["details"][0]["reason"] = "INVALID_REQUEST"
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["qbk-forged-token"]["result"]["response"]["error"]["message"] = "bad forged-query-cursor"
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["qbk-authz-query-only-deny"]["result"]["actor_sha256"] = "0" * 64
        self.assertFalse(admin_v5.complete(altered))

        # consoleVectors tag removal and IAM probes.
        altered = deepcopy(data)
        altered["checks"]["cv-list-tags-after-remove"]["result"]["response"]["tags"][admin_v5.TAG_KEY] = admin_v5.TAG_VALUE
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["iam"]["result"]["probes"].pop()
        self.assertFalse(admin_v5.complete(altered))

        # Management listener isolation and timestamp ordering.
        altered = deepcopy(data)
        altered["management"] = altered["endpoints"][0]
        self.assertFalse(admin_v5.complete(altered))

        altered = deepcopy(data)
        altered["checks"]["qbk-page-2"]["result"]["sent_ns"] = altered["checks"]["qbk-page-1"]["result"]["sent_ns"] - 1
        self.assertFalse(admin_v5.complete(altered))

        # Dropping any negative validation check fails offline replay.
        for key in ("qbk-err-deep-filter", "check-keys-501", "summaries-err-duplicate-kind", "cv-err-query-param",
                    "general-bucket"):
            altered = deepcopy(data)
            del altered["checks"][key]
            self.assertFalse(admin_v5.complete(altered), f"Expected failure when dropping {key}")

    def test_helper_invariants(self):
        admin_v5.check_rfc3339("2026-01-01T00:00:00Z")
        admin_v5.check_rfc3339("2026-01-01T00:00:00.123456789Z")
        with self.assertRaises(VectorMismatch):
            admin_v5.check_rfc3339("2026-01-01")
        with self.assertRaises(ValueError):
            admin_v5.user_policy("arn:bucket", "arn:index", "unknown")
