"""Exercise real SDK serialization and check rejection of inconsistent archived vector evidence."""

from contextlib import ExitStack, closing, redirect_stderr
from copy import deepcopy
import io
import json
from threading import Lock, current_thread, main_thread
from urllib.parse import parse_qs, unquote
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import time
import unittest

import boto3
from botocore.awsrequest import AWSResponse

from . import activity, concurrency, controls, retirement, sessions
from .test_lifecycle import Catalog
from .smoke import VectorMismatch


class ConcurrentCatalog(Catalog):
    def __init__(self):
        super().__init__()
        self.lock = Lock()

    def __call__(self, **kwargs):
        if current_thread() is not main_thread():
            time.sleep(.01)
        with self.lock:
            return super().__call__(**kwargs)

    def execute(self, op, body, url):
        name = body.get("vectorBucketName")
        if op == "CreateIndex" and name in self.indexes:
            return 409
        if op == "ListVectorBuckets":
            body.setdefault("maxResults", 500)
        reply = super().execute(op, body, url)
        if op == "QueryVectors" and isinstance(reply, dict):
            rows = sorted(reply["vectors"], key=lambda row: (row["distance"], row["key"]))
            reply["vectors"] = rows[:body["topK"]]
        return reply


def _resource_matches(pattern, arn):
    return pattern == arn or (pattern.endswith("/*") and arn.startswith(pattern[:-1]))


def _condition_matches(condition, context):
    if not condition:
        return True
    for op, pairs in condition.items():
        for key, expected in pairs.items():
            actual = context.get(key)
            if op in ("StringEquals", "ArnEquals"):
                values = expected if isinstance(expected, list) else [expected]
                if not actual or not any(v in values for v in actual):
                    return False
            elif op == "ForAllValues:StringEquals":
                allowed = set(expected if isinstance(expected, list) else [expected])
                if actual and not set(actual).issubset(allowed):
                    return False
            elif op == "Null":
                want_null = str(expected).lower() == "true"
                if bool(not actual) != want_null:
                    return False
            else:
                return False
    return True


def _non_exact_principal(principal):
    if principal == "*":
        return True
    if isinstance(principal, dict) and "AWS" in principal:
        aws = principal["AWS"]
        items = aws if isinstance(aws, list) else [aws]
        return any(not isinstance(item, str) or not item or "*" in item or "?" in item for item in items)
    return False


class ControlsCatalog(ConcurrentCatalog):
    def __init__(self):
        super().__init__()
        self.tables = {}

    def _abac_context(self, op, bucket_name, resource_arn, body, url):
        ctx = {}
        bucket_arn = f"arn:aws:s3vectors:us-east-1::bucket/{bucket_name}"
        for k, v in self.tags.get(bucket_arn, {}).items():
            ctx[f"s3vectors:VectorBucketTag/{k}"] = [v]
        if resource_arn in self.tags:
            for k, v in self.tags[resource_arn].items():
                ctx[f"aws:ResourceTag/{k}"] = [v]
        req_tags = body.get("tags") if op in ("CreateIndex", "CreateVectorBucket", "TagResource") else None
        if req_tags:
            ctx["aws:TagKeys"] = list(req_tags.keys())
            for k, v in req_tags.items():
                ctx[f"aws:RequestTag/{k}"] = [v]
        if op == "UntagResource":
            ctx["aws:TagKeys"] = parse_qs(url.query).get("tagKeys", [])
        enc = body.get("encryptionConfiguration")
        if enc:
            ctx["s3vectors:sseType"] = [enc.get("sseType", "AES256")]
            if "kmsKeyArn" in enc:
                ctx["s3vectors:kmsKeyArn"] = [enc["kmsKeyArn"]]
        elif op == "CreateIndex" and bucket_name in self.buckets:
            b_enc = self.buckets[bucket_name].get("encryptionConfiguration")
            if b_enc:
                ctx["s3vectors:sseType"] = [b_enc.get("sseType", "AES256")]
                if "kmsKeyArn" in b_enc:
                    ctx["s3vectors:kmsKeyArn"] = [b_enc["kmsKeyArn"]]
        return ctx

    def _policy_denies(self, bucket_name, op, resource_arn, body, url):
        bucket = self.buckets.get(bucket_name)
        if not bucket or "policy" not in bucket:
            return False
        ctx = self._abac_context(op, bucket_name, resource_arn, body, url)
        for rule in json.loads(bucket["policy"]).get("Statement", []):
            if rule.get("Effect") != "Deny":
                continue
            actions = rule["Action"] if isinstance(rule["Action"], list) else [rule["Action"]]
            if "s3vectors:" + op not in actions:
                continue
            resources = rule["Resource"] if isinstance(rule["Resource"], list) else [rule["Resource"]]
            if any(_resource_matches(res, resource_arn) for res in resources) and _condition_matches(
                    rule.get("Condition"), ctx):
                return True
        return False

    def execute(self, op, body, url):
        name = body.get("vectorBucketName")
        if op == "PutVectorBucketPolicy":
            raw = body.get("policy", "")
            if len(raw.encode("utf-8")) > 20480:
                return 400
            doc = json.loads(raw)
            if any(stmt.get("Effect") == "Allow" and _non_exact_principal(stmt.get("Principal"))
                   for stmt in doc.get("Statement", [])):
                return 403
            return super().execute(op, body, url)
        if op == "CreateVectorBucket":
            result = super().execute(op, body, url)
            self.buckets[name]["encryptionConfiguration"] = body.get("encryptionConfiguration")
            return result
        if op == "ListIndexes":
            return dict(indexes=[self.tables[k][name]["info"] for k in sorted(self.tables)])
        arn = body.get("indexArn", unquote(url.path[6:]) if url.path.startswith("/tags/") else "")
        if "/index/" in arn:
            name, index = arn.split(":bucket/")[1].split("/index/")
            body = dict(body, vectorBucketName=name, indexName=index)
        if "indexName" not in body:
            return super().execute(op, body, url)
        index = body["indexName"]
        index_arn = f"arn:aws:s3vectors:us-east-1::bucket/{name}/index/{index}"
        self.indexes = self.tables.get(index, {})
        if op == "CreateIndex":
            if self._policy_denies(name, op, index_arn, body, url):
                return 403
            result = super().execute(op, body, url)
            self.tables[index] = self.indexes
            self.indexes[name]["info"].update(creationTime="2026-01-01T00:00:00Z",
                                             encryptionConfiguration=controls.ENCRYPTION)
            return result
        if index not in self.tables:
            return 404
        if self._policy_denies(name, op, index_arn, body, url):
            return 403
        if op == "DeleteIndex":
            del self.tables[index]
        entry = self.indexes[name]
        info, rows = entry["info"], entry["rows"]
        if op == "UpdateMetadataConfiguration" and "delete" in body:
            metadata = info["metadataConfiguration"]
            metadata["textSearchConfigurations"] = [f for f in metadata["textSearchConfigurations"]
                                                    if f["metadataKey"] != "body"]
            return dict(indexArn=info["indexArn"])
        if op == "QueryVectors" and "queryTexts" in body:
            field = body["queryTexts"][0]["metadataKey"]
            if not any(f["metadataKey"] == field for f in info["metadataConfiguration"]["textSearchConfigurations"]):
                return 400
            score = dict(bm25Scores=[dict(metadataKey=field, score=1.0)])
            return dict(distanceMetric="euclidean",
                        vectors=[dict(key=row["key"], metadata=row["metadata"], scores=score)
                                 for row in rows.values() if row["metadata"][field] == "river"])
        saved_policy = self.buckets[name].pop("policy", None) if name in self.buckets else None
        try:
            return super().execute(op, body, url)
        finally:
            if saved_policy is not None and name in self.buckets:
                self.buckets[name]["policy"] = saved_policy


class SessionsCatalog(ControlsCatalog):
    def __init__(self):
        super().__init__()
        self.claims = {}
        self.statements = {}
        self.who = None

    def issue(self, request, **kwargs):
        fields = parse_qs(request.body)
        role = fields["RoleSessionName"][0].removeprefix("vectors-")
        statements = json.loads(fields["Policy"][0])["Statement"]
        self.claims[role] = statements[0]
        if hasattr(self, "statements"):
            self.statements[role] = statements
        expires = (datetime.now(timezone.utc) + timedelta(seconds=900)).isoformat()
        body = (f"<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>access-{role}</AccessKeyId>"
                f"<SecretAccessKey>private-credential</SecretAccessKey><SessionToken>session-token</SessionToken>"
                f"<Expiration>{expires}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>")

        class Raw:
            def stream(self):
                yield body.encode()

        return AWSResponse(request.url, 200, {"x-amz-request-id": f"granted-{role}"}, Raw())

    def client(self, service, **kwargs):
        sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture")
        client = sdk.client(service, **kwargs)
        if service == "sts":
            client.meta.events.register("before-send.sts.AssumeRole", self.issue)
        else:
            def session(**event):
                self.who = kwargs["aws_access_key_id"].removeprefix("access-")
                try:
                    return self(**event)
                finally:
                    self.who = None

            client.meta.events.register_last("before-call.s3vectors", session)
        return client

    def _session_allows(self, statements, action, resource_arn, ctx):
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
            if action not in actions:
                continue
            resources = stmt["Resource"] if isinstance(stmt["Resource"], list) else [stmt["Resource"]]
            if any(_resource_matches(res, resource_arn) for res in resources) and _condition_matches(
                    stmt.get("Condition"), ctx):
                return True
        return False

    def execute(self, op, body, url):
        if not self.who:
            return super().execute(op, body, url)
        statements = self.statements[self.who]
        name = body.get("vectorBucketName", "")
        index = body.get("indexName", "")
        arn = body.get("indexArn", unquote(url.path[6:]) if url.path.startswith("/tags/") else "")
        if "/index/" in arn:
            name, index = arn.split(":bucket/")[1].split("/index/")
            resource_arn = arn
        elif name and index:
            resource_arn = f"arn:aws:s3vectors:us-east-1::bucket/{name}/index/{index}"
        elif name:
            resource_arn = f"arn:aws:s3vectors:us-east-1::bucket/{name}"
        else:
            resource_arn = ""
        required = ["s3vectors:" + op]
        if op == "QueryVectors" and (body.get("returnMetadata") or body.get("queryTexts") or body.get("filter")):
            required.append("s3vectors:GetVectors")
        if op == "ListVectors" and (body.get("returnData") or body.get("returnMetadata")):
            required.append("s3vectors:GetVectors")
        if op == "CreateIndex" and body.get("tags"):
            required.append("s3vectors:TagResource")
        ctx = self._abac_context(op, name, resource_arn, body, url)
        if not all(self._session_allows(statements, act, resource_arn, ctx) for act in required):
            return 403
        reply = super().execute(op, body, url)
        if isinstance(reply, dict) and op == "QueryVectors" and not body.get("returnMetadata"):
            for row in reply["vectors"]:
                row.pop("metadata", None)
        if isinstance(reply, dict) and op == "ListVectors":
            rows = []
            for row in reply["vectors"]:
                item = {"key": row["key"]}
                if body.get("returnData"):
                    item["data"] = row["data"]
                if body.get("returnMetadata"):
                    item["metadata"] = row["metadata"]
                rows.append(item)
            reply["vectors"] = rows
        if op == "ListVectors" and body.get("maxResults") == 1:
            if "nextToken" not in body:
                return dict(vectors=reply["vectors"][:1], nextToken="private-cursor")
            if self.who != "read":
                return 400
            return dict(vectors=reply["vectors"][1:])
        return reply


class RetirementCatalog(ControlsCatalog):
    def __init__(self, delete_first):
        super().__init__()
        self.delete_first = delete_first
        self.index_cursors = {}

    def __call__(self, **kwargs):
        op = kwargs["model"].name
        if current_thread() is not main_thread() and op == ("CreateIndex" if self.delete_first else "DeleteVectorBucket"):
            time.sleep(.01)
        return super().__call__(**kwargs)

    def execute(self, op, body, url):
        name = body.get("vectorBucketName")
        if op == "CreateIndex" and name not in self.buckets:
            return 404
        if op == "ListIndexes" and "maxResults" in body:
            previous = self.index_cursors.get(body.get("nextToken"), "")
            names = sorted(k for k in self.tables if k.startswith(body["prefix"]) and k > previous)
            response = dict(indexes=[self.tables[names[0]][name]["info"]])
            if len(names) > 1:
                token = str(self.count)
                self.index_cursors[token] = names[0]
                response["nextToken"] = token
            return response
        if op == "QueryVectors" and "queryTexts" in body:
            return 400
        result = super().execute(op, body, url)
        if op == "CreateVectorBucket":
            self.buckets[name]["creationTime"] = f"2026-01-01T00:00:00.{self.count:06}Z"
        if op == "UpdateMetadataConfiguration":
            info = self.indexes[name]["info"]
            info["metadataConfiguration"]["textSearchConfigurations"][0]["status"] = "BUILDING"
        return result


def archive(module, backend):
    with ExitStack() as stack, redirect_stderr(io.StringIO()):
        sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
        nodes = [stack.enter_context(closing(sdk.client("s3vectors", endpoint_url=f"http://node{i}:9000")))
                 for i in range(4)]
        for node in nodes:
            node.meta.events.register_last("before-call.s3vectors", backend)
        report = dict(case=module.CASE, status="failed")
        activity.run(nodes, report, module.PREFIX, module.exercise, module.complete)
        return json.loads(json.dumps(report))


class ActivityTests(unittest.TestCase):
    def assert_archive(self, module, result):
        self.assertEqual(result["status"], "passed", (result.get("failure"), result["requests"][-5:]))
        self.assertTrue(module.complete(result))
        for field in ("request_id", "body_sha256", "start_ns", "http_status", "node", "retries", "operation"):
            with self.subTest(field=field):
                changed = deepcopy(result)
                del changed["requests"][0][field]
                self.assertFalse(module.complete(changed))
        changed = deepcopy(result)
        changed["resources"][-1]["ownership_tag"] = changed["resources"][0]["ownership_tag"]
        self.assertFalse(module.complete(changed))
        for index in range(len(result["requests"])):
            with self.subTest(index=index):
                history = list(result["requests"])
                history[index] = dict(history[index], body_sha256="0"*64)
                self.assertFalse(module.complete(dict(result, requests=history)))
        for key in result["checks"]:
            with self.subTest(key=key):
                checks = dict(result["checks"])
                del checks[key]
                self.assertFalse(module.complete(dict(result, checks=checks)))

    def test_reader_and_final_state_must_agree_on_write_order(self):
        def by_key(*keys):
            return {key: {"key": key} for key in keys}

        before, put, deleted = by_key("old"), by_key("old", "new"), {}
        put_last, delete_last = by_key("new", "shared"), by_key("new")
        for final, allowed, impossible in ((put_last, deleted, put), (delete_last, put, deleted)):
            args = final, before, put, deleted, put_last, delete_last
            concurrency.check_interleaving(list(allowed.values()), *args)
            with self.assertRaises(VectorMismatch):
                concurrency.check_interleaving(list(impossible.values()), *args)

    @patch.object(retirement, "OLD_SIZE", 17)
    @patch.object(retirement, "OLD_KEYS", ["row-0000", "row-0016", "late"])
    def test_build_finishing_before_retirement_is_a_clean_failure(self):
        backend = RetirementCatalog(True)
        with patch.object(retirement, "check_build", side_effect=[None, VectorMismatch("build already finished")]):
            report = archive(retirement, backend)
        self.assertEqual(report["status"], "failed")
        self.assertEqual((backend.buckets, backend.tables, backend.tags), ({}, {}, {}))

    def test_concurrent_receipts(self):
        catalog = ConcurrentCatalog()
        result = archive(concurrency, catalog)
        self.assert_archive(concurrency, result)
        self.assertEqual((catalog.buckets, catalog.indexes, catalog.tags), ({}, {}, {}))
        for key, pos in (("batch-winner", 0), ("reader-writer-delete", 2), ("both-batches-2-get", 0),
                         ("mode-writer-reader", 2), ("new-session-3-list", 0), ("reinserted-1-query", 0)):
            changed = deepcopy(result)
            changed["checks"][key]["result"][pos]["response"]["vectors"][0]["metadata"]["group"] = "torn"
            self.assertFalse(concurrency.complete(changed))
        for key in ("reader-writer-delete", "mode-writer-reader", "batch-writers"):
            changed = deepcopy(result)
            ids = {item["request_id"] for item in result["checks"][key]["result"]}
            group = [r for r in changed["requests"] if r["request_id"] in ids]
            group[0]["end_ns"] = group[-1]["start_ns"]
            self.assertFalse(concurrency.complete(changed))

    def test_missing_conflict_fails_and_removes_our_bucket(self):
        class Defect(ConcurrentCatalog):
            def execute(self, op, body, url):
                reply = super().execute(op, body, url)
                return {} if op == "CreateIndex" and reply == 409 else reply

        backend = Defect()
        report = archive(concurrency, backend)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["cleanup"], "passed")
        self.assertEqual((backend.buckets, backend.indexes, backend.tags), ({}, {}, {}))

    def test_controls_receipts(self):
        backend = ControlsCatalog()
        result = archive(controls, backend)
        self.assert_archive(controls, result)
        self.assertEqual((backend.buckets, backend.tables, backend.tags), ({}, {}, {}))
        self.assertEqual(len(controls.oversized_policy("arn:aws:s3vectors:us-east-1::bucket/b/index/i").encode()), 20481)
        for name in ("bucket-1", "created-other", "new-tag", "remaining-tags-2", "policy-0", "replace-and-read",
                     "title-still-active", "retained-fields-1", "survivor-1-get", "policy-unchanged",
                     "bucket-tag-allowed", "untag-cleaned"):
            with self.subTest(name=name):
                changed = deepcopy(result)
                changed["checks"][name]["result"][-1]["response"] = {}
                self.assertFalse(controls.complete(changed))
        for rejected in ("reject-public-star", "reject-public-aws-star", "reject-public-wildcard",
                         "reject-oversized-policy", "bucket-tag-denied", "denied-request-tag",
                         "denied-untag-key", "denied-inherited-sse", "denied-kms-arn"):
            with self.subTest(rejected=rejected):
                changed = deepcopy(result)
                changed["checks"][rejected]["result"][0]["http_status"] = 200
                self.assertFalse(controls.complete(changed))
        changed = deepcopy(result)
        event = next(r for r in changed["requests"] if r["operation"] == "UntagResource")
        event.pop("query_sha256")
        self.assertFalse(controls.complete(changed))

    def test_sts_session_evidence(self):
        backend = SessionsCatalog()
        with patch("boto3.client", side_effect=backend.client):
            result = archive(sessions, backend)
        self.assert_archive(sessions, result)
        self.assertEqual((backend.buckets, backend.tables, backend.tags), ({}, {}, {}))
        for hidden in ("access-read", "private-credential", "session-token", "private-cursor"):
            self.assertNotIn(hidden, json.dumps(result))
        for event in [r for r in result["requests"] if r.get("session_id")]:
            with self.subTest(operation=event["operation"]):
                original = event["session_id"]
                event["session_id"] = "a"*64
                self.assertFalse(sessions.complete(result))
                event["session_id"] = original
        changed = deepcopy(result)
        changed["checks"]["list-keys-only"]["result"][0]["response"]["vectors"][0]["metadata"] = {"leaked": True}
        self.assertFalse(sessions.complete(changed))
        for denied in ("list-denied-data", "list-denied-meta", "list-denied-both",
                       "create-missing-tag-perm", "create-wrong-bucket-tag",
                       "create-wrong-req-tag", "create-extra-tag-key"):
            with self.subTest(denied=denied):
                changed = deepcopy(result)
                changed["checks"][denied]["result"][0]["http_status"] = 200
                self.assertFalse(sessions.complete(changed))
        changed = deepcopy(result)
        changed["checks"]["create-abac-ok"]["result"][0]["response"]["indexArn"] = "arn:wrong"
        self.assertFalse(sessions.complete(changed))
        changed = deepcopy(result)
        first, second = [e for e in changed["requests"] if e["operation"] == "AssumeRole"][:2]
        second["issued_session"] = first["issued_session"]
        self.assertFalse(sessions.complete(changed))

    @patch.object(retirement, "OLD_SIZE", 17)
    @patch.object(retirement, "OLD_KEYS", ["row-0000", "row-0016", "late"])
    def test_both_bucket_race_orders(self):
        for delete_first in (True, False):
            backend = RetirementCatalog(delete_first)
            result = archive(retirement, backend)
            self.assert_archive(retirement, result)
            self.assertEqual((backend.buckets, backend.tables, backend.tags), ({}, {}, {}))
            pair = result["checks"]["bucket-vs-index"]["result"]
            self.assertEqual([r["http_status"] for r in pair], [200, 404] if delete_first else [409, 200])
            for name in ("during-build", "before-delete", "new-bucket", "page-3"):
                with self.subTest(name=name):
                    changed = deepcopy(result)
                    changed["checks"][name]["result"][0]["response"] = {}
                    self.assertFalse(retirement.complete(changed))
