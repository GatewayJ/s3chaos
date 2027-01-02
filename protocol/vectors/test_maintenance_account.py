"""Exercise maintenance account, sts_generation rotation, config validation and service accounts via SDK serializers."""

from contextlib import closing, nullcontext, redirect_stderr
from copy import deepcopy
import io
import json
from threading import local
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import boto3

from . import activity, maintenance_account as case
from .test_activity import ControlsCatalog


class MaintenanceAdmin:
    """In-memory Admin V5 server enforcing users, policies, service accounts and s3vectors_maintenance config."""

    def __init__(self, host):
        self.host = host
        self.users = {}
        self.user_policies = {}
        self.policies = {}
        self.service_accounts = {}
        self.config = {"enable": "on", "execution_account": ""}
        self.gen_counter = 0

    def __call__(self, endpoint, region, method, path, *, payload=None, query=None):
        assert endpoint == "http://127.0.0.1:9192"
        assert path.startswith("/rustfs/admin/v5/")
        rel = path.removeprefix("/rustfs/admin/v5/")
        status, body = self._dispatch(method, rel, payload, query or {})
        request = SimpleNamespace(headers={"Authorization": "AWS4-HMAC-SHA256 fixture"})
        raw = json.dumps(body).encode() if body is not None else b""
        return nullcontext(SimpleNamespace(status_code=status, request=request, content=raw, json=lambda: body))

    def _dispatch(self, method, rel, payload, query):
        if rel == "policies" and method == "POST":
            pid = query["policyId"]
            self.policies["policies/" + pid] = payload["document"]
            return 200, {"name": "policies/" + pid, "etag": f"pol-rev-{pid}"}
        if rel.startswith("policies/"):
            if method == "GET":
                return 200, {"name": rel, "etag": "pol-rev"}
            if method == "DELETE":
                self.policies.pop(rel, None)
                return 200, {}
        if rel == "users" and method == "POST":
            uid = query["userId"]
            self.gen_counter += 1
            self.users[uid] = {"generation": self.gen_counter, "etag": f"usr-rev-{self.gen_counter}"}
            self.user_policies[uid] = []
            return 200, {"name": "users/" + uid, "etag": self.users[uid]["etag"]}
        if rel.startswith("users/") and rel.endswith(":setAccess") and method == "POST":
            uid = rel.removeprefix("users/").removesuffix(":setAccess")
            self.user_policies[uid] = list(payload["policies"])
            return 200, {"name": "users/" + uid, "accessEtag": "acc-rev-2"}
        if rel.startswith("users/"):
            uid = rel.removeprefix("users/")
            if method == "GET":
                if query.get("view") == "DETAIL":
                    return 200, {"name": rel, "accessEtag": "acc-rev-1", "policies": list(self.user_policies.get(uid, []))}
                return 200, {"name": rel, "etag": self.users[uid]["etag"]}
            if method == "DELETE":
                self.users.pop(uid, None)
                self.user_policies.pop(uid, None)
                return 200, {}
        if rel == "serviceAccounts" and method == "POST":
            ak = payload["accessKey"]
            parent = payload["parent"].removeprefix("users/")
            self.service_accounts[ak] = {"parent": parent, "policy": payload["policy"], "etag": f"sa-rev-{ak}"}
            return 200, {"name": "serviceAccounts/" + ak, "accessKey": ak, "parent": payload["parent"],
                         "enabled": True, "impliedPolicy": False, "etag": self.service_accounts[ak]["etag"]}
        if rel.startswith("serviceAccounts/") and method == "DELETE":
            ak = rel.removeprefix("serviceAccounts/")
            self.service_accounts.pop(ak, None)
            return 200, {}
        if rel == "configSections/s3vectors_maintenance":
            if method == "GET":
                return 200, {"name": rel, "values": dict(self.config), "secretKeys": [], "etag": '"cfg-rev-1"'}
            if method == "PATCH":
                values = payload.get("values", {})
                if "enable" in values and values["enable"] not in ("on", "off"):
                    return 400, {"code": "InvalidArgument"}
                if "execution_account" in values:
                    acct = values["execution_account"]
                    if acct == case.SYSTEM_ACCOUNT:
                        return 400, {"code": "InvalidArgument"}
                    if acct not in self.users:
                        return 403, {"code": "AccessDenied"}
                self.config.update(values)
                return 200, {"name": rel, "values": dict(self.config), "secretKeys": [], "etag": '"cfg-rev-2"'}
        raise AssertionError((method, rel, query))


class MaintenanceCatalog(ControlsCatalog):
    def __init__(self, data, endpoint):
        super().__init__()
        self.data, self.endpoint = data, endpoint
        self.iam_settings = dict(RUSTFS_CONSOLE_ADDRESS="127.0.0.1:9192")
        self.admin = MaintenanceAdmin(self)
        self.signer = local()
        self.process = SimpleNamespace(poll=lambda: None)
        self.phase = None
        self.worker_account = ""
        self.worker_generation = None

    def start(self, phase, *, settings_override=None):
        if self.data["processes"]:
            self.stop()
        self.phase = phase
        override = settings_override or {}
        self.worker_account = override.get("RUSTFS_S3VECTORS_MAINTENANCE_EXECUTION_ACCOUNT", "")
        if self.worker_account and self.worker_account in self.admin.users:
            self.worker_generation = self.admin.users[self.worker_account]["generation"]
        else:
            self.worker_generation = None
        time.sleep(0.001)
        now = time.time_ns()
        self.data["processes"].append(dict(
            phase=phase, pid=2000 + len(self.data["processes"]),
            request_start=len(self.data["requests"]), start_ns=now - 1, ready_ns=now,
        ))

    def stop(self):
        now = time.time_ns()
        rec = self.data["processes"][-1]
        if self.phase == "invalid-env":
            rec.update(returncode=1, signal="SIGTERM", stop_requested_ns=now - 1, stopped_ns=now,
                       shutdown_errors=["catalog background shutdown failed"])
        else:
            rec.update(returncode=0, signal="SIGTERM", stop_requested_ns=now - 1, stopped_ns=now)

    def client(self, service, **kwargs):
        node = boto3.Session().client(service, **kwargs)

        def actor(**event):
            self.signer.account = kwargs["aws_access_key_id"]
            try:
                return self(**event)
            finally:
                self.signer.account = None

        node.meta.events.register_last("before-call.s3vectors", actor)
        return node

    def _maintenance_allowed(self, bucket_name, index_arn):
        if not self.worker_account or self.worker_account == case.SYSTEM_ACCOUNT:
            return False
        user = self.admin.users.get(self.worker_account)
        if not user or user["generation"] != self.worker_generation:
            return False
        # Must have IAM grant for GetVectors + PutVectors.
        iam_actions = set()
        for pol_ref in self.admin.user_policies.get(self.worker_account, []):
            doc = self.admin.policies.get(pol_ref, {})
            for stmt in doc.get("Statement", []):
                if stmt.get("Effect") == "Allow":
                    iam_actions.update(stmt["Action"])
        if not {"s3vectors:GetVectors", "s3vectors:PutVectors"}.issubset(iam_actions):
            return False
        # Must not be denied by explicit vector bucket policy targeting this account.
        bucket = self.buckets.get(bucket_name, {})
        if "policy" in bucket:
            for stmt in json.loads(bucket["policy"]).get("Statement", []):
                if stmt.get("Effect") == "Deny" and stmt.get("Resource") == index_arn:
                    principal = stmt.get("Principal")
                    aws = principal.get("AWS", []) if isinstance(principal, dict) else [principal]
                    if principal == "*" or self.worker_account in aws:
                        return False
        return True

    def _sa_allowed(self, ak, op, resource_arn):
        sa = self.admin.service_accounts.get(ak)
        if not sa:
            return False
        parent = sa["parent"]

        def allows(doc):
            for stmt in doc.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                actions = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
                resources = stmt["Resource"] if isinstance(stmt["Resource"], list) else [stmt["Resource"]]
                if "s3vectors:" + op in actions and resource_arn in resources:
                    return True
            return False

        parent_ok = any(allows(self.admin.policies.get(ref, {})) for ref in self.admin.user_policies.get(parent, []))
        return parent_ok and allows(sa["policy"])

    def execute(self, op, body, url):
        account = getattr(self.signer, "account", None)
        name = body.get("vectorBucketName")
        if op == "ListVectorBuckets":
            body.setdefault("prefix", "")
        if account:
            index = body.get("indexName", "")
            resource_arn = f"arn:aws:s3vectors:us-east-1::bucket/{name}/index/{index}" if name and index else ""
            if not self._sa_allowed(account, op, resource_arn):
                return 403
            reply = super().execute(op, body, url)
            if isinstance(reply, dict) and op == "QueryVectors" and not body.get("returnMetadata"):
                for row in reply["vectors"]:
                    row.pop("metadata", None)
            return reply
        if op == "UpdateMetadataConfiguration" and "add" in body:
            entry = self.tables[body["indexName"]][name]
            info = entry["info"]
            existing = list(info.get("metadataConfiguration", {}).get("textSearchConfigurations", []))
            for cfg in body["add"]["textSearchConfigurations"]:
                existing.append(dict(cfg, status="BUILDING"))
            info["metadataConfiguration"] = dict(textSearchConfigurations=existing)
            return dict(indexArn=info["indexArn"])
        if op == "GetIndex" and body.get("indexName") in self.tables and name in self.tables[body["indexName"]]:
            entry = self.tables[body["indexName"]][name]
            info = entry["info"]
            if self._maintenance_allowed(name, info["indexArn"]):
                for cfg in info.get("metadataConfiguration", {}).get("textSearchConfigurations", []):
                    if cfg["status"] == "BUILDING":
                        cfg["status"] = "ACTIVE"
        if op == "QueryVectors" and "queryTexts" in body:
            entry = self.tables[body["indexName"]][name]
            info = entry["info"]
            field = body["queryTexts"][0]["metadataKey"]
            active = [f for f in info.get("metadataConfiguration", {}).get("textSearchConfigurations", [])
                      if f["metadataKey"] == field and f["status"] == "ACTIVE"]
            if not active:
                return 400
            return super().execute(op, body, url)
        return super().execute(op, body, url)


def archive():
    data = dict(case=case.CASE, status="failed", processes=[], binary_sha256="e" * 64)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with redirect_stderr(io.StringIO()), closing(sdk.client("s3vectors", endpoint_url="http://127.0.0.1:9989")) as node:
        host = MaintenanceCatalog(data, node.meta.endpoint_url)
        node.meta.events.register_last("before-call.s3vectors", host)

        def exercise(a):
            case.exercise(a, host)
            data["private_disks_removed"] = True

        with patch("protocol.oidc.access.signed", host.admin), \
                patch.object(boto3, "client", host.client), \
                patch.object(case.time, "sleep"):
            activity.run([node], data, case.PREFIX, exercise, case.complete, count=1)
    return json.loads(json.dumps(data))


class MaintenanceAccountTests(unittest.TestCase):
    def test_custom_maintenance_account_rotation_config_and_service_account(self):
        data = archive()
        self.assertEqual(data["status"], "passed", (data.get("failure"), list(data["checks"])[-4:]))
        self.assertTrue(case.complete(data))
        raw = json.dumps(data)
        self.assertNotIn("secretKey", raw)
        # Verify process lifecycle and intentional invalid-env nonzero shutdown.
        self.assertEqual([p["phase"] for p in data["processes"]], list(case.PHASES))
        self.assertEqual(data["processes"][-1]["returncode"], 1)
        self.assertIn("catalog background shutdown failed", data["processes"][-1]["shutdown_errors"])
        # Reject tampered Admin V5 receipts.
        for field in ("http_status", "signed", "path"):
            altered = deepcopy(data)
            altered["checks"]["admin-v5"]["result"]["probes"][0][field] = None
            self.assertFalse(case.complete(altered))
        altered = deepcopy(data)
        altered["checks"]["admin-v5"]["result"]["probes"].pop()
        self.assertFalse(case.complete(altered))
        # Reject tampered service account session bindings or missing denials.
        for label in ("sa-query-allowed", "sa-get-allowed", "sa-list-denied", "sa-sibling-denied", "sa-put-denied"):
            altered = deepcopy(data)
            rid = altered["checks"][label]["result"][0]["request_id"]
            next(r for r in altered["requests"] if r["request_id"] == rid)["session_id"] = "0" * 64
            self.assertFalse(case.complete(altered))
        # Reject tampered blocked/resumed text build states.
        for label in ("denied-build-poll-0", "stale-gen-poll-0", "body-active", "title-after-recreate"):
            altered = deepcopy(data)
            altered["checks"][label]["result"][0]["response"] = {}
            self.assertFalse(case.complete(altered))
        # Reject invalid-env returning exit code 0 or lacking shutdown failure evidence.
        for change in (dict(returncode=0), dict(shutdown_errors=[])):
            altered = deepcopy(data)
            altered["processes"][-1].update(change)
            self.assertFalse(case.complete(altered))
        # Reject clean phase returning nonzero exit code.
        altered = deepcopy(data)
        altered["processes"][1]["returncode"] = 1
        self.assertFalse(case.complete(altered))
        self.assertFalse(case.complete(dict(data, private_disks_removed=False)))
