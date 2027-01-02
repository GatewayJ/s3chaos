"""Exercise custom vector maintenance accounts, sts_generation rotation, invalid config rejection and service accounts."""

from contextlib import ExitStack, closing
from hashlib import sha256
import json
import os
import re
import secrets
import sys
import time

from . import activity, recovery
from .concurrency import READ, snapshot
from .controls import EXPECTED, PEER, ROWS, TITLE, text
from .lifecycle import policy as deny_policy
from .qualification import require
from .serial_evidence import require as verify
from .sessions import limited_query
from .smoke import check_vectors, observe_requests
from .text_search import FIELD


CASE = "vectors-maintenance-account"
PREFIX = "s3chaos-vm-"
PHASES = ("bootstrap", "custom-account", "recreated-account", "invalid-env")
SYSTEM_ACCOUNT = "sys:vector-maintenance"
POLL_LIMIT = 120
BLOCKED_POLLS = 2


def grant(resource, *actions):
    return dict(Effect="Allow", Action=["s3vectors:" + op for op in actions], Resource=resource)


def maint_policy(bucket_arn):
    return dict(Version="2012-10-17", Statement=[
        grant(bucket_arn + "/index/*", "GetVectors", "PutVectors", "DeleteVectors"),
    ])


def parent_policy(records_arn, sibling_arn):
    return dict(Version="2012-10-17", Statement=[
        grant([records_arn, sibling_arn], "GetVectors", "QueryVectors", "ListVectors"),
    ])


def service_account_policy(records_arn):
    # Strictly narrower on resources/ListVectors than parent, while requesting PutVectors outside parent bounds.
    return dict(Version="2012-10-17", Statement=[
        grant(records_arn, "GetVectors", "QueryVectors", "PutVectors"),
    ])


def _canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


def _digest(text_value):
    return sha256(text_value.encode("utf-8")).hexdigest()


class AdminClient:
    """Record and replay signed Admin V5 requests for IAM, service accounts and server config."""

    def __init__(self, a, host, label):
        self.a, self.host, self.label = a, host, label
        self.previous = 0
        if host:
            self.receipt = {"probes": []}
            a.data["checks"][label] = dict(status="failed", result=self.receipt)
        else:
            self.receipt = a.data["checks"][label]["result"]
            self.probes = iter(self.receipt["probes"])

    def _listener(self):
        if self.host:
            require(self.host.process.poll() is None, "Admin V5 requires a live private process")
            address = "http://" + self.host.iam_settings["RUSTFS_CONSOLE_ADDRESS"]
            require(self.receipt.setdefault("iam_admin", address) == address, "Private IAM listener changed")
        endpoint = self.receipt["iam_admin"]
        require(re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", endpoint)
                and int(endpoint.rsplit(":", 1)[1]) <= 65535 and endpoint not in self.a.data["endpoints"],
                "Missing private Admin V5 listener")
        return endpoint

    def call(self, method, resource, *, payload=None, query=None, expected_status=200,
             subject=None, policy_doc=None, value_label=None):
        endpoint = self._listener()
        path = "/rustfs/admin/v5/" + resource
        expected = dict(method=method, path=path, endpoint=endpoint, expected_status=expected_status)
        if subject is not None:
            expected["subject_sha256"] = _digest(subject)
        if policy_doc is not None:
            expected["policy_sha256"] = _digest(_canonical(policy_doc))
        if value_label is not None:
            expected["value_label"] = value_label
        if self.host:
            from protocol.oidc.access import signed

            event = dict(expected, sent_ns=time.monotonic_ns())
            self.receipt["probes"].append(event)
            with signed(endpoint, recovery.REGION, method, path, payload=payload, query=query) as response:
                event.update(
                    http_status=response.status_code,
                    finished_ns=time.monotonic_ns(),
                    signed=response.request.headers.get("Authorization", "").startswith("AWS4-HMAC-SHA256 "),
                )
                require(response.status_code == expected_status,
                        f"Admin V5 {method} {resource} returned HTTP {response.status_code}, expected {expected_status}")
                reply = response.json() if response.content else {}
                if response.status_code == 200 and method != "DELETE":
                    if "name" in reply:
                        event["resource"] = reply["name"]
                    if "etag" in reply:
                        event["etag"] = reply["etag"]
                    if "accessEtag" in reply:
                        event["access_etag"] = reply["accessEtag"]
                    if "policies" in reply:
                        event["policies"] = reply["policies"]
                    if resource == "configSections/s3vectors_maintenance":
                        event["values"] = reply.get("values", {})
        else:
            event = next(self.probes)
        require(all(event.get(k) == v for k, v in expected.items()) and event["signed"] is True
                and event["http_status"] == expected_status and self.previous <= event["sent_ns"] < event["finished_ns"],
                f"Admin V5 {method} {resource} receipt mismatch")
        self.previous = event["finished_ns"]
        return event

    def finish(self, expected_count):
        if not self.host:
            verify(next(self.probes, None) is None)
        require(len(self.receipt["probes"]) == expected_count, "Unexpected Admin V5 probe count", label=self.label)
        self.a.checks[self.label] = dict(status="passed", result=self.receipt)
        if self.host:
            self.a.data["checks"][self.label] = self.a.checks[self.label]


def transition(a, host, phase, *, settings_override=None):
    if host:
        host.start(phase, settings_override=settings_override)
    else:
        record = a.data["processes"][PHASES.index(phase)]
        verify(record["phase"] == phase and record["request_start"] == len(a.data["requests"]) - len(a.trace.pending))


def create_user(admin, account, policy_doc, secret):
    policy_id = "vm-" + account
    policy_ref = "policies/" + policy_id
    user_ref = "users/" + account
    ev = admin.call("POST", "policies", payload={"document": policy_doc}, query={"policyId": policy_id},
                    subject=account, policy_doc=policy_doc)
    require(ev.get("resource") == policy_ref and ev.get("etag"), "Missing created policy revision")
    ev = admin.call("POST", "users", payload={"secretKey": secret}, query={"userId": account}, subject=account)
    require(ev.get("resource") == user_ref and ev.get("etag"), "Missing created user revision")
    detail = admin.call("GET", user_ref, query={"view": "DETAIL"}, subject=account)
    require(detail.get("access_etag") and detail.get("policies") == [], "Unexpected initial user policy binding")
    attach = admin.call("POST", user_ref + ":setAccess",
                        payload={"policies": [policy_ref], "etag": detail["access_etag"]}, subject=account)
    require(attach.get("resource") == user_ref and attach.get("access_etag"), "Missing attach revision")


def delete_user_only(admin, account):
    user_ref = "users/" + account
    policy_ref = "policies/vm-" + account
    detail = admin.call("GET", user_ref, query={"view": "DETAIL"}, subject=account)
    require(detail.get("access_etag") and detail.get("policies") == [policy_ref], "Missing user policy before detach")
    admin.call("POST", user_ref + ":setAccess",
               payload={"policies": [], "etag": detail["access_etag"]}, subject=account)
    current = admin.call("GET", user_ref, subject=account)
    admin.call("DELETE", user_ref, query={"etag": current["etag"]}, subject=account)


def recreate_user(admin, account, secret):
    user_ref = "users/" + account
    policy_ref = "policies/vm-" + account
    delete_user_only(admin, account)
    ev = admin.call("POST", "users", payload={"secretKey": secret}, query={"userId": account}, subject=account)
    require(ev.get("resource") == user_ref and ev.get("etag"), "Missing recreated user revision")
    detail = admin.call("GET", user_ref, query={"view": "DETAIL"}, subject=account)
    require(detail.get("access_etag") and detail.get("policies") == [], "Recreated user retained stale policies")
    admin.call("POST", user_ref + ":setAccess",
               payload={"policies": [policy_ref], "etag": detail["access_etag"]}, subject=account)


def remove_user_and_policy(admin, account):
    policy_ref = "policies/vm-" + account
    delete_user_only(admin, account)
    current = admin.call("GET", policy_ref, subject=account)
    admin.call("DELETE", policy_ref, query={"etag": current["etag"]}, subject=account)


def service_account_flow(a, host, stack, admin, parent_user, svc_key, records_arn, target, sibling):
    svc_secret = secrets.token_hex(24) if host else None
    sa_policy = service_account_policy(records_arn)
    payload = dict(parent="users/" + parent_user, accessKey=svc_key, secretKey=svc_secret, policy=sa_policy)
    created = admin.call("POST", "serviceAccounts", payload=payload, subject=svc_key, policy_doc=sa_policy)
    svc_ref = "serviceAccounts/" + svc_key
    require(created.get("resource") == svc_ref and created.get("etag"), "Missing service account revision")
    a.sessions["svc"] = _digest(a.name + ":" + svc_key)
    a.endpoints["svc"] = a.endpoints[0]
    stack.callback(a.sessions.pop, "svc", None)
    stack.callback(a.endpoints.pop, "svc", None)
    if host:
        import boto3
        from botocore.config import Config

        config = Config(connect_timeout=5, read_timeout=30, retries={"total_max_attempts": 1})
        client = stack.enter_context(closing(boto3.client(
            "s3vectors", endpoint_url=a.endpoints[0], region_name=recovery.REGION, config=config,
            aws_access_key_id=svc_key, aws_secret_access_key=svc_secret)))
        observe_requests(client, a.data["requests"], session_id=a.sessions["svc"])
        a.nodes["svc"] = client
        stack.callback(a.nodes.pop, "svc", None)
    # Allowed within parent AND service account inline bounds.
    limited_query(a, "sa-query-allowed", "svc", target, ROWS)
    got = a.call("sa-get-allowed", "svc", "GetVectors", dict(target, keys=list(EXPECTED), **READ))
    check_vectors("ServiceAccount GetVectors", got["vectors"], EXPECTED)
    # Denied outside service account inline policy even though parent grants them.
    a.call("sa-list-denied", "svc", "ListVectors", target, 403)
    limited_query(a, "sa-sibling-denied", "svc", sibling, [], 403)
    # Denied outside parent IAM bounds even though service account inline policy requests PutVectors.
    a.call("sa-put-denied", "svc", "PutVectors", dict(target, vectors=[PEER]), 403)
    return created["etag"]


def check_invalid_server_config(admin, svc_key, absent_user):
    section = "configSections/s3vectors_maintenance"
    before = admin.call("GET", section)
    require(before.get("resource") == section and before.get("etag")
            and before.get("values") == {"enable": "on", "execution_account": ""},
            "Unexpected default s3vectors_maintenance config section")
    etag = before["etag"]
    root_user = os.environ.get("AWS_ACCESS_KEY_ID", "root")
    cases = [
        ("invalid-enable", "values.enable", {"enable": "true"}, 400),
        ("literal-system", "values.execution_account", {"execution_account": SYSTEM_ACCOUNT}, 400),
        ("root-account", "values.execution_account", {"execution_account": root_user}, 403),
        ("service-account", "values.execution_account", {"execution_account": svc_key}, 403),
        ("absent-account", "values.execution_account", {"execution_account": absent_user}, 403),
    ]
    for label, mask, values, status in cases:
        body = dict(name=section, etag=etag, values=values)
        admin.call("PATCH", section, payload=body, query={"updateMask": mask},
                   expected_status=status, value_label=label)
    after = admin.call("GET", section)
    require(after.get("values") == {"enable": "on", "execution_account": ""},
            "Rejected s3vectors_maintenance config edit mutated durable config")


def assert_building(a, prefix, target, arn, expected_configs, blocked_field):
    for i in range(BLOCKED_POLLS):
        if a.nodes is not None and i > 0:
            time.sleep(2.0)
        info = a.call(f"{prefix}-poll-{i}", 0, "GetIndex", target)["index"]
        require(info["indexArn"] == arn
                and info["metadataConfiguration"]["textSearchConfigurations"] == expected_configs,
                "Blocked text build unexpectedly progressed or changed configuration", phase=prefix)
    text(a, f"{prefix}-query-blocked", 0, target, blocked_field, None)


def wait_active(a, prefix, target, arn, expected_configs, allowed_in_progress):
    for i in range(POLL_LIMIT):
        info = a.call(f"{prefix}-poll-{i}", 0, "GetIndex", target)["index"]
        configs = info["metadataConfiguration"]["textSearchConfigurations"]
        require(info["indexArn"] == arn, "Build target ARN changed", phase=prefix)
        if configs == expected_configs:
            return
        require(configs == allowed_in_progress, "Unexpected text build state transition", phase=prefix)
        if a.nodes is not None:
            time.sleep(1.0)
    require(False, "Text build did not reach ACTIVE within budget", phase=prefix)


def exercise(a, host=None):
    transition(a, host, "bootstrap")
    parent = dict(vectorBucketName=a.name)
    target = dict(parent, indexName="records")
    sibling = dict(parent, indexName="sibling")
    maint_user = "vm1" + a.name[-12:]
    parent_user = "vp1" + a.name[-12:]
    svc_key = "vsa" + a.name[-12:]
    absent_user = "vabs" + a.name[-11:]
    admin = AdminClient(a, host, "admin-v5")
    with a.fixture(0) as bucket, a.fixture(0, "records") as records, a.fixture(0, "sibling") as peer:
        a.call("seed-records", 0, "PutVectors", dict(target, vectors=ROWS))
        a.call("seed-sibling", 0, "PutVectors", dict(sibling, vectors=[PEER]))
        create_user(admin, maint_user, maint_policy(bucket["arn"]), secrets.token_hex(24) if host else None)
        create_user(admin, parent_user, parent_policy(records["arn"], peer["arn"]),
                    secrets.token_hex(24) if host else None)
        with ExitStack() as stack:
            svc_etag = service_account_flow(a, host, stack, admin, parent_user, svc_key, records["arn"], target, sibling)
            check_invalid_server_config(admin, svc_key, absent_user)
            admin.call("DELETE", "serviceAccounts/" + svc_key, query={"etag": svc_etag}, subject=svc_key)
        remove_user_and_policy(admin, parent_user)

        # Install explicit Deny targeting the custom maintenance execution account before starting it.
        deny = deny_policy(records["arn"], ["GetVectors", "PutVectors"])
        deny["Statement"][0]["Principal"] = {"AWS": [maint_user]}
        a.call("deny-maint", 0, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(deny)))

        # Phase 2: restart with custom maintenance execution account; verify deny blocks build, lifting deny resumes it.
        transition(a, host, "custom-account",
                   settings_override={"RUSTFS_S3VECTORS_MAINTENANCE_EXECUTION_ACCOUNT": maint_user})
        reply = a.call("add-body", 0, "UpdateMetadataConfiguration",
                       dict(target, add={"textSearchConfigurations": [FIELD]}))
        require(reply["indexArn"] == records["arn"], "Wrong index when adding body text field")
        building_body = [dict(FIELD, status="BUILDING")]
        active_body = [dict(FIELD, status="ACTIVE")]
        assert_building(a, "denied-build", target, records["arn"], building_body, "body")
        a.call("lift-deny", 0, "DeleteVectorBucketPolicy", parent)
        wait_active(a, "resumed-build", target, records["arn"], active_body, building_body)
        text(a, "body-active", 0, target, "body", "second")

        # Recreate the same-named IAM user so its sts_generation rotates while the old worker is still running.
        recreate_user(admin, maint_user, secrets.token_hex(24) if host else None)
        reply = a.call("add-title", 0, "UpdateMetadataConfiguration",
                       dict(target, add={"textSearchConfigurations": [TITLE]}))
        require(reply["indexArn"] == records["arn"], "Wrong index when adding title text field")
        building_title = [dict(FIELD, status="ACTIVE"), dict(TITLE, status="BUILDING")]
        active_both = [dict(FIELD, status="ACTIVE"), dict(TITLE, status="ACTIVE")]
        assert_building(a, "stale-gen", target, records["arn"], building_title, "title")
        text(a, "body-still-active", 0, target, "body", "second")

        # Phase 3: restart with recreated user; fresh worker binds the new sts_generation and completes title build.
        transition(a, host, "recreated-account",
                   settings_override={"RUSTFS_S3VECTORS_MAINTENANCE_EXECUTION_ACCOUNT": maint_user})
        wait_active(a, "recreated-build", target, records["arn"], active_both, building_title)
        text(a, "body-after-recreate", 0, target, "body", "second")
        text(a, "title-after-recreate", 0, target, "title", "shared")
        snapshot(a, "final-data", target, EXPECTED, list(EXPECTED), (0,))

        # Clean up IAM user and policy before exiting vector fixtures.
        remove_user_and_policy(admin, maint_user)
        admin.finish(36)

    # Phase 4: invalid startup env RUSTFS_S3VECTORS_MAINTENANCE_EXECUTION_ACCOUNT=sys:vector-maintenance.
    transition(a, host, "invalid-env",
               settings_override={"RUSTFS_S3VECTORS_MAINTENANCE_EXECUTION_ACCOUNT": SYSTEM_ACCOUNT})
    a.call("invalid-env-data-plane", 0, "ListVectorBuckets", dict(prefix=a.name))
    if host:
        time.sleep(1.0)
        host.stop()


def windows(data):
    try:
        verify(re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", data["endpoints"][0])
               and re.fullmatch(r"[0-9a-f]{64}", data["binary_sha256"]) and data["private_disks_removed"] is True)
        records = data["processes"]
        verify(len(records) == len(PHASES) == len({r["pid"] for r in records}))
        previous = 0
        for i, record in enumerate(records):
            phase = PHASES[i]
            stop = records[i + 1]["request_start"] if i + 1 < len(records) else len(data["requests"])
            start = record["request_start"]
            verify(type(start) is int and type(stop) is int and 0 <= start < stop <= len(data["requests"])
                   and (i != 0 or start == 0))
            calls = data["requests"][start:stop]
            verify(record["phase"] == phase and type(record["pid"]) is int and record["pid"] > 0
                   and type(record["returncode"]) is int and record["signal"] == "SIGTERM")
            verify(all(type(record[key]) is int for key in ("start_ns", "ready_ns", "stop_requested_ns", "stopped_ns"))
                   and previous < record["start_ns"] < record["ready_ns"]
                   and record["stop_requested_ns"] < record["stopped_ns"]
                   and all(record["ready_ns"] <= call["start_ns"] < call["end_ns"] <= record["stop_requested_ns"]
                           for call in calls))
            verify("fallback" not in record)
            if phase == "invalid-env":
                verify(record["returncode"] != 0
                       and "catalog background shutdown failed" in record.get("shutdown_errors", []))
            else:
                verify(record["returncode"] == 0 and "shutdown_errors" not in record)
            previous = record["stopped_ns"]
    except (ValueError, TypeError, KeyError, IndexError):
        return False
    return True


def complete(data):
    return windows(data) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
