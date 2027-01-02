"""Replay vector SDK receipts, allowing overlap only for the designated pair of racing writes."""

from collections import deque
import hashlib
import random
import re
from urllib.parse import quote, unquote

from protocol.evidence import positive_int
from .readback import _listing_receipts, digest
from .smoke import vector


def require(condition):
    if not condition:
        raise ValueError("Unexpected serial vector request")


class Trace:
    def __init__(self, history, writer, bucket):
        self.pending = deque(history)
        self.writer = writer
        self.bucket = bucket
        self.end = 0

    def take(self, operation, node, status=200, *, arn=None, request_id=None, after=None):
        r = self.pending.popleft()
        start = self.end if after is None else after
        tag_methods = {"ListTagsForResource": "GET", "TagResource": "POST", "UntagResource": "DELETE"}
        route = (tag_methods[operation], "/tags/" + quote(arn, safe="")) if arn else ("POST", "/" + operation)
        require(r["operation"] == operation and r["node"] == node and r["http_status"] == status
                and (r["method"], r["path"]) == route and start <= r["start_ns"] <= r["end_ns"]
                and (request_id is None or r["request_id"] == request_id)
                and r.get("error_code") == {400: "ValidationException", 402: "ServiceQuotaExceededException",
                                             403: "AccessDeniedException",
                                             404: "NotFoundException", 409: "ConflictException",
                                             503: "ServiceUnavailableException"}.get(status)
                and re.fullmatch("[a-f0-9]{64}", r["body_sha256"]))
        self.end = max(self.end, r["end_ns"])
        return r["body_sha256"]

    def call(self, operation, node, params, status=200):
        require(self.take(operation, node, status) == digest(**params))

    def tags(self, arn):
        require(self.take("ListTagsForResource", self.writer, arn=arn) == hashlib.sha256(b"").hexdigest())

    def create(self, resource, dimension, *, recall=None, metric="euclidean", **options):
        target = dict(vectorBucketName=self.bucket, indexName=resource["index"])
        config = (dict(dimension=dimension, dataType="float32", distanceMetric=recall) if recall else
                  dict(dataType="float32", distanceMetric=metric, dimension=dimension))
        rid = None
        if not recall:
            rid = resource["create"]["request_id"]
            require(rid and resource["create"]["http_status"] == 200)
        require(self.take("CreateIndex", self.writer, request_id=rid)
                == digest(**target, **config, **options, tags=resource["ownership_tag"]))
        self.call("GetIndex", self.writer, target)
        # Recall keeps the ARN in the tag route instead of a dedicated result field.
        arn = unquote(self.pending[0]["path"].removeprefix("/tags/")) if recall else resource["arn"]
        suffix = f":bucket/{self.bucket}/index/{resource['index']}"
        require(re.fullmatch(r"arn:aws(?:-[a-z0-9-]+)?:s3vectors:[a-z0-9-]+:(?:[0-9]{12})?" + re.escape(suffix), arn))
        self.tags(arn)
        return target, arn

    def cleanup(self, target, arn):
        self.call("GetIndex", self.writer, target)
        self.tags(arn)
        self.call("DeleteIndex", self.writer, target)
        self.call("GetIndex", self.writer, target, 404)

    def put(self, target, rows):
        for offset in range(0, len(rows), 500):
            self.call("PutVectors", self.writer, dict(target, vectors=rows[offset:offset+500]))

    def racing_puts(self, target, writers, proposals):
        # Both requests start after the ownership check. Reads wait for the later completion.
        after = self.end
        first, second = self.pending[0], self.pending[1]
        require(max(first["start_ns"], second["start_ns"]) < min(first["end_ns"], second["end_ns"]))
        by_id = {w["request_id"]: (w["node"], p) for w, p in zip(writers, proposals, strict=True)}
        for request in (first, second):
            node, row = by_id.pop(request["request_id"])
            require(self.take("PutVectors", node, after=after) == digest(**target, vectors=[row]))

    def get(self, node, target, keys):
        for offset in range(0, len(keys), 100):
            self.call("GetVectors", node, dict(target, keys=keys[offset:offset+100], returnData=True, returnMetadata=True))

    def scan(self, node, target, keys, counts):
        self.get(node, target, keys)
        require(_listing_receipts(counts, len(keys), 500, 1, target, node, self.take, len(self.pending)))

    def pages(self, op, node, params, count, *, resume=False):
        # The server's opaque continuation tokens are absent from the report.
        if not resume:
            self.call(op, node, params)
        seen = {digest(**params)}
        for _ in range(count-1):
            body = self.take(op, node)
            require(body not in seen)
            seen.add(body)


def recall_receipts(data, history):
    from .recall import point

    node = history[0]["node"]
    t = Trace(history, node, data["bucket"])
    dim, count, k = data["dimension"], data["queries_per_scope"], data["top_k"]
    rows = data["rows"]
    require(positive_int(dim) and 2 <= dim <= 128 and positive_int(rows) and 16 <= rows <= 32768
            and count <= 64 and rows*dim*count <= 32_000_000 and positive_int(k) and k <= min(100, rows//2)
            and type(data["seed"]) is int and len({i["index"] for i in data["indexes"].values()}) == 2)
    rng = random.Random(data["seed"])
    records = [vector(f"row-{i:05}", point(rng, dim), "odd" if i % 2 else "even") for i in range(rows)]
    probes = [point(rng, dim) for _ in range(count)]
    for metric in ("cosine", "euclidean"):
        resource = data["indexes"][metric]
        target, arn = t.create(resource, dim, recall=metric)
        t.put(target, records)
        t.scan(node, target, [r["key"] for r in records], resource["integrity"])
        for i, probe in enumerate(probes):
            params = dict(target, topK=k, queryVector={"float32": probe}, returnDistance=True)
            group = "odd" if i % 2 else "even"
            require(resource["queries"]["filtered"]["samples"][i]["group"] == group)
            t.call("QueryVectors", node, params)
            t.call("QueryVectors", node, dict(params, filter={"group": {"$eq": group}}))
        t.cleanup(target, arn)
    require(not t.pending)


def _bounds_extended(t, check, node):
    from .bounds import (
        FILTER_POSITIVE_CASES, FILTER_REJECTED_CASES, FILTER_ROWS, MAX_FILTERABLE_METADATA_BYTES,
        MAX_FILTERABLE_STRING_BYTES, MAX_METADATA_KEYS, MAX_SEARCH_FIELDS, MAX_TAGS, MAX_TOTAL_METADATA_BYTES,
        NON_FINITE_FLOATS, NON_FINITE_WIRE, SEARCH_FIELD_CONFIGS, combined_metadata, sized_filterable_metadata,
    )

    resources = check["resources"]
    require(len(resources) == 8)

    # 1. Filter operators, precision, types, constraint limit and rejections.
    target, arn = t.create(resources[2], 2, metadataConfiguration={"nonFilterableMetadataKeys": ["private"]})
    t.put(target, list(FILTER_ROWS))
    t.scan(node, target, [r["key"] for r in FILTER_ROWS], check["filters"]["integrity"])
    q_filter = dict(indexArn=arn, topK=len(FILTER_ROWS), queryVector={"float32": [0.0, 0.0]},
                    returnDistance=True, returnMetadata=True)
    for _, predicate, _ in FILTER_POSITIVE_CASES:
        t.call("QueryVectors", node, dict(q_filter, filter=predicate))
    for _, predicate in FILTER_REJECTED_CASES:
        t.call("QueryVectors", node, dict(q_filter, filter=predicate), 400)
    t.cleanup(target, arn)

    # 2. Cosine zero-vector and non-finite float rejections.
    target, arn = t.create(resources[3], 2, metric="cosine")
    unit = vector("unit", [1.0, 0.0], "cosine")
    t.put(target, [unit])
    t.call("PutVectors", node, dict(target, vectors=[vector("zero", [0.0, 0.0], "zero")]), 400)
    t.call("QueryVectors", node, dict(indexArn=arn, topK=1, queryVector={"float32": [0.0, 0.0]}), 400)
    for label, _ in NON_FINITE_FLOATS:
        wire = NON_FINITE_WIRE[label]
        t.call("PutVectors", node, dict(target, vectors=[{"key": f"bad-{label}", "data": {"float32": [wire, 1.0]}}]), 400)
        t.call("QueryVectors", node, dict(indexArn=arn, topK=1, queryVector={"float32": [wire, 1.0]}), 400)
    t.scan(node, target, ["unit"], check["vector_metadata_bounds"]["cosine"]["integrity"])
    t.cleanup(target, arn)

    # 3. Euclidean zero-vector, atomic duplicate-key rejection and metadata hard limits.
    target, arn = t.create(resources[4], 2, metadataConfiguration={"nonFilterableMetadataKeys": ["private"]})
    zero_row = vector("zero", [0.0, 0.0], "zero")
    base_row = vector("base", [1.0, 0.0], "base")
    t.put(target, [zero_row, base_row])
    t.call("QueryVectors", node, dict(indexArn=arn, topK=1, queryVector={"float32": [0.0, 0.0]},
                                      returnDistance=True, returnMetadata=True))
    dup_batch = [vector("base", [2.0, 0.0], "mutated"),
                 vector("dup", [3.0, 0.0], "first"),
                 vector("dup", [4.0, 0.0], "second")]
    t.call("PutVectors", node, dict(target, vectors=dup_batch), 400)
    t.scan(node, target, ["zero", "base"], check["vector_metadata_bounds"]["euclidean"]["after_duplicate"])
    t.get(node, target, ["dup"])

    fifty = {f"k{i:02d}": i for i in range(MAX_METADATA_KEYS)}
    fifty_row = {"key": "meta-50", "data": {"float32": [2.0, 0.0]}, "metadata": fifty}
    t.put(target, [fifty_row])
    t.get(node, target, ["meta-50"])
    t.call("PutVectors", node, dict(target, vectors=[
        {"key": "meta-51", "data": {"float32": [2.0, 0.0]}, "metadata": fifty | {"extra": 50}}]), 400)

    str_ok = {"key": "meta-str-2048", "data": {"float32": [3.0, 0.0]},
              "metadata": {"text": "s" * MAX_FILTERABLE_STRING_BYTES}}
    t.put(target, [str_ok])
    t.get(node, target, ["meta-str-2048"])
    t.call("PutVectors", node, dict(target, vectors=[
        {"key": "meta-str-2049", "data": {"float32": [3.0, 0.0]},
         "metadata": {"text": "s" * (MAX_FILTERABLE_STRING_BYTES + 1)}}]), 400)
    t.call("PutVectors", node, dict(target, vectors=[
        {"key": "meta-list-2049", "data": {"float32": [3.0, 0.0]},
         "metadata": {"items": ["s" * (MAX_FILTERABLE_STRING_BYTES + 1)]}}]), 400)

    filt_ok = {"key": "meta-filt-40960", "data": {"float32": [4.0, 0.0]},
               "metadata": sized_filterable_metadata(MAX_FILTERABLE_METADATA_BYTES)}
    t.put(target, [filt_ok])
    t.get(node, target, ["meta-filt-40960"])
    t.call("PutVectors", node, dict(target, vectors=[
        {"key": "meta-filt-40961", "data": {"float32": [4.0, 0.0]},
         "metadata": sized_filterable_metadata(MAX_FILTERABLE_METADATA_BYTES + 1)}]), 400)

    total_ok = {"key": "meta-total-102400", "data": {"float32": [5.0, 0.0]},
                "metadata": combined_metadata(MAX_TOTAL_METADATA_BYTES)}
    t.put(target, [total_ok])
    t.get(node, target, ["meta-total-102400"])
    t.call("PutVectors", node, dict(target, vectors=[
        {"key": "meta-total-102401", "data": {"float32": [5.0, 0.0]},
         "metadata": combined_metadata(MAX_TOTAL_METADATA_BYTES + 1)}]), 400)

    for label, bad_meta in (
        ("filterable_nested_object", {"nested": {"a": 1}}),
        ("filterable_null", {"null_field": None}),
        ("filterable_nested_list", {"nested_arr": [[1]]}),
    ):
        t.call("PutVectors", node, dict(target, vectors=[
            {"key": f"bad-{label}", "data": {"float32": [6.0, 0.0]}, "metadata": bad_meta}]), 400)

    non_filt_rows = [
        {"key": "nonfilt-nested", "data": {"float32": [6.0, 0.0]},
         "metadata": {"private": {"nested": [None, {"deep": "x" * (MAX_FILTERABLE_STRING_BYTES + 1)}]}}},
        {"key": "nonfilt-null", "data": {"float32": [7.0, 0.0]}, "metadata": {"private": None}},
    ]
    t.put(target, non_filt_rows)
    t.get(node, target, ["nonfilt-nested", "nonfilt-null"])
    empty_row = {"key": "meta-empty", "data": {"float32": [8.0, 0.0]}, "metadata": {}}
    omitted_row = {"key": "meta-omitted", "data": {"float32": [9.0, 0.0]}}
    t.put(target, [empty_row, omitted_row])
    t.get(node, target, ["meta-empty", "meta-omitted"])
    empty_check = check["vector_metadata_bounds"]["metadata"]["empty_vs_omitted"]
    require(positive_int(empty_check["list_pages"]) and empty_check["list_pages"] <= 8)
    t.pages("ListVectors", node, dict(target, maxResults=500, returnData=True, returnMetadata=True),
            empty_check["list_pages"])
    t.cleanup(target, arn)

    # 4. UpdateMetadataConfiguration, tag, pagination negative bounds and ARN addressing rules.
    prefix = resources[5]["index"][:-1]
    require(prefix.startswith("s3chaos-b-") and [r["index"] for r in resources[5:8]] == [prefix + k for k in "abc"])
    target_a, arn_a = t.create(resources[5], 2,
                               metadataConfiguration={"textSearchConfigurations": list(SEARCH_FIELD_CONFIGS)})
    target_b, arn_b = t.create(resources[6], 2)
    target_c, arn_c = t.create(resources[7], 2)
    region = arn_a.split(":")[3]
    other_region = "us-west-2" if region != "us-west-2" else "eu-west-1"
    bucket_arn = f"arn:aws:s3vectors:{region}::bucket/{t.bucket}"

    t.call("ListIndexes", node, dict(vectorBucketName=t.bucket, vectorBucketArn=bucket_arn), 400)
    t.call("CreateIndex", node, dict(vectorBucketName=t.bucket, vectorBucketArn=bucket_arn,
                                     indexName=prefix + "conflict", dataType="float32",
                                     dimension=2, distanceMetric="euclidean"), 400)
    t.call("GetIndex", node, dict(indexArn=arn_a, indexName=target_a["indexName"]), 400)
    t.call("GetIndex", node, dict(indexArn=arn_a, vectorBucketName=t.bucket), 400)
    t.call("GetIndex", node, dict(indexArn=f"arn:aws:s3vectors:{other_region}::bucket/{t.bucket}/index/{target_a['indexName']}"), 400)
    t.call("GetIndex", node, dict(indexArn=f"arn:aws:s3vectors:{region}:123456789012:bucket/{t.bucket}/index/{target_a['indexName']}"), 400)
    t.call("GetIndex", node, dict(indexArn=f"arn:aws:s3:{region}::bucket/{t.bucket}/index/{target_a['indexName']}"), 400)
    t.call("GetIndex", node, dict(indexArn=bucket_arn), 400)
    t.call("GetIndex", node, dict(indexArn=arn_a + "/extra"), 400)

    for payload in (
        {"add": {"textSearchConfigurations": []}},
        {"delete": {"textSearchConfigurations": []}},
        {},
        {"add": {"textSearchConfigurations": [{"metadataKey": "x"}]},
         "delete": {"textSearchConfigurations": [{"metadataKey": "s0"}]}},
        {"add": {"textSearchConfigurations": [{"metadataKey": "dup"}, {"metadataKey": "dup"}]}},
        {"delete": {"textSearchConfigurations": [{"metadataKey": "s0"}, {"metadataKey": "s0"}]}},
        {"add": {"textSearchConfigurations": [{"metadataKey": "extra", "status": "ACTIVE"}]}},
        {"add": {"textSearchConfigurations": [{"metadataKey": "extra", "language": "xx"}]}},
        {"add": {"textSearchConfigurations": [{"metadataKey": f"t{i}"} for i in range(MAX_SEARCH_FIELDS + 1)]}},
        {"add": {"textSearchConfigurations": [{"metadataKey": "s10"}]}},
        {"add": {"textSearchConfigurations": [{"metadataKey": "s0"}]}},
        {"delete": {"textSearchConfigurations": [{"metadataKey": "absent"}]}},
    ):
        t.call("UpdateMetadataConfiguration", node, dict(target_a, **payload), 400)
    t.call("GetIndex", node, target_a)

    t.tags(arn_a)
    for bad_tags in (
        {f"t{i:02d}": "v" for i in range(MAX_TAGS + 1)},
        {f"t{i:02d}": "v" for i in range(MAX_TAGS)},
        {"": "v"},
        {"k" * 129: "v"},
        {"valid": "v" * 257},
        {"bad!key": "v"},
    ):
        require(t.take("TagResource", node, 400, arn=arn_a) == digest(tags=bad_tags))
    t.tags(arn_a)

    page_rows = [vector(f"p-{i:03d}", [float(i), 0.0], "page") for i in range(101)]
    t.put(target_a, page_rows)
    q_params = dict(target_a, topK=101, queryVector={"float32": [0.0, 0.0]},
                    filter={"group": {"$eq": "page"}}, returnDistance=True, returnMetadata=True)
    l_params = dict(target_a, maxResults=1, returnData=True, returnMetadata=True)
    q_first = digest(**q_params)
    t.call("QueryVectors", node, q_params)
    t.call("ListVectors", node, l_params)
    idx_first = digest(vectorBucketName=t.bucket, prefix=prefix, maxResults=1)
    t.call("ListIndexes", node, dict(vectorBucketName=t.bucket, prefix=prefix, maxResults=1))
    idx_second = t.take("ListIndexes", node)
    require(idx_second != idx_first)

    q_tampered = t.take("QueryVectors", node, 400)
    t.call("QueryVectors", node, dict(q_params, nextToken="forged.token"), 400)
    t.take("ListVectors", node, 400)
    t.take("ListIndexes", node, 400)
    q_cross = t.take("QueryVectors", node, 400)
    t.take("ListVectors", node, 400)
    t.take("ListVectors", node, 400)
    t.take("ListIndexes", node, 400)
    q_filter_drift = t.take("QueryVectors", node, 400)
    q_vector_drift = t.take("QueryVectors", node, 400)
    q_resumed = t.take("QueryVectors", node)
    require(len({q_first, q_tampered, q_cross, q_filter_drift, q_vector_drift, q_resumed}) == 6)

    for bad_params in (
        {"segmentCount": 2, "segmentIndex": 2},
        {"segmentCount": 2},
        {"segmentCount": 17, "segmentIndex": 0},
        {"maxResults": 1001},
        {"maxResults": 0},
    ):
        t.call("ListVectors", node, dict(target_a, **bad_params), 400)

    t.cleanup(target_c, arn_c)
    t.cleanup(target_b, arn_b)
    t.cleanup(target_a, arn_a)


def bounds(t, check, nodes):
    node = nodes[0]
    rejected = set()
    if "invalid_indexes" in check:
        require(set(check["invalid_indexes"]) == {"0", "4097", "float64"})
    for dimension, kind in ((0, "float32"), (4097, "float32"), (1, "float64")):
        create = t.take("CreateIndex", node, 400)
        missing = t.take("GetIndex", node, 404)
        rejected.update((create, missing))
        # Older workers retained only digests for these random rejected names.
        if "invalid_indexes" in check:
            entry = check["invalid_indexes"][str(dimension) if kind == "float32" else kind]
            target = dict(vectorBucketName=t.bucket, indexName=entry["index"])
            require(entry["index"].startswith("s3chaos-invalid-") and missing == digest(**target) and create == digest(
                **target, tags=entry["ownership_tag"], dataType=kind, dimension=dimension, distanceMetric="euclidean"))
    require(len(rejected) == 6)
    extended = "filters" in check
    dim_resources = check["resources"][:2] if extended else check["resources"]
    for dim, resource in zip((1, 4096), dim_resources, strict=True):
        target, arn = t.create(resource, dim)
        row = vector("one", [1.0]*dim, "sample")
        t.put(target, [row])
        query = dict(indexArn=arn, queryVector=row["data"], returnDistance=True, returnMetadata=True)
        for k, status in ((1, 200), (10000, 200), (0, 400), (10001, 400)):
            t.call("QueryVectors", node, dict(query, topK=k), status)
        t.call("QueryVectors", node, dict(target, topK=1, queryVector={"float32": [1.0, 0.0]}), 400)
        if dim == 1:
            rows = [vector(f"x-{i}", [1.0], "invalid") for i in range(501)]
            t.call("PutVectors", node, dict(target, vectors=rows), 400)
            t.call("GetVectors", node, dict(target, keys=[r["key"] for r in rows[:101]]), 400)
            t.call("DeleteVectors", node, dict(target, keys=["one"] + [r["key"] for r in rows[:500]]), 400)
        t.scan(node, target, ["one"], check[str(dim)])
        if dim == 1:
            t.put(target, [vector(key, [1.0], "tied") for key in ("é", "z", "a")])
            t.call("QueryVectors", node, dict(query, topK=2, filter={"group": {"$eq": "tied"}}))
        t.cleanup(target, arn)
    if extended:
        _bounds_extended(t, check, node)


def pagination(t, check, nodes):
    writer, reader = nodes[0], nodes[-1]
    primary, secondary, anchor = check["resources"]
    prefix = primary["index"][:-1]
    require([r["index"] for r in check["resources"]] == [prefix+k for k in "bca"])
    # A short page is valid. The worker requires the very first query page to contain
    # 100 rows, then at least one row on every subsequent query page.
    prefix_pages, query_pages, list_pages = check["prefix_pages"], check["query_pages"], check["list_pages"]
    require(positive_int(prefix_pages) and 3 <= prefix_pages <= 4
            and positive_int(query_pages) and 3 <= query_pages <= 1 + 205 - 100
            and positive_int(list_pages) and list_pages * 17 >= 205 and list_pages <= 206)
    target, arn = t.create(primary, 2)
    other = t.create(secondary, 2)
    listing = dict(vectorBucketName=t.bucket, prefix=prefix, maxResults=1)
    t.call("ListIndexes", reader, dict(listing, prefix=prefix+"absent"))
    removed = t.create(anchor, 2)
    t.call("ListIndexes", writer, listing)
    t.cleanup(*removed)
    t.pages("ListIndexes", reader, listing, prefix_pages, resume=True)

    rows = [vector(f"row-{i:03}", [float(i), 0.0], "original") for i in range(205)]
    query = dict(target, topK=205, queryVector={"float32": [0.0, 0.0]}, returnDistance=True, returnMetadata=True)
    scan = dict(target, maxResults=17, returnData=True, returnMetadata=True)
    t.put(target, rows)
    t.call("QueryVectors", writer, query)
    t.call("ListVectors", writer, scan)
    change = [vector("row-200", [0.25, 0.0], "updated"), vector("row-250", [0.5, 0.0], "new")]
    t.call("PutVectors", reader, dict(target, vectors=change))
    t.call("DeleteVectors", reader, dict(target, keys=["row-201"]))
    t.pages("QueryVectors", reader, query, query_pages, resume=True)
    t.pages("ListVectors", reader, scan, list_pages, resume=True)
    t.take("QueryVectors", reader, 400)
    keys = [r["key"] for r in rows if r["key"] != "row-201"] + ["row-250"]
    for node in check["nodes"]:
        endpoint = node["endpoint"]
        require(positive_int(node["query_pages"]) and 3 <= node["query_pages"] <= len(keys))
        t.pages("QueryVectors", endpoint, query, node["query_pages"])
        t.scan(endpoint, target, keys, node["integrity"])
        t.get(endpoint, target, ["row-201"])
    # The report has a single segmented_count. Each segment starts with its own
    # reproducible body, followed by opaque continuations in live row stride order.
    starts = [digest(**target, segmentIndex=i, segmentCount=4, maxResults=20, returnData=True, returnMetadata=True)
              for i in range(4)]
    for i, first in enumerate(starts):
        require(t.take("ListVectors", reader) == first)
        seen = {first}
        while t.pending and t.pending[0]["operation"] == "ListVectors" and t.pending[0]["body_sha256"] not in starts:
            body = t.take("ListVectors", reader)
            require(body not in seen and len(seen) < 206)
            seen.add(body)
        require(len(seen)*20 >= len(keys[i::4]))
    t.cleanup(*other)
    t.cleanup(target, arn)


def text_search(t, check, nodes):
    from .text_search import ADD, REMOVE, record, text_request, text_rows

    writer, reader = nodes[0], nodes[-1]
    resource, = check["resources"]
    target, arn = t.create(resource, 1, metadataConfiguration={"nonFilterableMetadataKeys": ["body"]})
    by_arn = dict(indexArn=arn)
    rows = text_rows()
    keys = [r["key"] for r in rows]
    t.put(target, rows)
    t.scan(writer, target, keys, check["before"])
    t.call("QueryVectors", writer, text_request(arn, "amber"), 400)
    t.call("UpdateMetadataConfiguration", writer, dict(by_arn, add=ADD, delete=REMOVE), 400)
    t.call("GetIndex", writer, by_arn)

    def search(node):
        t.call("GetIndex", node, by_arn)
        for term in ("amber", "ochre", "cedar", "EMBER"):
            t.call("QueryVectors", node, text_request(arn, term))
        hybrid = dict(text_request(arn, "EMBER"), queryVector={"float32": [0.0]})
        t.call("QueryVectors", node, hybrid)
        t.call("QueryVectors", node, dict(hybrid, returnScores=False, returnMetadata=False))

    require(len(check["builds"]) == 2 and len({"active_polls" in b for b in check["builds"]}) == 1)
    for i, build in enumerate(check["builds"]):
        t.call("UpdateMetadataConfiguration", writer, dict(target, add=ADD))
        t.call("GetIndex", writer, by_arn)
        if i == 0:
            t.call("QueryVectors", writer, dict(target, topK=1, queryVector={"float32": [0.0]},
                                               returnMetadata=True, returnDistance=True, filter={"group": {"$eq": "included"}}))
            updates = [record("y-both", 1, "ember"), record("new", 50, "cedar")]
            t.call("PutVectors", reader, dict(target, vectors=updates))
            t.call("DeleteVectors", reader, dict(target, keys=["gone"]))
            keys.remove("gone")
            keys.append("new")
            t.call("GetIndex", writer, by_arn)
        # The last GetIndex belongs to verify_search. Earlier archives omit the poll count.
        polls = 0
        while len(t.pending) > 1 and t.pending[1]["operation"] == "GetIndex":
            t.call("GetIndex", writer, by_arn)
            polls += 1
        require(positive_int(build.get("active_polls", polls)) and build.get("active_polls", polls) == polls)
        search(writer)
        if i == 0:
            t.call("UpdateMetadataConfiguration", writer, dict(by_arn, delete=REMOVE))
            t.call("GetIndex", writer, by_arn)
            t.call("QueryVectors", writer, text_request(arn, "ember"), 400)
            t.scan(writer, target, keys, check["after_removal"])
    for node in check["nodes"]:
        endpoint = node["endpoint"]
        search(endpoint)
        t.get(endpoint, target, ["gone"])
        t.scan(endpoint, target, keys, node["integrity"])
    t.cleanup(target, arn)


def serial_receipts(key, data, history, check=None):
    try:
        if key == "s3-vectors-recall":
            recall_receipts(data, history)
        else:
            nodes = data["endpoints"]
            trace = Trace(history, nodes[0], data["bucket"])
            require(len({r["index"] for r in check["resources"]}) == len(check["resources"]))
            worker = {"vectors-text": text_search, "vectors-pages": pagination, "vectors-bounds": bounds}[key]
            worker(trace, check, nodes)
            require(not trace.pending)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return False
    return True
