#!/usr/bin/env python3
"""Offline load and regression measurement for Four Eyes ledger scaling.

Drives the shipped repository, workflow, ES delivery and search-builder code
against an in-memory KV Store and an in-memory ES stand-in, then reports stored
bytes, REST calls and wall-clock latency while the approved ledger grows.

This is a synthetic local measurement. It never contacts a Splunk instance and
says nothing about installed Splunk latency or any vendor payload limit.

    python3 scripts/measure_scaling.py --detections 20,40,60
    python3 scripts/measure_scaling.py --detections 500 --revisions 2
"""

import argparse
import copy
import hashlib
import json
import pathlib
import sys
import time
import types
from urllib.parse import unquote

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / "app" / "four_eyes_for_splunk_es" / "bin"

KV_PREFIX = "/servicesNS/nobody/four_eyes_for_splunk_es/storage/collections/"


class HttpError(Exception):
    """Minimal stand-in for the Splunk REST error surface the app inspects."""

    def __init__(self, status, message):
        self.statusCode = status
        super().__init__("[HTTP %d] %s" % (status, message))


def _matches(record, query):
    for field, condition in query.items():
        value = record.get(field)
        if isinstance(condition, dict):
            for operator, operand in condition.items():
                if operator != "$lt":
                    raise AssertionError("unsupported KV operator %s" % operator)
                if value is None or not str(value) < str(operand):
                    return False
        elif value != condition:
            return False
    return True


class FakeKVStore:
    """In-memory KV Store that counts the REST calls and bytes the app causes."""

    def __init__(self):
        self.collections = {}
        self.calls = 0
        self.read_bytes = 0
        self.write_bytes = 0
        self.records_read = 0

    def reset_counters(self):
        self.calls = 0
        self.read_bytes = 0
        self.write_bytes = 0
        self.records_read = 0

    def counters(self):
        return {
            "calls": self.calls,
            "read_bytes": self.read_bytes,
            "write_bytes": self.write_bytes,
            "records_read": self.records_read,
        }

    def stored_bytes(self, collection=None):
        names = [collection] if collection else list(self.collections)
        return sum(
            len(json.dumps(record, ensure_ascii=True))
            for name in names
            for record in self.collections.get(name, {}).values()
        )

    def record_bytes(self, collection, key):
        return len(json.dumps(self.collections[collection][key], ensure_ascii=True))

    def simple_request(
        self, uri, sessionKey=None, method="GET", getargs=None,
        postargs=None, jsonargs=None, raiseAllErrors=True,
    ):
        self.calls += 1
        if not uri.startswith(KV_PREFIX):
            raise AssertionError("unexpected KV URI %s" % uri)
        parts = uri[len(KV_PREFIX):].split("/")
        body = self._dispatch(parts, method, getargs or {}, postargs, jsonargs)
        text = json.dumps(body, ensure_ascii=True)
        self.read_bytes += len(text)
        self.records_read += len(body) if isinstance(body, list) else 1
        return {"status": "200"}, text

    def _dispatch(self, parts, method, getargs, postargs, jsonargs):
        if parts[0] == "config":
            return self._config(parts, method, postargs)
        if parts[0] != "data":
            raise AssertionError("unexpected KV endpoint %s" % "/".join(parts))
        collection = unquote(parts[1])
        records = self.collections.setdefault(collection, {})
        key = unquote(parts[2]) if len(parts) > 2 else None
        if method == "GET" and key is None:
            return self._list(records, getargs)
        if method == "GET":
            if key not in records:
                raise HttpError(404, "key not found")
            return copy.deepcopy(records[key])
        if method == "DELETE" and key is None:
            query = json.loads(getargs.get("query") or "{}")
            for name in [n for n, record in records.items() if _matches(record, query)]:
                del records[name]
            return {}
        if method == "POST":
            payload = json.loads(jsonargs)
            self.write_bytes += len(jsonargs)
            if key is None:
                key = payload.get("_key")
                if key in records:
                    raise HttpError(409, "key already exists")
                records[key] = copy.deepcopy(payload)
            else:
                if key not in records:
                    raise HttpError(404, "key not found")
                stored = dict(copy.deepcopy(payload))
                stored["_key"] = key
                records[key] = stored
            return {"_key": key}
        raise AssertionError("unexpected KV method %s" % method)

    def _config(self, parts, method, postargs):
        if method == "POST":
            self.collections.setdefault((postargs or {})["name"], {})
            return {}
        name = unquote(parts[1])
        if name not in self.collections:
            raise HttpError(404, "collection not found")
        return {"entry": [{"name": name}]}

    @staticmethod
    def _list(records, getargs):
        query = json.loads(getargs.get("query") or "{}")
        listed = [
            copy.deepcopy(record) for record in records.values()
            if _matches(record, query)
        ]
        if getargs.get("sort") == "_key":
            listed.sort(key=lambda record: str(record.get("_key") or ""))
        listed = listed[int(getargs.get("skip") or 0):]
        limit = getargs.get("limit")
        return listed[:int(limit)] if limit else listed


class FakeESFleet:
    """Versioned ES stand-in for many detections, counting every native call."""

    def __init__(self):
        self.stanzas = {}
        self.by_detection = {}
        self.calls = 0

    def reset_counters(self):
        self.calls = 0

    @staticmethod
    def _entry(content):
        return {"entry": [{"content": copy.deepcopy(content)}]}

    @staticmethod
    def _metadata(content):
        value = content["action.correlationsearch.metadata"]
        return value if isinstance(value, dict) else json.loads(value)

    @staticmethod
    def _version_tuple(value):
        return tuple(int(part) for part in str(value).split("."))

    def _state(self, stanza):
        return self.stanzas[stanza]

    def _latest(self, stanza):
        state = self._state(stanza)
        return max(state["versions"], key=self._version_tuple)

    def _saved(self, stanza):
        state = self._state(stanza)
        version = state["active"] or self._latest(stanza)
        content = copy.deepcopy(state["versions"][version])
        content["disabled"] = "0" if state["active"] else "1"
        return content

    def _editor(self, stanza, version):
        content = copy.deepcopy(self._state(stanza)["versions"][version])
        for key, default in (
            ("action.notable", "0"),
            ("action.risk", "0"),
            ("action.risk.param._risk_score", "0"),
            ("alert.digest_mode", "1"),
            ("schedule_window", "0"),
            ("schedule_priority", "default"),
        ):
            if str(content.get(key)) == default:
                content.pop(key, None)
        for key, alias in (
            ("alert_type", "counttype"),
            ("alert_comparator", "relation"),
            ("alert_threshold", "quantity"),
        ):
            if key in content and str(content[key]) == str(content.get(alias)):
                content.pop(key)
        return content

    def __call__(self, path, method="GET", getargs=None, payload=None):
        self.calls += 1
        getargs = getargs or {}
        if path.endswith("/activation") and method == "GET":
            return {"versioningActivated": True, "versioningInitialized": True}
        if path.endswith("/versioning_apps"):
            return {
                "content": [{"name": CONTENT_APP_ID, "status": "active", "disabled": False}],
                "pagination": {"offset": 0, "total": 1},
            }
        if path.endswith("/detection/version") and method == "GET":
            stanza = getargs["stanza_name"]
            state = self._state(stanza)
            current = state["active"] or self._latest(stanza)
            return {
                "metadata": self._metadata(state["versions"][current]),
                "is_active": bool(state["active"]),
            }
        if path.endswith("/content_management/detection/batch") and method == "POST":
            stanza = payload["search_list"][0]["stanza_name"]
            state = self._state(stanza)
            latest = self._latest(stanza)
            return {
                "matched_count": 1,
                "requested_count": 1,
                "detections": {
                    "%s:%s" % (stanza, CONTENT_APP_ID): {
                        "detection_id": self._metadata(self._saved(stanza))["detection_id"],
                        "version": state["active"] or latest,
                        "latest_version": latest,
                    },
                },
            }
        if "/saved/searches/" in path:
            return self._entry(self._saved(unquote(path.rsplit("/", 1)[-1])))
        if path.endswith("/detection/versions/metadata"):
            stanza = self.by_detection[getargs["detection_id"]]
            values = [
                self._metadata(content)
                for content in self._state(stanza)["versions"].values()
            ]
            return {"content": json.dumps(values), "pagination": {"total_entries": len(values)}}
        if path.endswith("/detection/versioned") and method == "GET":
            return self._entry(self._editor(getargs["detection_name"], str(getargs["version"])))
        if path.endswith("/detection/versioned") and method == "POST":
            return self._entry(self._stage(copy.deepcopy(payload), getargs))
        if "/detection/activation/" in path and method == "POST":
            stanza = unquote(path.rsplit("/", 1)[-1])
            self._state(stanza)["active"] = str(payload["version"])
            return {"success": True}
        raise AssertionError((path, method, getargs, payload))

    def _stage(self, content, getargs):
        stanza = content["name"]
        incoming = self._metadata(content)
        detection_id = incoming["detection_id"]
        if getargs.get("is_new") == "true":
            self.stanzas[stanza] = {"versions": {}, "active": ""}
            self.by_detection[detection_id] = stanza
            version = "1.1"
        else:
            major, minor = self._version_tuple(self._latest(stanza))
            version = "%d.%d" % (major, minor + 1)
        metadata = dict(incoming)
        metadata.update({
            "detection_id": detection_id,
            "detection_version": version,
            "minor_version": int(version.split(".")[1]),
            "parent_detection_version": self._state(stanza)["active"],
            "version": version,
            "version_hash": hashlib.sha256(
                ("%s:%s" % (stanza, version)).encode("ascii")
            ).hexdigest(),
        })
        content["action.correlationsearch.metadata"] = json.dumps(metadata, sort_keys=True)
        content["disabled"] = "1"
        self._state(stanza)["versions"][version] = content
        return content


def install_fakes():
    """Provide the Splunk modules the shipped code imports, without claiming any.

    Existing stand-ins stay in place so this harness can be imported next to the
    regression suite; only one scenario at a time binds the KV transport.
    """
    splunk = sys.modules.setdefault("splunk", types.ModuleType("splunk"))
    rest = sys.modules.setdefault("splunk.rest", types.ModuleType("splunk.rest"))
    persistconn = sys.modules.setdefault("splunk.persistconn", types.ModuleType("splunk.persistconn"))
    application = sys.modules.setdefault(
        "splunk.persistconn.application", types.ModuleType("splunk.persistconn.application"),
    )
    if not hasattr(application, "PersistentServerConnectionApplication"):
        application.PersistentServerConnectionApplication = object
    splunk.rest = rest
    splunk.persistconn = persistconn
    persistconn.application = application
    if str(BIN) not in sys.path:
        sys.path.insert(0, str(BIN))
    return rest


SPLUNK_REST = install_fakes()

from four_eyes_action_rest import FourEyesActionRestHandler  # noqa: E402
from four_eyes_dac import CONTENT_APP_ID  # noqa: E402
from four_eyes_es_delivery import SplunkESVersionDelivery  # noqa: E402
from four_eyes_runtime import REQUESTS, SplunkKVRepository  # noqa: E402
from four_eyes_search_builder import builder_context  # noqa: E402
from four_eyes_workflow import DetectionWorkflow  # noqa: E402


SPL_LINES = 24


def detection_model(index, version=1):
    digest = hashlib.sha256(b"four-eyes-scaling-%d" % index).hexdigest()
    identifier = "%s-%s-4%s-8%s-%s" % (
        digest[:8], digest[8:12], digest[13:16], digest[17:20], digest[20:32],
    )
    search = "index=main detection=%d\n" % index + "\n".join(
        "| eval field_%02d_%d=\"deterministic scaling payload for detection %d\"" % (line, index, index)
        for line in range(SPL_LINES)
    ) + "\n| stats count by user, dest"
    return {
        "name": "Scaling Detection %04d" % index,
        "id": identifier,
        "version": version,
        "creation_date": "2026-09-01",
        "modification_date": "2026-09-05",
        "author": "alice",
        "status": "production",
        "description": "Synthetic detection %d for offline scaling measurement." % index,
        "search": search,
        "how_to_implement": "Enable the required data source.",
        "known_false_positives": "Administrative activity.",
        "security_domain": "threat",
        "data_source": ["Endpoint.Processes"],
        "product": ["Splunk Enterprise", "Splunk Enterprise Security", "Splunk Cloud"],
        "type": "TTP",
        "finding": {"title": "Scaling finding $user$", "entity": {"field": "user", "type": "user", "score": 70}},
        "intermediate_findings": None,
        "threat_objects": [{"field": "dest", "type": "system"}],
        "analytic_story": ["Scaling"],
        "mitre_attack_id": ["T1003"],
        "asset_type": "Endpoint",
        "category": "Adversary Tactics",
        "schedule": None,
        "custom_schedule": {
            "cron_schedule": "*/5 * * * *", "schedule_window": "auto",
            "earliest_time": "-10m@m", "latest_time": "-5m@m",
        },
    }


def allow_activation(operation, fingerprint=""):
    if operation not in {"release", "activate"}:
        raise AssertionError(operation)
    return fingerprint or "local-contract-fingerprint"


class Scenario:
    """One ledger growth run over a fresh in-memory KV Store and ES stand-in."""

    def __init__(self):
        self.store = FakeKVStore()
        self.es = FakeESFleet()
        self._previous = getattr(SPLUNK_REST, "simpleRequest", None)
        SPLUNK_REST.simpleRequest = self.store.simple_request
        self.repository = SplunkKVRepository("system-token")
        self.repository.ensure_collections()
        self.workflow = DetectionWorkflow(
            self.repository,
            mutation_guard=allow_activation,
            delivery=SplunkESVersionDelivery("system-token", requester=self.es),
        )

    def close(self):
        """Hand the Splunk REST transport back to whoever owned it before."""
        if self._previous is None:
            if hasattr(SPLUNK_REST, "simpleRequest"):
                del SPLUNK_REST.simpleRequest
        else:
            SPLUNK_REST.simpleRequest = self._previous

    def __enter__(self):
        return self

    def __exit__(self, *_exception):
        self.close()
        return False

    def submit(self, model, base_model=None):
        payload = {
            "change_type": "update" if base_model else "create",
            "reason": "scaling measurement",
            "model": model,
            "base_model": base_model,
        }
        self.store.reset_counters()
        self.es.reset_counters()
        started = time.perf_counter()
        record = self.workflow.submit("alice", payload)[0]
        elapsed = time.perf_counter() - started
        return record, elapsed, self.store.counters(), self.es.calls

    def decide(self, record):
        self.store.reset_counters()
        self.es.reset_counters()
        started = time.perf_counter()
        decided = self.workflow.decide(
            record, "approve", "bob", "reviewed", record["candidate_hash"],
            nonce_key="scaling-%s" % record["_key"],
            gate_fingerprint="local-contract-fingerprint",
        )
        elapsed = time.perf_counter() - started
        return decided, elapsed, self.store.counters(), self.es.calls

    def queue_readback(self, record):
        self.store.reset_counters()
        started = time.perf_counter()
        FourEyesActionRestHandler._verified_request(self.repository, record)
        return time.perf_counter() - started, self.store.counters()

    def builder(self):
        delivery = self.workflow.delivery
        self.store.reset_counters()
        self.es.reset_counters()
        started = time.perf_counter()
        context = builder_context(
            self.repository, "alice",
            active_verifier=lambda record, model: delivery.verify_active(record, {"model": model}),
        )
        elapsed = time.perf_counter() - started
        return context, elapsed, self.store.counters(), self.es.calls


def measure(detections, revisions=0, verbose=False):
    """Approve `detections` distinct detections, then `revisions` updates each."""
    with Scenario() as scenario:
        return _measure(scenario, detections, revisions, verbose)


def _measure(scenario, detections, revisions, verbose):
    latest = {}
    submit = decide = (0.0, {}, 0)
    for index in range(detections):
        model = detection_model(index)
        record, seconds, kv, es_calls = scenario.submit(model)
        submit = (seconds, kv, es_calls)
        decided, decide_seconds, decide_kv, decide_es = scenario.decide(record)
        decide = (decide_seconds, decide_kv, decide_es)
        latest[index] = (model, decided)
        if verbose and (index + 1) % 25 == 0:
            print("  %d/%d approved (%.3fs submit)" % (index + 1, detections, seconds), flush=True)
    for round_index in range(revisions):
        for index in range(detections):
            base, _record = latest[index]
            model = detection_model(index, version=base["version"] + 1)
            model["search"] = base["search"] + "\n| eval revision=%d" % (round_index + 1)
            record, seconds, kv, es_calls = scenario.submit(model, base_model=base)
            submit = (seconds, kv, es_calls)
            decided, decide_seconds, decide_kv, decide_es = scenario.decide(record)
            decide = (decide_seconds, decide_kv, decide_es)
            latest[index] = (model, decided)
            if verbose and (index + 1) % 25 == 0:
                print("  revision %d: %d/%d (%.3fs submit)" % (round_index + 1, index + 1, detections, seconds), flush=True)
    last_record = latest[detections - 1][1]
    queue_seconds, queue_kv = scenario.queue_readback(last_record)
    context, builder_seconds, builder_kv, builder_es = scenario.builder()
    return {
        "detections": detections,
        "revisions": revisions,
        "requests": len(scenario.store.collections[REQUESTS]),
        "last_request_bytes": scenario.store.record_bytes(REQUESTS, last_record["_key"]),
        "requests_collection_bytes": scenario.store.stored_bytes(REQUESTS),
        "total_kv_bytes": scenario.store.stored_bytes(),
        "submit_seconds": submit[0],
        "submit_kv_calls": submit[1]["calls"],
        "submit_kv_read_bytes": submit[1]["read_bytes"],
        "submit_es_calls": submit[2],
        "decide_seconds": decide[0],
        "decide_kv_calls": decide[1]["calls"],
        "decide_kv_read_bytes": decide[1]["read_bytes"],
        "decide_es_calls": decide[2],
        "queue_readback_seconds": queue_seconds,
        "queue_readback_kv_calls": queue_kv["calls"],
        "queue_readback_read_bytes": queue_kv["read_bytes"],
        "builder_seconds": builder_seconds,
        "builder_kv_calls": builder_kv["calls"],
        "builder_es_calls": builder_es,
        "builder_rows": len(context["versions"]),
    }


COLUMNS = (
    ("detections", "Detections", "%d"),
    ("revisions", "Revisions", "%d"),
    ("requests", "Requests", "%d"),
    ("last_request_bytes", "Last request", "kib"),
    ("requests_collection_bytes", "Request collection", "mib"),
    ("submit_seconds", "Latest submit", "%.3f s"),
    ("submit_kv_calls", "Submit KV calls", "%d"),
    ("submit_kv_read_bytes", "Submit KV read", "mib"),
    ("submit_es_calls", "Submit ES calls", "%d"),
    ("decide_seconds", "Latest decide", "%.3f s"),
    ("decide_kv_calls", "Decide KV calls", "%d"),
    ("decide_es_calls", "Decide ES calls", "%d"),
    ("queue_readback_read_bytes", "Queue readback", "kib"),
    ("builder_seconds", "Builder context", "%.3f s"),
    ("builder_kv_calls", "Builder KV calls", "%d"),
    ("builder_es_calls", "Builder ES calls", "%d"),
)


def _cell(value, form):
    if form == "kib":
        return "%.0f KiB" % (value / 1024.0)
    if form == "mib":
        return "%.2f MiB" % (value / 1048576.0)
    return form % value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detections", default="20,40,60")
    parser.add_argument("--revisions", type=int, default=0)
    parser.add_argument("--json", action="store_true", help="print raw JSON results")
    parser.add_argument("--quiet", action="store_true", help="suppress progress output")
    arguments = parser.parse_args()
    results = []
    for count in [int(value) for value in arguments.detections.split(",") if value]:
        if not arguments.quiet:
            print("measuring %d detections, %d revisions" % (count, arguments.revisions), flush=True)
        results.append(measure(count, arguments.revisions, verbose=not arguments.quiet))
    if arguments.json:
        print(json.dumps(results, indent=2, sort_keys=True))
        return
    print("| " + " | ".join(label for _name, label, _form in COLUMNS) + " |")
    print("| " + " | ".join("---" for _column in COLUMNS) + " |")
    for result in results:
        print("| " + " | ".join(_cell(result[name], form) for name, _label, form in COLUMNS) + " |")


if __name__ == "__main__":
    main()
