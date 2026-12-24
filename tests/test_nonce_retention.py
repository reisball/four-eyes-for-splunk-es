"""Bounded action-nonce retention: pruning, in-flight safety and status-only views.

The fake KV Store below evaluates the *shipped* prune query instead of
re-implementing the retention rule, so expiry boundaries are tested against the
filter the app actually sends to the Splunk KV Store.
"""
import copy
import datetime as dt
import hashlib
import json
import pathlib
import sys
import types
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import patch

BIN = pathlib.Path(__file__).parents[1] / "app" / "four_eyes_for_splunk_es" / "bin"
VIEWS = pathlib.Path(__file__).parents[1] / "app/four_eyes_for_splunk_es/default/data/ui/views"
sys.path.insert(0, str(BIN))

for name in ["splunk", "splunk.rest", "splunk.persistconn", "splunk.persistconn.application"]:
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["splunk.persistconn.application"].PersistentServerConnectionApplication = object
sys.modules["splunk"].rest = sys.modules["splunk.rest"]


def command_metadata(session_key="test-session", preview=False, finished=True):
    """Stand in for the protocol v2 getinfo metadata splunkd sends."""
    return types.SimpleNamespace(searchinfo=types.SimpleNamespace(session_key=session_key), preview=preview, finished=finished)

import four_eyes_action_rest as action
import four_eyes_carrier
import four_eyes_rest as rest
import four_eyes_runtime as runtime
from four_eyes_logic import TransitionError
from four_eyes_workflow import DetectionWorkflow
from test_dac import model
from test_workflow import FakeDelivery, FakeRepository


def iso(moment):
    return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def selected_by(query, records):
    """Apply one ``{field: {"$lt": bound}}`` KV Store query to in-memory records.

    A record without the field never matches, which is how the KV Store treats a
    missing field in a comparison.
    """
    field, condition = next(iter(json.loads(query).items()))
    bound = condition["$lt"]
    return [record for record in records if field in record and record[field] < bound]


class HttpError(RuntimeError):
    def __init__(self, status, message):
        super().__init__("[HTTP %s] %s" % (status, message))
        self.statusCode = status


class Repository(FakeRepository):
    """Request/claim fake extended with nonce storage and Splunk-like 404s."""

    def __init__(self):
        super().__init__()
        self.nonces = {}
        self.drafts = {}
        self.prune_calls = []
    def ensure_collections(self): return {"ok": True, "ready": [], "created": []}
    def get(self, key, collection=None):
        if collection is None: return super().get(key)
        if key not in self.nonces: raise HttpError(404, "record not found")
        return copy.deepcopy(self.nonces[key])
    def put_nonce(self, record): self.nonces[record["_key"]] = copy.deepcopy(record)
    def update_nonce(self, record): self.nonces[record["_key"]] = copy.deepcopy(record)
    def get_draft_optional(self, key): return copy.deepcopy(self.drafts.get(key))
    def put_draft(self, record): self.drafts[record["_key"]] = copy.deepcopy(record)
    def prune_nonces(self, cutoff):
        self.prune_calls.append(cutoff)
        for record in selected_by(runtime.expired_nonce_query(cutoff), list(self.nonces.values())):
            del self.nonces[record["_key"]]


class Gate:
    enabled = False
    def status(self): return {"enabled": self.enabled, "reason": "enabled" if self.enabled else "not_enabled", "fingerprint": "test-contract"}
    def require(self, operation, expected=""):
        if not self.enabled: raise TransitionError("closed")
        if expected and expected != "test-contract": raise TransitionError("changed")
        return "test-contract"


def carrier_queries(view):
    definition = json.loads(ET.parse(VIEWS / (view + ".xml")).findtext("definition"))
    return [source["options"]["query"] for source in definition["dataSources"].values() if "| foureyescarrier" in source["options"]["query"]]


class RetentionPolicyTests(unittest.TestCase):
    def test_retention_window_outlives_every_token_it_may_delete(self):
        now = dt.datetime(2026, 12, 24, 10, 0, 0, tzinfo=dt.timezone.utc)
        self.assertGreater(runtime.NONCE_RETENTION_MINUTES, runtime.NONCE_TTL_MINUTES)
        self.assertEqual(runtime.nonce_prune_cutoff(now), "2026-12-24T09:00:00Z")
        self.assertGreater(iso(now + dt.timedelta(minutes=runtime.NONCE_TTL_MINUTES)), runtime.nonce_prune_cutoff(now))

    def test_only_expiries_strictly_older_than_the_cutoff_are_selected(self):
        cutoff = "2026-12-24T09:00:00Z"
        records = [
            {"_key": "retired", "expires_at": "2026-12-24T08:59:59Z"},
            {"_key": "boundary", "expires_at": cutoff},
            {"_key": "retained", "expires_at": "2026-12-24T09:00:01Z"},
            {"_key": "in_flight", "expires_at": "2026-12-24T10:05:00Z"},
            {"_key": "without_expiry"},
        ]
        self.assertEqual([record["_key"] for record in selected_by(runtime.expired_nonce_query(cutoff), records)], ["retired"])

    def test_pruning_addresses_the_nonce_collection_only(self):
        calls = []

        def request(uri, **kwargs):
            calls.append((uri, kwargs))
            return {}, "{}"

        with patch.object(runtime.splunk_rest, "simpleRequest", side_effect=request, create=True):
            runtime.SplunkKVRepository("system-token").prune_nonces("2026-12-24T09:00:00Z")

        self.assertEqual(len(calls), 1)
        uri, kwargs = calls[0]
        self.assertEqual(uri, runtime.kv_uri(runtime.NONCES))
        self.assertEqual(kwargs["method"], "DELETE")
        self.assertEqual(json.loads(kwargs["getargs"]["query"]), {"expires_at": {"$lt": "2026-12-24T09:00:00Z"}})
        for evidence in (runtime.REQUESTS, runtime.EVENTS, runtime.CLAIMS, runtime.CONTROL, runtime.DRAFTS):
            self.assertNotIn(evidence, uri)

    def test_minting_refreshes_stay_bounded_by_the_documented_policy(self):
        repository = Repository()
        start = dt.datetime(2026, 12, 24, 10, 0, 0, tzinfo=dt.timezone.utc)
        interval, minted_per_refresh = 2, 3
        for index in range(0, 24 * 60, interval):
            moment = start + dt.timedelta(minutes=index)
            repository.prune_nonces(runtime.nonce_prune_cutoff(moment))
            for operation in ("submit", "builder_submit", "draft"):
                repository.put_nonce({
                    "_key": "%s-%d" % (operation, index),
                    "operation": operation,
                    "expires_at": iso(moment + dt.timedelta(minutes=runtime.NONCE_TTL_MINUTES)),
                })
        retained_refreshes = (runtime.NONCE_RETENTION_MINUTES + runtime.NONCE_TTL_MINUTES) // interval + 1
        self.assertLessEqual(len(repository.nonces), retained_refreshes * minted_per_refresh)


class CarrierMintingTests(unittest.TestCase):
    def setUp(self):
        self.repository = Repository()
        self.gate = Gate()
        self.handler = rest.FourEyesRestHandler(None, None)
        self.context = {"actor": "alice", "can_submit": True, "can_operate": False}

    def dispatch(self, payload):
        request = {
            "method": "POST", "path_info": "/carrier", "system_authtoken": "test-system",
            "session": {"user": "alice", "authtoken": "test-user"}, "payload": payload,
        }
        context = dict(self.context, can_view=True, can_decide=False, can_administer_gate=False)
        with patch.object(rest.FourEyesRestHandler, "_current_context", return_value=context), \
             patch.object(rest, "SplunkKVRepository", return_value=self.repository), \
             patch.object(rest, "build_release_gate", return_value=self.gate), \
             patch.object(rest, "log_event", side_effect=rest.log_event) as emitted:
            result = self.handler.handle(json.dumps(request))
        return result, [call.args[2] for call in emitted.call_args_list]

    def test_issuing_tokens_also_prunes_retired_records(self):
        self.repository.put_nonce({"_key": "retired", "operation": "submit", "expires_at": "2000-01-01T00:00:00Z"})
        issued = self.handler._issue_carrier_tokens(self.repository, self.gate, self.context)["payload"]
        self.assertTrue(issued["minted"])
        self.assertEqual(len(self.repository.prune_calls), 1)
        self.assertNotIn("retired", self.repository.nonces)
        self.assertEqual(len(self.repository.nonces), 3)

    def test_repeated_status_reads_mint_nothing_and_still_report_the_gate(self):
        for _ in range(50):
            status = self.handler._issue_carrier_tokens(self.repository, self.gate, self.context, status_only=True)["payload"]
        self.assertFalse(status["minted"])
        self.assertEqual([status["submit_token"], status["builder_submit_token"], status["draft_token"], status["expires_at"]], ["", "", "", ""])
        self.assertIs(status["release_gate_enabled"], False)
        self.assertEqual(status["gate_reason"], "not_enabled")
        self.assertTrue(status["can_submit"])
        self.assertEqual(self.repository.nonces, {})
        self.assertEqual(self.repository.prune_calls, [])

    def test_status_mode_is_carried_from_the_request_payload_to_the_log(self):
        status, events = self.dispatch({"mode": "status"})
        self.assertEqual(status["status"], 200)
        self.assertFalse(status["payload"]["minted"])
        self.assertIn("gate.status_read", events)
        self.assertEqual(self.repository.nonces, {})

        minted, events = self.dispatch({})
        self.assertTrue(minted["payload"]["minted"])
        self.assertIn("tokens.issued", events)
        self.assertEqual(len(self.repository.nonces), 3)

    def test_token_issuance_survives_an_unavailable_prune(self):
        class Unprunable(Repository):
            def prune_nonces(self, cutoff): raise HttpError(503, "KV Store is unavailable")

        repository = Unprunable()
        issued = self.handler._issue_carrier_tokens(repository, self.gate, self.context)["payload"]
        self.assertTrue(issued["submit_token"])
        self.assertEqual(len(repository.nonces), 3)


class DecisionTokenUnderPruningTests(unittest.TestCase):
    def setUp(self):
        self.repository = Repository()
        self.gate = Gate()
        self.gate.enabled = True
        self.delivery = FakeDelivery()
        self.workflow = DetectionWorkflow(self.repository, mutation_guard=self.gate.require, delivery=self.delivery)
        self.record = self.workflow.submit("alice", {"change_type": "create", "model": dict(model(), version=1), "reason": "review"})[0]
        self.handler = rest.FourEyesRestHandler(None, None)

    def issue(self):
        issued = self.handler._issue_decision_token(
            self.repository, self.workflow, self.gate, "bob",
            {"request_id": self.record["_key"], "candidate_hash": self.record["candidate_hash"]},
        )["payload"]
        return issued["decision_token"], hashlib.sha256(issued["decision_token"].encode()).hexdigest()

    def decide(self, token, decision="approve"):
        payload = {
            "decision_token": token, "request_id": self.record["_key"],
            "candidate_hash": self.record["candidate_hash"], "action": decision, "comment": "reviewed",
        }
        with patch.object(action, "SplunkKVRepository", return_value=self.repository), \
             patch.object(action, "build_release_gate", return_value=self.gate), \
             patch.object(action, "build_es_delivery", return_value=self.delivery):
            return action.FourEyesActionRestHandler(None, None)._run("test-system", "decide", payload, "bob")

    def test_in_flight_token_survives_a_concurrent_prune_and_remains_spendable(self):
        token, key = self.issue()
        self.assertEqual(len(self.repository.prune_calls), 1)
        self.repository.prune_nonces(runtime.nonce_prune_cutoff(dt.datetime.now(dt.timezone.utc)))
        self.assertIn(key, self.repository.nonces)
        result = self.decide(token)
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["payload"]["request"]["status"], "approved")

    def test_expired_token_inside_the_retention_window_is_rejected_but_kept(self):
        token, key = self.issue()
        now = dt.datetime.now(dt.timezone.utc)
        self.repository.nonces[key]["expires_at"] = iso(now - dt.timedelta(minutes=1))
        self.repository.prune_nonces(runtime.nonce_prune_cutoff(now))
        self.assertIn(key, self.repository.nonces)
        result = self.decide(token)
        self.assertEqual(result["status"], 409)
        self.assertIn("expired", result["payload"]["error"])
        self.assertEqual(self.repository.records[self.record["_key"]]["status"], "pending")

    def test_consumed_token_stays_unusable_after_its_record_is_pruned(self):
        token, key = self.issue()
        self.assertEqual(self.decide(token)["status"], 200)
        claims = copy.deepcopy(self.repository.claims)
        events = copy.deepcopy(self.repository.events)

        retired = self.repository.nonces[key]["expires_at"]
        self.repository.prune_nonces(iso(dt.datetime.fromisoformat(retired.replace("Z", "+00:00")) + dt.timedelta(seconds=1)))
        self.assertNotIn(key, self.repository.nonces)
        self.assertEqual(self.repository.claims, claims)
        self.assertEqual(self.repository.events, events)

        replay = self.decide(token)
        self.assertEqual(replay["status"], 409)
        self.assertEqual(replay["payload"]["error_code"], "action_token_unknown")
        self.assertEqual(self.delivery.activation_calls, 1)
        self.assertEqual(self.repository.records[self.record["_key"]]["status"], "approved")

    def test_an_unreadable_nonce_collection_is_not_reported_as_a_missing_token(self):
        token, _key = self.issue()

        class Unreadable(Repository):
            def get(self, key, collection=None):
                if collection is None: return FakeRepository.get(self, key)
                raise HttpError(503, "KV Store is unavailable")

        self.repository = Unreadable()
        with self.assertRaises(HttpError):
            self.decide(token)


class StatusViewTests(unittest.TestCase):
    def run_carrier(self, rows):
        sent = {}

        def transport(endpoint, **kwargs):
            sent.update(kwargs)
            return {}, json.dumps({"ok": True, "actor": "alice", "minted": False, "release_gate_enabled": False, "gate_reason": "not_enabled"})

        command = four_eyes_carrier.FourEyesCarrier()
        command._metadata = command_metadata()
        with patch.object(four_eyes_carrier.splunk_rest, "simpleRequest", side_effect=transport, create=True):
            output = list(command.transform(iter(rows)))
        return json.loads(sent["jsonargs"]), output[0]

    def test_only_a_status_row_asks_the_controller_to_skip_minting(self):
        self.assertEqual(self.run_carrier([{"four_eyes_mode": "status"}])[0]["mode"], "status")
        self.assertEqual(self.run_carrier([{"_four_eyes_refresh": "7"}])[0]["mode"], "tokens")
        self.assertEqual(self.run_carrier([])[0]["mode"], "tokens")

    def test_status_reads_project_empty_tokens_without_an_error(self):
        _sent, row = self.run_carrier([{"four_eyes_mode": "status"}])
        self.assertEqual(row["workflow_error"], "")
        self.assertEqual([row["submit_token"], row["builder_submit_token"], row["draft_token"]], ["", "", ""])
        self.assertEqual(row["gate_reason"], "not_enabled")

    def test_read_only_views_refresh_without_requesting_tokens(self):
        for view in ("system_status", "operations", "overview"):
            queries = carrier_queries(view)
            self.assertTrue(queries, view)
            for query in queries:
                self.assertIn('four_eyes_mode="status"', query, view)
                for token in ("submit_token", "builder_submit_token", "draft_token"):
                    self.assertNotIn(token, query, view)

    def test_views_that_act_on_behalf_of_the_user_still_receive_tokens(self):
        for view in ("creator", "spl_workshop"):
            queries = carrier_queries(view)
            self.assertTrue(queries, view)
            for query in queries:
                self.assertNotIn("four_eyes_mode", query, view)
            self.assertTrue(any("submit_token" in query for query in queries), view)


if __name__ == "__main__":
    unittest.main()
