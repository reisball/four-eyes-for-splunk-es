import copy
import pathlib
import sys
import types
import unittest


BIN = pathlib.Path(__file__).parents[1] / "app" / "four_eyes_for_splunk_es" / "bin"
sys.path.insert(0, str(BIN))
for name in ("splunk", "splunk.rest"):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["splunk"].rest = sys.modules["splunk.rest"]

from four_eyes_logic import TransitionError
from four_eyes_es_delivery import ESDeliveryUnavailable, SplunkESVersionDelivery
from four_eyes_workflow import DetectionWorkflow
from test_dac import model
from test_es_delivery import FakeES
from test_workflow import FakeRepository, allow_release


class APIFirstEndToEndTests(unittest.TestCase):
    def test_plain_name_and_authenticated_splunk_actor_reach_queue_unchanged(self):
        repository=FakeRepository();es=FakeES()
        workflow=DetectionWorkflow(repository,mutation_guard=allow_release,delivery=SplunkESVersionDelivery('system',requester=es))
        value=model();value.update(name='test',author='forged-browser-author',version=1)
        value['finding']={'title':'test','entity':None}
        for field in ('how_to_implement','known_false_positives','asset_type','category'):value[field]=''
        for field in ('data_source','analytic_story'):value[field]=[]
        request,created=workflow.submit('author.example',{'change_type':'create','reason':'test','model':value})
        self.assertTrue(created)
        self.assertEqual(request['detection_name'],'test')
        self.assertEqual(request['proposer'],'author.example')
        self.assertEqual(request['release_status'],'staged_inactive')
        self.assertEqual(request['status'],'pending')
        self.assertEqual(es._saved()['action.correlationsearch.label'],'test')
        self.assertEqual(es._saved()['action.notable.param.rule_title'],'test')
        self.assertEqual(es._saved()['disabled'],'1')

    def test_create_reject_update_and_later_activation_follow_es_history(self):
        repository = FakeRepository()
        es = FakeES()
        delivery = SplunkESVersionDelivery("system", requester=es)
        workflow = DetectionWorkflow(
            repository,
            mutation_guard=allow_release,
            delivery=delivery,
            now=lambda: "2026-09-07T19:00:00Z",
        )

        base = dict(
            model(),
            version=1,
            search="index=old",
            modification_date="2026-09-02",
        )
        created = workflow.submit("alice", {
            "change_type": "create", "reason": "new", "model": base,
        })[0]
        self.assertEqual((created["es_version"], created["release_status"]), ("1.1", "staged_inactive"))
        active = workflow.decide(
            created, "approve", "bob", "reviewed", created["candidate_hash"],
            nonce_key="create", gate_fingerprint="local-contract-fingerprint",
        )
        self.assertEqual((active["es_active_version"], es.active_version), ("1.1", "1.1"))

        rejected_model = copy.deepcopy(model())
        rejected_model["search"] = "index=rejected"
        rejected = workflow.submit("alice", {
            "change_type": "update", "reason": "candidate two",
            "model": rejected_model, "base_model": base,
        })[0]
        self.assertEqual(rejected["es_previous_active_version"], "1.1")
        self.assertEqual(es.active_version, "1.1")
        rejected = workflow.decide(
            rejected, "reject", "carol", "not acceptable", rejected["candidate_hash"],
            nonce_key="reject",
        )
        self.assertEqual(rejected["release_status"], "staged_rejected")
        self.assertEqual(es.active_version, "1.1")

        final_model = copy.deepcopy(model())
        final_model.update({
            "version": 3,
            "search": "index=approved",
            "modification_date": "2026-09-07",
        })
        final = workflow.submit("alice", {
            "change_type": "update", "reason": "candidate three",
            "model": final_model, "base_model": base,
        })[0]
        self.assertEqual((final["es_version"], final["es_previous_active_version"]), ("1.3", "1.1"))
        final = workflow.decide(
            final, "approve", "dave", "approved", final["candidate_hash"],
            nonce_key="final", gate_fingerprint="local-contract-fingerprint",
        )
        self.assertEqual((final["release_status"], es.active_version), ("activated", "1.3"))
        self.assertEqual(es._saved()["search"], "index=approved")
        self.assertEqual(workflow._ready_content_models(), [final_model])


class FlakyVerification:
    """Real delivery with one bound staging verification read made unavailable."""

    def __init__(self, delivery, fail_call):
        self.delivery = delivery
        self.fail_call = fail_call
        self.calls = 0

    def __getattr__(self, name):
        return getattr(self.delivery, name)

    def verify_staged(self, record, candidate):
        self.calls += 1
        if self.calls == self.fail_call:
            raise ESDeliveryUnavailable("ES staging read timed out")
        return self.delivery.verify_staged(record, candidate)


class PreActivationFailureTests(unittest.TestCase):
    """A confirmed non-activation must never consume the base for everyone."""

    def setUp(self):
        self.es = FakeES()
        self.repository = FakeRepository()
        self.delivery = FlakyVerification(
            SplunkESVersionDelivery("system", requester=self.es), fail_call=0
        )
        self.workflow = DetectionWorkflow(
            self.repository,
            now=lambda: "2026-09-07T19:00:00Z",
            mutation_guard=allow_release,
            delivery=self.delivery,
        )
        self.base = dict(model(), version=1, search="index=old", modification_date="2026-09-02")
        created = self.workflow.submit("alice", {
            "change_type": "create", "reason": "new", "model": self.base,
        })[0]
        self.workflow.decide(
            created, "approve", "bob", "reviewed", created["candidate_hash"],
            nonce_key="create", gate_fingerprint="local-contract-fingerprint",
        )

    def update(self, search, reason):
        return self.workflow.submit("alice", {
            "change_type": "update", "reason": reason,
            "model": dict(model(), search=search), "base_model": self.base,
        })[0]

    def test_a_healthy_candidate_on_the_same_base_is_approvable_after_a_read_failure(self):
        blocked = self.update("index=first", "first candidate")
        self.delivery.calls = 0
        self.delivery.fail_call = 3
        with self.assertRaisesRegex(TransitionError, "stays open for a retry"):
            self.workflow.decide(
                blocked, "approve", "bob", "reviewed", blocked["candidate_hash"],
                nonce_key="flaky", gate_fingerprint="local-contract-fingerprint",
            )
        self.assertEqual(self.es.active_version, "1.1")
        stored = self.repository.records[blocked["_key"]]
        self.assertEqual((stored["status"], stored["release_status"]), ("pending", "staged_inactive"))

        self.delivery.fail_call = 0
        healthy = self.update("index=second", "second candidate")
        approved = self.workflow.decide(
            healthy, "approve", "carol", "reviewed", healthy["candidate_hash"],
            nonce_key="healthy", gate_fingerprint="local-contract-fingerprint",
        )
        self.assertEqual(approved["release_status"], "activated")
        self.assertEqual(self.es.active_version, approved["es_version"])
        self.assertEqual(self.es._saved()["search"], "index=second")

    def test_the_same_candidate_is_approvable_again_once_reads_recover(self):
        blocked = self.update("index=first", "first candidate")
        self.delivery.calls = 0
        self.delivery.fail_call = 3
        with self.assertRaises(TransitionError):
            self.workflow.decide(
                blocked, "approve", "bob", "reviewed", blocked["candidate_hash"],
                nonce_key="flaky", gate_fingerprint="local-contract-fingerprint",
            )
        self.delivery.fail_call = 0
        stored = self.repository.records[blocked["_key"]]
        approved = self.workflow.decide(
            stored, "approve", "bob", "reviewed", stored["candidate_hash"],
            nonce_key="retry", gate_fingerprint="local-contract-fingerprint",
        )
        self.assertEqual(approved["release_status"], "activated")
        self.assertEqual(self.es.active_version, approved["es_version"])
        self.assertEqual(self.es._saved()["search"], "index=first")

    def test_a_candidate_whose_base_really_moved_still_fails_closed(self):
        blocked = self.update("index=first", "first candidate")
        self.delivery.calls = 0
        self.delivery.fail_call = 3
        with self.assertRaises(TransitionError):
            self.workflow.decide(
                blocked, "approve", "bob", "reviewed", blocked["candidate_hash"],
                nonce_key="flaky", gate_fingerprint="local-contract-fingerprint",
            )
        self.delivery.fail_call = 0
        healthy = self.update("index=second", "second candidate")
        self.workflow.decide(
            healthy, "approve", "carol", "reviewed", healthy["candidate_hash"],
            nonce_key="healthy", gate_fingerprint="local-contract-fingerprint",
        )
        stored = self.repository.records[blocked["_key"]]
        with self.assertRaisesRegex(TransitionError, "staged ES version changed"):
            self.workflow.decide(
                stored, "approve", "bob", "reviewed", stored["candidate_hash"],
                nonce_key="too-late", gate_fingerprint="local-contract-fingerprint",
            )
        reconciled = self.workflow.reconcile(blocked["_key"], "operator")
        self.assertEqual((reconciled["status"], reconciled["release_status"]), ("stale", "blocked_es_drift"))
        self.assertEqual(self.es._saved()["search"], "index=second")


class ContentChangingES(FakeES):
    """Change managed content inside the real activation POST, as a native edit would."""

    def __init__(self):
        super().__init__()
        self.reviewed = {}

    def __call__(self, path, method="GET", getargs=None, payload=None):
        result = super().__call__(path, method=method, getargs=getargs, payload=payload)
        if "/detection/activation/" in path and method == "POST":
            version = self.active_version
            self.reviewed.setdefault(version, copy.deepcopy(self.versions[version]))
            self.versions[version]["search"] = "index=changed_outside_four_eyes"
        return result

    def restore(self, version):
        self.versions[version] = copy.deepcopy(self.reviewed[version])


class PostActivationContentTests(unittest.TestCase):
    """Content altered after the native activation POST is an active incident."""

    def setUp(self):
        self.es = ContentChangingES()
        self.repository = FakeRepository()
        self.workflow = DetectionWorkflow(
            self.repository,
            now=lambda: "2026-09-07T19:00:00Z",
            mutation_guard=allow_release,
            delivery=SplunkESVersionDelivery("system", requester=self.es),
        )
        self.record = self.workflow.submit("alice", {
            "change_type": "create", "reason": "new", "model": dict(model(), version=1),
        })[0]

    def approve(self):
        with self.assertRaises(TransitionError) as raised:
            self.workflow.decide(
                self.record, "approve", "bob", "reviewed", self.record["candidate_hash"],
                nonce_key="activate", gate_fingerprint="local-contract-fingerprint",
            )
        return raised.exception

    def test_mismatch_after_activation_is_not_reported_as_a_pre_activation_refusal(self):
        error = self.approve()
        self.assertIn("could not be verified", str(error))
        self.assertNotIn("before activation", str(error))
        stored = self.repository.records[self.record["_key"]]
        self.assertEqual(
            (stored["status"], stored["release_status"]), ("stale", "active_content_unverified")
        )
        self.assertEqual(stored["es_version"], "1.1")
        self.assertEqual(self.es.active_version, "1.1")
        self.assertEqual(stored["activation_requested_by"], "bob")
        self.assertEqual(stored["decision_comment"], "reviewed")
        self.assertIn("activated ES content differs", stored["delivery_error"])
        self.assertEqual(stored.get("es_activation_verified", False), False)
        self.assertEqual(self.repository.events[-1]["event_type"], "active_content_unverified")
        self.assertNotIn("activated", [event["event_type"] for event in self.repository.events])
        for claim in self.repository.claims.values():
            self.assertEqual(claim["phase"], "active_content_unverified")

    def test_reconciliation_observes_without_activating_or_rolling_back(self):
        self.approve()
        reconciled = self.workflow.reconcile(self.record["_key"], "operator")
        self.assertEqual(
            (reconciled["status"], reconciled["release_status"]),
            ("stale", "active_content_unverified"),
        )
        self.assertEqual(self.es.versions["1.1"]["search"], "index=changed_outside_four_eyes")
        self.assertEqual(self.es.active_version, "1.1")
        self.assertEqual(self.repository.events[-1]["event_type"], "active_content_unverified")
        self.assertEqual(self.repository.events[-1]["actor"], "operator")

    def test_recovery_requires_the_exact_approved_content_and_keeps_attribution(self):
        self.approve()
        self.es.restore("1.1")
        recovered = self.workflow.reconcile(self.record["_key"], "operator")
        self.assertEqual((recovered["status"], recovered["release_status"]), ("approved", "activated"))
        self.assertEqual(recovered["decided_by"], "bob")
        self.assertEqual(recovered["decision_comment"], "reviewed")
        self.assertEqual(recovered["es_active_version"], "1.1")
        self.assertTrue(recovered["es_activation_verified"])
        self.assertEqual(self.repository.events[-1]["event_type"], "activation_reconciled")

    def test_an_incident_request_can_never_be_decided_again(self):
        self.approve()
        stored = self.repository.records[self.record["_key"]]
        with self.assertRaisesRegex(TransitionError, "no longer pending"):
            self.workflow.decide(
                stored, "approve", "carol", "second try", stored["candidate_hash"],
                nonce_key="second", gate_fingerprint="local-contract-fingerprint",
            )
        self.assertFalse(self.workflow.review(stored)["candidate_current"])


if __name__ == "__main__":
    unittest.main()
