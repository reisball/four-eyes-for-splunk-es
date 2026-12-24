import copy
import json
import pathlib
import sys
import unittest

BIN = pathlib.Path(__file__).parents[1] / "app" / "four_eyes_for_splunk_es" / "bin"
sys.path.insert(0, str(BIN))

from four_eyes_dac import content_models_hash
from four_eyes_logic import TransitionError
from four_eyes_es_delivery import ESDeliveryConflict, ESDeliveryUnavailable
from four_eyes_workflow import DetectionWorkflow
from test_dac import model


class FakeRepository:
    def __init__(self, shared=None):
        shared = shared or {"records":{}, "events":[], "claims":{}}
        self.records, self.events, self.claims = shared["records"], shared["events"], shared["claims"]
    def get(self, key): return copy.deepcopy(self.records[key])
    def get_optional(self, key): return copy.deepcopy(self.records.get(key))
    def list_requests(self, key=None):
        return [copy.deepcopy(record) for record in self.records.values() if key is None or record["_key"] == key]
    def create(self, record):
        if record["_key"] in self.records: raise ValueError("duplicate")
        self.records[record["_key"]] = copy.deepcopy(record)
    def update(self, record): self.records[record["_key"]] = copy.deepcopy(record)
    def create_claim_once(self, claim):
        if claim["_key"] in self.claims: return False
        self.claims[claim["_key"]] = copy.deepcopy(claim); return True
    def get_claim_optional(self, key): return copy.deepcopy(self.claims.get(key))
    def update_claim(self, claim): self.claims[claim["_key"]] = copy.deepcopy(claim)
    def append_event(self, event): self.events.append(copy.deepcopy(event))


def allow_release(operation, fingerprint=""):
    if operation not in {"release", "activate"}: raise AssertionError(operation)
    return fingerprint or "local-contract-fingerprint"


class FakeDelivery:
    def __init__(self):
        self.drift = False
        self.unavailable_after_activation = False
        self.active = False
        self.stage_calls = []
        self.activation_calls = 0
        self.verify_calls = 0
        self.unavailable_on = 0
        self.conflict_on = 0

    def stage(self, candidate, change_type, base_model=None, recover=False):
        self.stage_calls.append((change_type, copy.deepcopy(base_model), recover))
        previous = "1.1" if change_type == "update" else ""
        return {
            "es_stanza_name": "Four Eyes - %s - Rule" % candidate["model"]["name"],
            "es_detection_id": candidate["model"]["id"],
            "es_version": "1.2" if change_type == "update" else "1.1",
            "es_version_hash": "e" * 64,
            "es_staged_content_hash": "s" * 64,
            "es_previous_active_version": previous,
            "es_previous_active_hash": "b" * 64 if previous else "",
        }

    def verify_staged(self, record, candidate):
        self.verify_calls += 1
        if self.verify_calls == self.unavailable_on:
            raise ESDeliveryUnavailable("staged version read timed out")
        if self.drift or self.verify_calls == self.conflict_on:
            raise ESDeliveryConflict("staged content changed")
        if record["es_detection_id"] != candidate["model"]["id"]:
            raise ESDeliveryConflict("identity changed")
        return {"verified": True, "version": record["es_version"]}

    def activate(self, record, candidate):
        self.verify_staged(record, candidate)
        self.activation_calls += 1
        self.active = True
        if self.unavailable_after_activation:
            raise ESDeliveryUnavailable("activation read-back timed out")
        return {"es_active_version": record["es_version"], "es_activation_verified": True}

    def verify_active(self, record, candidate):
        return self.active


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.repo = FakeRepository()
        self.workflow = DetectionWorkflow(self.repo, now=lambda:"2026-09-05T15:00:00Z", mutation_guard=allow_release)

    def submit(self, change_type="create"):
        candidate = model()
        if change_type == "create": candidate["version"] = 1
        base = None
        if change_type == "update":
            base = model(); base["version"] = 1; base["search"] = "index=old"; base["modification_date"] = "2026-09-02"
        return self.workflow.submit("alice", {"change_type":change_type,"reason":"review this","model":candidate,"base_model":base})[0]

    def test_submit_builds_immutable_inactive_artifact_without_release_gate(self):
        closed = DetectionWorkflow(self.repo, now=lambda:"now")
        record, created = closed.submit("alice", {"change_type":"create","reason":"new","model":dict(model(), version=1)})
        self.assertTrue(created)
        self.assertEqual(record["status"], "pending")
        self.assertEqual(record["release_status"], "not_released")
        # The artifact is deterministic from the record, so it is bound by hash
        # instead of stored a second time beside its own inputs.
        self.assertNotIn("candidate_artifact_b64", record)
        self.assertNotIn("content_base_models", record)
        self.assertEqual(record["app_name"], "DA-four_eyes_for_splunk_es")
        for name in ("candidate_model_hash", "candidate_conf_hash", "candidate_manifest_hash", "semantic_diff_hash"):
            self.assertRegex(record[name], r"^[0-9a-f]{64}$")
        for name in ("content_base_hash", "content_hash"):
            self.assertRegex(record[name], r"^[0-9a-f]{64}$")
        self.assertNotIn("activation_result", record)
        self.assertNotIn("gate_fingerprint", record)

    def test_submit_is_idempotent_for_exact_candidate_and_base(self):
        first = self.submit("update")
        second, created = self.workflow.submit("alice", {"change_type":"update","reason":"different display reason","model":model(),"base_model":dict(model(),version=1,search="index=old",modification_date="2026-09-02")})
        self.assertFalse(created); self.assertEqual(second["_key"], first["_key"]); self.assertEqual(len(self.repo.records), 1)

    def test_update_requires_and_binds_complete_base_snapshot(self):
        with self.assertRaisesRegex(TransitionError, "base model"):
            self.workflow.submit("alice", {"change_type":"update","reason":"x","model":model()})
        record = self.submit("update")
        review = self.workflow.review(record)
        self.assertTrue(review["candidate_current"])
        self.assertEqual(review["base"]["version"], 1)
        self.assertEqual({d["path"] for d in review["candidate"]["semantic_diff"]}, {"/modification_date","/search","/version"})

    def test_selected_base_binding_rejects_hash_or_model_forgery(self):
        base = model(); base["version"] = 1; base["search"] = "index=old"; base["modification_date"] = "2026-09-02"
        self.repo.records["four-eyes-selected"] = {
            "_key": "four-eyes-selected", "app_name": "DA-four_eyes_for_splunk_es",
            "candidate_hash": "a" * 64, "candidate_model": json.dumps(base),
        }
        payload = {
            "change_type": "update", "reason": "review this", "model": model(), "base_model": base,
            "base_request_id": "four-eyes-selected", "base_candidate_hash": "b" * 64,
        }
        with self.assertRaisesRegex(TransitionError, "base hash changed"):
            self.workflow.submit("alice", payload)
        payload["base_candidate_hash"] = "a" * 64
        payload["base_model"] = dict(base, search="index=forged")
        with self.assertRaisesRegex(TransitionError, "differs from the bound version"):
            self.workflow.submit("alice", payload)

    def test_foreign_approval_only_marks_verified_artifact_ready(self):
        record = self.submit()
        updated = self.workflow.decide(record,"approve","bob","reviewed",record["candidate_hash"],nonce_key="n1",gate_fingerprint="local-contract-fingerprint")
        self.assertEqual((updated["status"], updated["release_status"]), ("approved","ready"))
        self.assertNotIn("activation_result", updated)
        self.assertEqual(self.repo.claims[next(iter(self.repo.claims))]["phase"], "released")
        self.assertEqual(self.repo.events[-1]["event_type"], "released")
        self.assertTrue(self.workflow.review(updated)["candidate_current"])

    def test_default_closed_gate_blocks_approval_but_not_rejection(self):
        record = self.submit()
        closed = DetectionWorkflow(self.repo, now=lambda:"now")
        with self.assertRaisesRegex(TransitionError, "delivery gate is closed"):
            closed.decide(record,"approve","bob","",record["candidate_hash"])
        rejected = closed.decide(record,"reject","bob","not acceptable",record["candidate_hash"],nonce_key="n2")
        self.assertEqual((rejected["status"], rejected["release_status"]), ("rejected","not_released"))

    def test_self_approval_hash_mismatch_and_blank_rejection_fail_closed(self):
        record = self.submit()
        for args, text in [
            (("approve","ALICE","",record["candidate_hash"]),"Self-approval"),
            (("approve","bob","","wrong"),"candidate hash"),
            (("reject","bob","",record["candidate_hash"]),"comment"),
        ]:
            with self.assertRaisesRegex(TransitionError, text): self.workflow.decide(record,*args)

    def test_every_stored_artifact_binding_is_verified_and_tampering_marks_stale(self):
        mutations = {
            "candidate_model": lambda r: r["candidate_model"].replace("Credential Access", "Changed", 1),
            "candidate_manifest": lambda r: "{}",
            "semantic_diff": lambda r: "[]" if r["semantic_diff"] != "[]" else "[{}]",
            "content_base_hash": lambda r: "0" * 64,
            "content_hash": lambda r: "0" * 64,
            "candidate_model_hash": lambda r: "0" * 64,
            "candidate_conf_hash": lambda r: "0" * 64,
            "candidate_manifest_hash": lambda r: "0" * 64,
        }
        for field, mutate in mutations.items():
            repo = FakeRepository(); workflow = DetectionWorkflow(repo, now=lambda:"now", mutation_guard=allow_release)
            record = workflow.submit("alice", {"change_type":"create","reason":"x","model":dict(model(),version=1)})[0]
            corrupt = dict(record); corrupt[field] = mutate(corrupt); repo.update(corrupt)
            with self.assertRaisesRegex(TransitionError, "corrupt|changed"):
                workflow.decide(corrupt,"approve","bob","",record["candidate_hash"],nonce_key=field)
            self.assertEqual((repo.records[record["_key"]]["status"],repo.records[record["_key"]]["release_status"]),("stale","blocked_tampered"))

    def test_tampered_candidate_cannot_be_rejected_as_a_shortcut(self):
        record = self.submit()
        corrupt = dict(record); corrupt["content_base_hash"] = "0" * 64; self.repo.update(corrupt)
        with self.assertRaisesRegex(TransitionError, "changed|corrupt"):
            self.workflow.decide(corrupt, "reject", "bob", "not acceptable", record["candidate_hash"], nonce_key="reject-tampered")
        self.assertEqual((self.repo.records[record["_key"]]["status"], self.repo.records[record["_key"]]["release_status"]), ("stale", "blocked_tampered"))

    def test_tampered_base_binding_is_rejected(self):
        record = self.submit("update")
        corrupt = dict(record); corrupt["base_model"] = corrupt["base_model"].replace("index=old","index=other"); self.repo.update(corrupt)
        with self.assertRaisesRegex(TransitionError, "changed|corrupt"):
            self.workflow.decide(corrupt,"approve","bob","",record["candidate_hash"],nonce_key="base")
        self.assertEqual(self.repo.records[record["_key"]]["status"], "stale")

    def test_release_gate_is_rechecked_immediately_before_ready_transition(self):
        record = self.submit(); calls=[]
        def changing(operation, fingerprint=""):
            calls.append((operation,fingerprint))
            if len(calls)==2: raise TransitionError("gate changed")
            return "fp"
        workflow = DetectionWorkflow(self.repo, now=lambda:"now", mutation_guard=changing)
        with self.assertRaisesRegex(TransitionError,"gate changed"):
            workflow.decide(record,"approve","bob","",record["candidate_hash"],nonce_key="race")
        self.assertEqual(self.repo.records[record["_key"]]["release_status"], "blocked_gate")
        self.assertEqual(calls, [("release", ""), ("release", "fp")])

    def test_global_claim_prevents_competing_decisions(self):
        record=self.submit(); self.workflow.decide(record,"reject","bob","no",record["candidate_hash"],nonce_key="a")
        other=DetectionWorkflow(self.repo,now=lambda:"later",mutation_guard=allow_release)
        with self.assertRaisesRegex(TransitionError,"claimed|no longer pending"):
            other.decide(record,"approve","carol","",record["candidate_hash"],nonce_key="b")
        self.assertEqual(len(self.repo.claims),1)

    def test_parallel_candidates_on_same_content_baseline_fail_closed_and_rebase(self):
        first_model = dict(model(), version=1)
        second_model = copy.deepcopy(first_model)
        second_model.update({
            "id": "aaaaaaaa-1234-4234-8234-123456789abc",
            "name": "Account Anomaly",
        })
        first = self.workflow.submit("alice", {"change_type":"create","reason":"first","model":first_model})[0]
        second = self.workflow.submit("carol", {"change_type":"create","reason":"second","model":second_model})[0]
        self.assertEqual(first["content_base_hash"], second["content_base_hash"])
        self.workflow.decide(first, "approve", "bob", "", first["candidate_hash"], nonce_key="first", gate_fingerprint="local-contract-fingerprint")
        with self.assertRaisesRegex(TransitionError, "baseline is stale"):
            self.workflow.decide(second, "approve", "dave", "", second["candidate_hash"], nonce_key="second", gate_fingerprint="local-contract-fingerprint")
        self.assertEqual(self.repo.records[second["_key"]]["status"], "stale")
        rebased, created = self.workflow.submit("carol", {"change_type":"create","reason":"rebased","model":second_model})
        self.assertTrue(created)
        review = self.workflow.review(rebased)
        self.assertTrue(review["candidate_current"])
        # The rebased candidate commits to the approved first detection without
        # copying it, and reviews only the stanza it actually changes.
        self.assertNotEqual(rebased["content_base_hash"], second["content_base_hash"])
        self.assertEqual(rebased["content_base_hash"], content_models_hash([first_model]))
        self.assertEqual(
            rebased["content_hash"],
            content_models_hash([first_model, dict(second_model, author="carol")]),
        )
        self.assertEqual(review["candidate"]["conf"].count("disabled = 1"), 1)
        self.assertIn("Account Anomaly", review["candidate"]["conf"])

    def test_reconcile_only_marks_corrupt_pending_artifacts_stale(self):
        record=self.submit(); self.assertEqual(self.workflow.reconcile(record["_key"],"admin")["status"],"pending")
        corrupt=dict(record); corrupt["candidate_hash"]="0"*64; self.repo.update(corrupt)
        result=self.workflow.reconcile(record["_key"],"admin")
        self.assertEqual((result["status"],result["release_status"]),("stale","blocked_tampered"))

    def test_no_legacy_sync_method_survives(self):
        self.assertFalse(hasattr(self.workflow, "sync"))


class APIFirstWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.repo = FakeRepository()
        self.delivery = FakeDelivery()
        self.workflow = DetectionWorkflow(
            self.repo,
            now=lambda: "2026-09-07T18:00:00Z",
            mutation_guard=allow_release,
            delivery=self.delivery,
        )

    def submit(self, change_type="create"):
        candidate = dict(model(), version=1) if change_type == "create" else model()
        base = None
        if change_type == "update":
            base = dict(
                model(),
                version=1,
                search="index=old",
                modification_date="2026-09-02",
            )
        return self.workflow.submit("alice", {
            "change_type": change_type,
            "reason": "native ES review",
            "model": candidate,
            "base_model": base,
        })[0]

    def test_submit_stages_exact_inactive_es_version(self):
        record = self.submit()
        self.assertEqual((record["status"], record["release_status"]), ("pending", "staged_inactive"))
        self.assertEqual(record["source"], "es_version_submission")
        self.assertEqual(record["es_version"], "1.1")
        self.assertEqual(record["es_detection_id"], record["detection_id"])
        self.assertTrue(record["staged_at"])
        self.assertTrue(self.workflow.review(record)["candidate_current"])

    def test_approval_activates_exact_reviewed_version(self):
        record = self.submit()
        updated = self.workflow.decide(
            record, "approve", "bob", "reviewed", record["candidate_hash"],
            nonce_key="n1", gate_fingerprint="local-contract-fingerprint",
        )
        self.assertEqual((updated["status"], updated["release_status"]), ("approved", "activated"))
        self.assertEqual(updated["es_active_version"], record["es_version"])
        self.assertTrue(updated["es_activation_verified"])
        self.assertEqual(self.delivery.activation_calls, 1)
        self.assertEqual(self.repo.events[-1]["event_type"], "activated")
        self.assertTrue(self.workflow.review(updated)["candidate_current"])

    def test_api_approval_persists_kv_safe_claims_without_changing_lock_identity(self):
        from four_eyes_claims import claim_key
        from four_eyes_dac import CONTENT_APP_ID
        import hashlib

        for change_type in ("create", "update"):
            with self.subTest(change_type=change_type):
                self.setUp()
                record = self.submit(change_type)
                original_create = self.repo.create_claim_once

                def kv_create(claim):
                    if any(isinstance(value, str) and "\0" in value for value in claim.values()):
                        raise ValueError("Record cannot contain null character")
                    return original_create(claim)

                self.repo.create_claim_once = kv_create
                scope = self.workflow._es_claim_scope(record)
                expected_key = claim_key("content", CONTENT_APP_ID + "\0" + scope)
                updated = self.workflow.decide(
                    record, "approve", "bob", "reviewed", record["candidate_hash"],
                    nonce_key="kv-safe", gate_fingerprint="local-contract-fingerprint",
                )
                self.assertEqual(updated["release_status"], "activated")
                claim = self.repo.claims[expected_key]
                self.assertEqual(claim["content_base_hash"], hashlib.sha256(scope.encode("utf-8")).hexdigest())
                # Same raw scope must still collide with an existing content lock.
                self.assertIsNone(self.workflow._claim_transition(
                    record, "approve", "carol", content_base_hash=scope,
                ))

    def test_rejection_keeps_staged_version_inactive(self):
        record = self.submit()
        updated = self.workflow.decide(
            record, "reject", "bob", "not acceptable", record["candidate_hash"], nonce_key="n2"
        )
        self.assertEqual((updated["status"], updated["release_status"]), ("rejected", "staged_rejected"))
        self.assertFalse(self.delivery.active)
        self.assertEqual(self.delivery.activation_calls, 0)

    def test_es_drift_is_fail_closed_and_reconciled_stale(self):
        record = self.submit()
        self.delivery.drift = True
        review = self.workflow.review(record)
        self.assertFalse(review["candidate_current"])
        reconciled = self.workflow.reconcile(record["_key"], "operator")
        self.assertEqual((reconciled["status"], reconciled["release_status"]), ("stale", "blocked_es_drift"))

    def test_unverified_activation_is_recovered_by_observation(self):
        record = self.submit()
        self.delivery.unavailable_after_activation = True
        with self.assertRaisesRegex(TransitionError, "reconciliation"):
            self.workflow.decide(
                record, "approve", "bob", "reviewed", record["candidate_hash"],
                nonce_key="n3", gate_fingerprint="local-contract-fingerprint",
            )
        self.assertEqual(self.repo.records[record["_key"]]["release_status"], "activation_unverified")
        recovered = self.workflow.reconcile(record["_key"], "operator")
        self.assertEqual((recovered["status"], recovered["release_status"]), ("approved", "activated"))
        self.assertTrue(recovered["es_activation_verified"])

    def test_gate_change_before_activation_stays_recoverable_and_never_ambiguous(self):
        record = self.submit()
        calls = []

        def changing(operation, fingerprint=""):
            calls.append((operation, fingerprint))
            if len(calls) == 2:
                raise TransitionError("gate changed")
            return "fp"

        workflow = DetectionWorkflow(
            self.repo, now=lambda: "now", mutation_guard=changing, delivery=self.delivery
        )
        with self.assertRaisesRegex(TransitionError, "gate changed"):
            workflow.decide(
                record, "approve", "bob", "reviewed", record["candidate_hash"], nonce_key="gate"
            )
        stored = self.repo.records[record["_key"]]
        self.assertEqual((stored["status"], stored["release_status"]), ("pending", "staged_inactive"))
        self.assertEqual(self.delivery.activation_calls, 0)
        self.assertEqual(calls, [("activate", ""), ("activate", "fp")])
        self.assertEqual({claim["phase"] for claim in self.repo.claims.values()}, {"superseded"})
        self.assertEqual(self.repo.events[-1]["event_type"], "activation_not_attempted")
        reopened = self.workflow.decide(
            stored, "approve", "bob", "reviewed", record["candidate_hash"],
            nonce_key="gate-reopened", gate_fingerprint="local-contract-fingerprint",
        )
        self.assertEqual((reopened["status"], reopened["release_status"]), ("approved", "activated"))
        self.assertEqual(self.delivery.activation_calls, 1)

    def test_unavailable_verification_after_the_version_claim_keeps_the_request_open(self):
        record = self.submit()
        self.delivery.unavailable_on = 3
        with self.assertRaisesRegex(TransitionError, "stays open for a retry"):
            self.workflow.decide(
                record, "approve", "bob", "reviewed", record["candidate_hash"],
                nonce_key="flaky", gate_fingerprint="local-contract-fingerprint",
            )
        stored = self.repo.records[record["_key"]]
        self.assertEqual((stored["status"], stored["release_status"]), ("pending", "staged_inactive"))
        self.assertIn("timed out", stored["delivery_error"])
        self.assertEqual(self.delivery.activation_calls, 0)
        self.assertEqual(
            {(claim["claim_kind"], claim["phase"]) for claim in self.repo.claims.values()},
            {("request_transition", "superseded"), ("content_release", "superseded")},
        )
        retried = self.workflow.decide(
            stored, "approve", "bob", "reviewed", record["candidate_hash"],
            nonce_key="retry", gate_fingerprint="local-contract-fingerprint",
        )
        self.assertEqual((retried["status"], retried["release_status"]), ("approved", "activated"))
        self.assertEqual(retried["delivery_error"], "")
        self.assertEqual(self.delivery.activation_calls, 1)
        self.assertEqual(len(self.repo.claims), 4)

    def test_unavailable_verification_before_the_version_claim_keeps_the_request_open(self):
        record = self.submit()
        self.delivery.unavailable_on = 2
        with self.assertRaisesRegex(TransitionError, "stays open for a retry"):
            self.workflow.decide(
                record, "approve", "bob", "reviewed", record["candidate_hash"],
                nonce_key="flaky", gate_fingerprint="local-contract-fingerprint",
            )
        stored = self.repo.records[record["_key"]]
        self.assertEqual((stored["status"], stored["release_status"]), ("pending", "staged_inactive"))
        self.assertEqual(
            {(claim["claim_kind"], claim["phase"]) for claim in self.repo.claims.values()},
            {("request_transition", "superseded")},
        )
        retried = self.workflow.decide(
            stored, "approve", "carol", "reviewed", record["candidate_hash"],
            nonce_key="retry", gate_fingerprint="local-contract-fingerprint",
        )
        self.assertEqual(retried["release_status"], "activated")
        self.assertEqual(retried["decided_by"], "carol")

    def test_drift_inside_activation_also_frees_the_unchanged_base(self):
        record = self.submit("update")
        self.delivery.conflict_on = 4
        with self.assertRaisesRegex(TransitionError, "changed before activation"):
            self.workflow.decide(
                record, "approve", "bob", "reviewed", record["candidate_hash"],
                nonce_key="drift-activate", gate_fingerprint="local-contract-fingerprint",
            )
        self.assertEqual(self.delivery.activation_calls, 0)
        phases = {claim["claim_kind"]: claim["phase"] for claim in self.repo.claims.values()}
        self.assertEqual(phases, {"request_transition": "stale", "content_release": "superseded"})

    def test_drift_stales_the_candidate_but_frees_the_unchanged_base(self):
        record = self.submit("update")
        self.delivery.conflict_on = 3
        with self.assertRaisesRegex(TransitionError, "changed before activation"):
            self.workflow.decide(
                record, "approve", "bob", "reviewed", record["candidate_hash"],
                nonce_key="drift", gate_fingerprint="local-contract-fingerprint",
            )
        stored = self.repo.records[record["_key"]]
        self.assertEqual((stored["status"], stored["release_status"]), ("stale", "blocked_es_drift"))
        self.assertEqual(self.delivery.activation_calls, 0)
        phases = {claim["claim_kind"]: claim["phase"] for claim in self.repo.claims.values()}
        self.assertEqual(phases, {"request_transition": "stale", "content_release": "superseded"})
        competing = self.workflow.submit("alice", {
            "change_type": "update", "reason": "second candidate",
            "model": dict(model(), search="index=other"),
            "base_model": dict(model(), version=1, search="index=old", modification_date="2026-09-02"),
        })[0]
        approved = self.workflow.decide(
            competing, "approve", "bob", "reviewed", competing["candidate_hash"],
            nonce_key="competing", gate_fingerprint="local-contract-fingerprint",
        )
        self.assertEqual(approved["release_status"], "activated")

    def test_closed_gate_reconciliation_stays_recoverable_until_the_gate_reopens(self):
        record = self.submit()
        self.delivery.unavailable_after_activation = True
        with self.assertRaisesRegex(TransitionError, "reconciliation"):
            self.workflow.decide(
                record, "approve", "bob", "reviewed", record["candidate_hash"],
                nonce_key="unverified", gate_fingerprint="local-contract-fingerprint",
            )
        self.delivery.unavailable_after_activation = False
        self.delivery.active = False
        closed = DetectionWorkflow(self.repo, now=lambda: "now", delivery=self.delivery)
        unchanged = closed.reconcile(record["_key"], "operator")
        self.assertEqual(
            (unchanged["status"], unchanged["release_status"]), ("pending", "activation_unverified")
        )
        self.assertEqual(self.delivery.activation_calls, 1)
        recovered = self.workflow.reconcile(record["_key"], "operator")
        self.assertEqual((recovered["status"], recovered["release_status"]), ("approved", "activated"))
        self.assertEqual(recovered["decided_by"], "bob")
        self.assertEqual(self.delivery.activation_calls, 2)

    def test_staging_failure_is_persisted_and_fails_closed(self):
        def fail_stage(*_args, **_kwargs):
            raise ESDeliveryUnavailable("temporary failure")
        self.delivery.stage = fail_stage
        with self.assertRaisesRegex(TransitionError, "ES staging failed"):
            self.submit()
        record = next(iter(self.repo.records.values()))
        self.assertEqual((record["status"], record["release_status"]), ("staging_failed", "blocked_stage"))
        self.assertIn("temporary failure", record["delivery_error"])
        self.assertFalse(self.workflow.review(record)["candidate_current"])

    def test_original_proposer_can_recover_exact_failed_staging(self):
        original = self.delivery.stage
        attempts = {"count": 0}

        def fail_once(*args, **kwargs):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise ESDeliveryUnavailable("lost response")
            return original(*args, **kwargs)

        self.delivery.stage = fail_once
        with self.assertRaises(TransitionError):
            self.submit()
        recovered = self.submit()
        self.assertEqual((recovered["status"], recovered["release_status"]), ("pending", "staged_inactive"))
        self.assertTrue(self.delivery.stage_calls[-1][2])
        self.assertEqual(self.repo.events[-1]["event_type"], "staging_recovered")


if __name__ == "__main__": unittest.main()
