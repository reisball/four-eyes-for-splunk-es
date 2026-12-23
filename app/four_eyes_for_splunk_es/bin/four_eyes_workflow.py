"""Four-eyes workflow for versioned ES detections and bound audit artifacts."""

import base64
import hashlib
import json
import re
import uuid

from four_eyes_claims import claim_key
from four_eyes_dac import (
    CONTENT_APP_ID,
    DacValidationError,
    build_candidate,
    canonical_json,
    canonicalize_content_models,
    content_models_hash,
    validate_model,
)
from four_eyes_logic import PersistenceVerificationError, TransitionError, validate_decision
from four_eyes_es_delivery import (
    ESDeliveryConflict,
    ESDeliveryError,
    ESDeliveryUnavailable,
    ESPostActivationConflict,
)


OPEN_STATUSES = {"pending"}
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
BASE_REQUEST_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
# A claim is only ever superseded after confirmed non-activation; the successor
# is a fresh create-once key, so exclusion never depends on deleting a claim.
SUPERSEDED_PHASE = "superseded"
MAX_CLAIM_GENERATIONS = 64


def utc_now():
    import datetime as dt
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def request_key(detection_id, candidate_version, candidate_hash, base_hash="", content_base_hash=""):
    identity = "%s\0%s\0%s\0%s\0%s" % (
        detection_id, candidate_version, candidate_hash, base_hash, content_base_hash
    )
    return "four-eyes-%s" % hashlib.sha256(identity.encode("utf-8")).hexdigest()[:40]


def transition_claim_key(request_id):
    return claim_key("request", request_id)


class DetectionWorkflow:
    """Build, bind, review, and release one deterministic local artifact."""

    def __init__(self, repository, now=utc_now, mutation_guard=None, delivery=None):
        self.repository = repository
        self.now = now
        self.mutation_guard = mutation_guard
        self.delivery = delivery

    @staticmethod
    def _api_first(record):
        return record.get("source") == "es_version_submission"

    def _require_delivery(self):
        if self.delivery is None:
            raise TransitionError("ES version delivery is unavailable.")
        return self.delivery

    def _require_gate(self, operation, expected_fingerprint=""):
        if self.mutation_guard is None:
            raise TransitionError("Four Eyes delivery gate is closed.")
        return self.mutation_guard(operation, expected_fingerprint)

    def _ready_content_models(self):
        latest = {}
        for record in self.repository.list_requests():
            if (
                record.get("status") != "approved"
                or record.get("release_status") not in {"ready", "activated"}
            ):
                continue
            candidate, checks = self._rebuild(record)
            if not all(checks.values()):
                raise TransitionError("Current Four Eyes content ledger contains a corrupt approved artifact.")
            model = candidate["model"]
            previous = latest.get(model["id"])
            if previous is None or model["version"] > previous["version"]:
                latest[model["id"]] = model
            elif model["version"] == previous["version"] and canonical_json(model) != canonical_json(previous):
                raise TransitionError("Current Four Eyes content ledger contains conflicting approved versions.")
        return canonicalize_content_models(list(latest.values()), "ready_content_models")

    def _content_baseline(self, change_type, base_model):
        models = self._ready_content_models()
        if change_type == "update":
            base = validate_model(base_model)
            if not any(model["id"] == base["id"] for model in models):
                models.append(base)
        return canonicalize_content_models(models)

    def _content_base_is_current(self, record, candidate):
        if record.get("status") == "approved" and record.get("release_status") == "ready":
            current = self._ready_content_models()
            return (
                canonical_json(current) == canonical_json(candidate["content_models"])
                and content_models_hash(current) == candidate["content_hash"]
            )
        base_model = json.loads(record["base_model"]) if record.get("base_model") else None
        current = self._content_baseline(record.get("change_type"), base_model)
        return (
            canonical_json(current) == canonical_json(candidate["content_base_models"])
            and content_models_hash(current) == candidate["content_base_hash"]
        )

    def _stage_record(self, record, candidate, change_type, base_model, actor, reason, recover=False):
        delivery = self._require_delivery()
        try:
            binding = delivery.stage(
                candidate, change_type, base_model=base_model, recover=recover
            )
        except Exception as exc:
            # An unexpected failure is as unknown as a delivery failure: persist
            # it so the staging intent stays recoverable instead of in progress.
            detail = str(exc) if isinstance(exc, ESDeliveryError) else "Unexpected %s" % type(exc).__name__
            failed = dict(record)
            failed.update({
                "status": "staging_failed",
                "release_status": "blocked_stage",
                "delivery_error": detail,
            })
            self.repository.update(failed)
            self._event(record, failed, "staging_failed", actor, detail)
            raise TransitionError("ES staging failed: %s" % detail) from exc
        staged = dict(record)
        staged.update(binding)
        staged.update({
            "status": "pending",
            "release_status": "staged_inactive",
            "staged_at": self.now(),
            "delivery_error": "",
        })
        self._persist_after_native_write(staged, "staged ES version %s" % binding.get("es_version", ""))
        self._event(
            record, staged, "staging_recovered" if recover else "staged_inactive",
            actor, reason,
        )
        return staged

    def _persist_after_native_write(self, record, resource):
        """Never report an unknown ledger write as a completed native operation."""
        try:
            self.repository.update(record)
        except Exception as exc:
            raise PersistenceVerificationError(
                "Request %s after the %s" % (record.get("_key", ""), resource), ("write_error",)
            ) from exc

    def submit(self, actor, payload):
        actor = str(actor or "").strip()
        if not actor:
            raise TransitionError("Authenticated Splunk identity is required.")
        reason = str(payload.get("reason") or "").strip()
        if not reason or len(reason) > 2000:
            raise TransitionError("Change reason is required and limited to 2000 characters.")
        change_type = str(payload.get("change_type") or "").strip().lower()
        if change_type not in {"create", "update"}:
            raise TransitionError("change_type must be create or update.")
        model = payload.get("model")
        if isinstance(model, dict):
            model = dict(model, author=actor)
        base_model = payload.get("base_model")
        base_request_id = str(payload.get("base_request_id") or "").strip()
        expected_base_candidate_hash = str(payload.get("base_candidate_hash") or "").strip()
        if change_type == "create" and base_model is not None:
            raise TransitionError("Create must not include a base model.")
        if change_type == "create" and (base_request_id or expected_base_candidate_hash):
            raise TransitionError("Create must not include a selected base version.")
        if change_type == "update" and base_model is None:
            raise TransitionError("Update is fail-closed without a complete canonical base model.")
        if change_type == "update" and (base_request_id or expected_base_candidate_hash):
            if not BASE_REQUEST_RE.fullmatch(base_request_id) or not expected_base_candidate_hash:
                raise TransitionError("Update requires a complete selected-base binding.")
            try:
                selected_base = self.repository.get(base_request_id)
                stored_base = validate_model(json.loads(selected_base.get("candidate_model") or ""))
                supplied_base = validate_model(base_model)
            except Exception as exc:
                raise TransitionError("The selected Four Eyes base version is unavailable or invalid.") from exc
            if selected_base.get("app_name") != CONTENT_APP_ID:
                raise TransitionError("The selected Four Eyes base belongs to another content app.")
            if expected_base_candidate_hash != str(selected_base.get("candidate_hash") or ""):
                raise TransitionError("The selected Four Eyes base hash changed; reload the version.")
            if canonical_json(stored_base) != canonical_json(supplied_base):
                raise TransitionError("The selected Four Eyes base model differs from the bound version.")
        try:
            content_base = self._content_baseline(change_type, base_model)
            candidate = build_candidate(model, base_model, content_base)
        except DacValidationError as exc:
            raise TransitionError(str(exc)) from exc
        if len(candidate["artifact"]) > MAX_ARTIFACT_BYTES:
            raise TransitionError("Candidate content-app artifact exceeds 8 MiB.")
        key = request_key(
            candidate["model"]["id"], candidate["model"]["version"],
            candidate["artifact_sha256"], candidate["manifest"]["base_model_sha256"],
            candidate["content_base_hash"],
        )
        existing = self.repository.get_optional(key)
        if existing:
            if self._api_first(existing) and existing.get("status") == "staging_failed":
                if actor.casefold() != str(existing.get("proposer") or "").casefold():
                    raise TransitionError("Only the original proposer may recover failed ES staging.")
                return self._stage_record(
                    existing, candidate, change_type, base_model, actor, reason, recover=True
                ), False
            if self._api_first(existing) and existing.get("status") == "staging":
                raise TransitionError("An ES staging attempt for this exact candidate is still in progress.")
            return existing, False
        api_first = self.delivery is not None
        record = {
            "_key": key,
            "detection_id": candidate["model"]["id"],
            "detection_name": candidate["model"]["name"],
            "app_name": CONTENT_APP_ID,
            "change_type": change_type,
            "proposer": actor,
            "proposed_at": self.now(),
            "operation_id": str(payload.get("operation_id") or ""),
            "reason": reason,
            "base_version": str(base_model.get("version")) if base_model else "",
            "base_hash": candidate["manifest"]["base_model_sha256"],
            "candidate_version": str(candidate["model"]["version"]),
            "candidate_hash": candidate["artifact_sha256"],
            "candidate_model_hash": candidate["model_hash"],
            "candidate_conf_hash": candidate["conf_hash"],
            "content_base_hash": candidate["content_base_hash"],
            "content_hash": candidate["content_hash"],
            "candidate_manifest_hash": candidate["manifest_hash"],
            "semantic_diff_hash": candidate["diff_hash"],
            "candidate_artifact_b64": base64.b64encode(candidate["artifact"]).decode("ascii"),
            "candidate_model": canonical_json(candidate["model"]),
            "base_model": canonical_json(base_model) if base_model else "",
            "content_base_models": canonical_json(candidate["content_base_models"]),
            "candidate_manifest": canonical_json(candidate["manifest"]),
            "semantic_diff": canonical_json(candidate["semantic_diff"]),
            "status": "staging" if api_first else "pending",
            "release_status": "staging" if api_first else "not_released",
            "decided_by": "", "decided_at": "", "decision_comment": "",
            "source": "es_version_submission" if api_first else "dac_submission",
        }
        try:
            self.repository.create(record)
        except Exception:
            existing = self.repository.get_optional(key)
            if existing is None: raise
            return existing, False
        if api_first:
            return self._stage_record(
                record, candidate, change_type, base_model, actor, reason
            ), True
        self._event({}, record, "submitted", actor, reason)
        return record, True

    def _rebuild(self, record):
        try:
            model = json.loads(record.get("candidate_model") or "")
            base = json.loads(record["base_model"]) if record.get("base_model") else None
            content_base = json.loads(record.get("content_base_models") or "")
            candidate = build_candidate(model, base, content_base)
            stored_artifact = base64.b64decode(record.get("candidate_artifact_b64") or "", validate=True)
        except Exception as exc:
            raise TransitionError("Stored candidate is corrupt or incomplete.") from exc
        checks = {
            "artifact_hash": candidate["artifact_sha256"] == record.get("candidate_hash"),
            "artifact_bytes": stored_artifact == candidate["artifact"],
            "model_hash": candidate["model_hash"] == record.get("candidate_model_hash"),
            "conf_hash": candidate["conf_hash"] == record.get("candidate_conf_hash"),
            "content_base_hash": candidate["content_base_hash"] == record.get("content_base_hash"),
            "content_hash": candidate["content_hash"] == record.get("content_hash"),
            "manifest_hash": candidate["manifest_hash"] == record.get("candidate_manifest_hash"),
            "diff_hash": candidate["diff_hash"] == record.get("semantic_diff_hash"),
            "manifest": canonical_json(candidate["manifest"]) == record.get("candidate_manifest"),
            "diff": canonical_json(candidate["semantic_diff"]) == record.get("semantic_diff"),
            "content_base": canonical_json(candidate["content_base_models"]) == record.get("content_base_models"),
        }
        return candidate, checks

    def review(self, record):
        candidate, checks = self._rebuild(record)
        api_first = self._api_first(record)
        content_base_current = True if api_first else self._content_base_is_current(record, candidate)
        es_staged_current = True
        if api_first:
            try:
                if record.get("status") in {"staging", "staging_failed"}:
                    es_staged_current = False
                elif record.get("release_status") == "active_content_unverified" or (
                    record.get("status") == "approved" and record.get("release_status") == "activated"
                ):
                    es_staged_current = self._require_delivery().verify_active(record, candidate)
                else:
                    self._require_delivery().verify_staged(record, candidate)
            except ESDeliveryConflict:
                es_staged_current = False
            except ESDeliveryUnavailable as exc:
                raise TransitionError("ES staging verification is unavailable: %s" % exc) from exc
        checks = {**checks, "content_base_current": content_base_current}
        if api_first:
            checks["es_staged_current"] = es_staged_current
        return {
            "candidate": candidate,
            "candidate_current": all(checks.values()),
            "checks": checks,
            "base": json.loads(record["base_model"]) if record.get("base_model") else None,
            "base_current": True,
            "content_base_current": content_base_current,
            "es_staged_current": es_staged_current,
        }

    def _mark_stale(self, current, actor, reason, claim, release_status="blocked_tampered"):
        updated = dict(current)
        updated.update(status="stale", release_status=release_status)
        self.repository.update(updated)
        self._set_claim_phase(claim, "stale")
        self._event(current, updated, "stale", actor, reason)
        return updated

    def _release_for_retry(self, current, claims, actor, reason):
        """Keep a confirmed non-activation retryable without weakening exclusion.

        Only a failure observed before the native activation request may release
        its claims, and only by superseding the claims this attempt owns.
        """
        updated = dict(current)
        updated["delivery_error"] = reason
        self.repository.update(updated)
        for claim in claims:
            if claim is not None:
                self._set_claim_phase(claim, SUPERSEDED_PHASE)
        self._event(current, updated, "activation_not_attempted", actor, reason)
        return updated

    def _mark_active_content_unverified(self, current, actor, comment, reason, claims, event_actor=None):
        """Record that ES may be running content nobody approved.

        The request is terminal for decisions, but it must never be presented as
        an inactive refusal: only an operator can investigate the running content.
        """
        incident = dict(current)
        incident.update({
            "status": "stale",
            "release_status": "active_content_unverified",
            "activation_requested_by": actor,
            "activation_requested_at": self.now(),
            "decision_comment": comment,
            "delivery_error": reason,
        })
        self.repository.update(incident)
        for claim in claims:
            if claim is not None:
                self._set_claim_phase(claim, "active_content_unverified")
        self._event(current, incident, "active_content_unverified", event_actor or actor, reason)
        return incident

    def _verify_api_candidate(self, current):
        candidate, checks = self._rebuild(current)
        if not all(checks.values()) or candidate["artifact_sha256"] != current.get("candidate_hash"):
            raise TransitionError("Candidate artifact changed or is corrupt.")
        self._require_delivery().verify_staged(current, candidate)
        return candidate

    @staticmethod
    def _es_claim_scope(record):
        return "es-version\0%s\0%s\0%s\0%s" % (
            record.get("app_name", ""),
            record.get("es_detection_id", ""),
            record.get("es_previous_active_version", "") or "<create>",
            record.get("es_previous_active_hash", "") or "<none>",
        )

    def _decide_api(
        self, record, action, actor, comment, expected_candidate_hash,
        nonce_key="", gate_fingerprint="",
    ):
        current = self.repository.get(record["_key"])
        action, actor, comment = validate_decision(
            current, action, actor, comment, expected_candidate_hash
        )
        approved_gate = self._require_gate("activate", gate_fingerprint) if action == "approve" else ""

        # Do not consume the immutable request claim on a transient read failure.
        try:
            self._verify_api_candidate(current)
        except ESDeliveryConflict as exc:
            raise TransitionError("The staged ES version changed: %s" % exc) from exc
        except ESDeliveryUnavailable as exc:
            raise TransitionError("ES staging verification is unavailable: %s" % exc) from exc

        claim = self._claim_transition(
            current, action, actor, nonce_key, expected_candidate_hash, approved_gate,
            comment=comment,
        )
        if claim is None:
            raise TransitionError("Request was already claimed by another transition.")
        current = self.repository.get(current["_key"])
        validate_decision(current, action, actor, comment, expected_candidate_hash)
        try:
            candidate = self._verify_api_candidate(current)
        except ESDeliveryUnavailable as exc:
            # Unreadable is not changed: nothing was activated, so stay open.
            self._release_for_retry(current, (claim,), actor, str(exc))
            raise TransitionError(
                "ES staging verification is unavailable; the request stays open for a retry."
            ) from exc
        except (TransitionError, ESDeliveryConflict) as exc:
            self._mark_stale(
                current, actor, str(exc), claim,
                "blocked_es_drift" if isinstance(exc, ESDeliveryConflict) else "blocked_tampered",
            )
            raise TransitionError("The reviewed ES version can no longer be trusted.") from exc

        version_claim = None
        if action == "approve":
            version_claim = self._claim_transition(
                current, action, actor, nonce_key, expected_candidate_hash,
                approved_gate, self._es_claim_scope(current), comment=comment,
            )
            if version_claim is None:
                self._release_for_retry(
                    current, (claim,), actor,
                    "The ES base version is claimed by another approval of this base.",
                )
                raise TransitionError("A competing candidate already claimed this ES base version.")
            try:
                self._require_delivery().verify_staged(current, candidate)
            except ESDeliveryConflict as exc:
                # This candidate drifted; the unchanged base stays approvable.
                self._mark_stale(current, actor, str(exc), claim, "blocked_es_drift")
                self._set_claim_phase(version_claim, SUPERSEDED_PHASE)
                raise TransitionError("The reviewed ES version changed before activation.") from exc
            except ESDeliveryUnavailable as exc:
                self._release_for_retry(current, (claim, version_claim), actor, str(exc))
                raise TransitionError(
                    "ES staging verification became unavailable; the request stays open for a retry."
                ) from exc
            try:
                self._require_gate("activate", approved_gate)
            except TransitionError as exc:
                self._release_for_retry(current, (claim, version_claim), actor, str(exc))
                raise
            # Write the bound intent before the native side effect, so an
            # interrupted activation can be recognised and observed afterwards.
            try:
                self._set_claim_phase(claim, "activating")
            except Exception as exc:
                raise TransitionError(
                    "The decision could not be recorded before activation; "
                    "no ES version was activated."
                ) from exc
            try:
                activation = self._require_delivery().activate(current, candidate)
            except ESPostActivationConflict as exc:
                self._mark_active_content_unverified(
                    current, actor, comment, str(exc), (claim, version_claim),
                )
                raise TransitionError(
                    "ES accepted activation but the running content could not be verified "
                    "against the approved candidate; operator investigation is required."
                ) from exc
            except ESDeliveryConflict as exc:
                # Raised by the verification inside activate(), before its POST.
                self._mark_stale(current, actor, str(exc), claim, "blocked_es_drift")
                self._set_claim_phase(version_claim, SUPERSEDED_PHASE)
                raise TransitionError("The reviewed ES version changed before activation.") from exc
            except ESDeliveryUnavailable as exc:
                blocked = dict(current)
                blocked.update({
                    "release_status": "activation_unverified",
                    "activation_requested_by": actor,
                    "activation_requested_at": self.now(),
                    "decision_comment": comment,
                    "delivery_error": str(exc),
                })
                self.repository.update(blocked)
                self._set_claim_phase(claim, "activation_unverified")
                self._set_claim_phase(version_claim, "activation_unverified")
                self._event(current, blocked, "activation_unverified", actor, str(exc))
                raise TransitionError(
                    "ES activation could not be verified; operator reconciliation is required."
                ) from exc
        else:
            activation = {}

        updated = dict(current)
        updated.update({
            "status": "approved" if action == "approve" else "rejected",
            "release_status": "activated" if action == "approve" else "staged_rejected",
            "decided_by": actor,
            "decided_at": self.now(),
            "decision_comment": comment,
            "delivery_error": "",
        })
        if action == "approve":
            updated.update(activation)
            updated["activated_at"] = self.now()
            self._persist_after_native_write(updated, "activated ES version %s" % current.get("es_version", ""))
        else:
            self.repository.update(updated)
        phase = "activated" if action == "approve" else "rejected"
        self._set_claim_phase(claim, phase)
        if version_claim is not None:
            self._set_claim_phase(version_claim, phase)
        self._event(current, updated, phase, actor, comment)
        return updated

    def decide(self, record, action, actor, comment, expected_candidate_hash, nonce_key="", gate_fingerprint=""):
        # The caller's snapshot is never authoritative. Every terminal write,
        # including stale/reconcile, shares one create-only request lock.
        current = self.repository.get(record["_key"])
        if self._api_first(current):
            return self._decide_api(
                current, action, actor, comment, expected_candidate_hash,
                nonce_key=nonce_key, gate_fingerprint=gate_fingerprint,
            )
        action, actor, comment = validate_decision(current, action, actor, comment, expected_candidate_hash)
        approved_gate = self._require_gate("release", gate_fingerprint) if action == "approve" else ""
        claim = self._claim_transition(current, action, actor, nonce_key, expected_candidate_hash, approved_gate)
        if claim is None:
            raise TransitionError("Request was already claimed by another transition.")
        current = self.repository.get(current["_key"])
        validate_decision(current, action, actor, comment, expected_candidate_hash)
        try:
            candidate, checks = self._rebuild(current)
            if not all(checks.values()) or candidate["artifact_sha256"] != expected_candidate_hash:
                raise TransitionError("Candidate artifact changed or is corrupt.")
            # A verified obsolete candidate may still be rejected.
            if action == "approve" and not self._content_base_is_current(current, candidate):
                raise TransitionError("Candidate content baseline is stale.")
        except TransitionError as exc:
            self._mark_stale(current, actor, str(exc), claim)
            raise TransitionError("Candidate changed or is corrupt, or its content baseline is stale.") from exc

        content_claim = None
        if action == "approve":
            # Serialize the actual ready ledger, not the potentially imported
            # base. Two initial updates can import different external models.
            ready_hash = content_models_hash(self._ready_content_models())
            content_claim = self._claim_transition(
                current, action, actor, nonce_key, expected_candidate_hash,
                approved_gate, ready_hash,
            )
            if content_claim is None:
                self._mark_stale(current, actor, "Stable content baseline already claimed; rebuild required.", claim)
                raise TransitionError("Stable content baseline was already claimed by another approval.")
            if not self._content_base_is_current(current, candidate):
                self._mark_stale(current, actor, "Content baseline changed; rebuild required.", claim)
                raise TransitionError("Candidate content baseline is stale.")
            try:
                self._require_gate("release", approved_gate)
            except TransitionError:
                self._mark_stale(current, actor, "Release gate changed after claim; operator review required.", claim, "blocked_gate")
                raise
        updated = dict(current)
        updated.update({"status": "approved" if action == "approve" else "rejected",
                        "release_status": "ready" if action == "approve" else "not_released",
                        "decided_by": actor, "decided_at": self.now(), "decision_comment": comment})
        self.repository.update(updated)
        phase = "released" if action == "approve" else "rejected"
        self._set_claim_phase(claim, phase)
        if content_claim is not None:
            self._set_claim_phase(content_claim, phase)
        self._event(current, updated, phase, actor, comment)
        return updated

    def _reconcile_active_content(self, current, actor):
        """Observe content ES is already running; never activate or roll it back."""
        try:
            candidate, checks = self._rebuild(current)
            if not all(checks.values()):
                raise ESDeliveryConflict("The stored candidate artifact changed.")
            verified = self._require_delivery().verify_active(current, candidate)
        except (ESDeliveryError, TransitionError) as exc:
            self._event(current, current, "active_content_unverified", actor, str(exc))
            return current
        if not verified:
            self._event(
                current, current, "active_content_unverified", actor,
                "ES is still running content that differs from the approved candidate.",
            )
            return current
        updated = dict(current)
        updated.update({
            "status": "approved",
            "release_status": "activated",
            "decided_by": current.get("activation_requested_by", ""),
            "decided_at": self.now(),
            "activated_at": self.now(),
            "es_active_version": current["es_version"],
            "es_activation_verified": True,
            "delivery_error": "",
        })
        self.repository.update(updated)
        self._event(
            current, updated, "activation_reconciled", actor,
            "Exact approved ES content verified active.",
        )
        return updated

    def _reconcile_staging(self, current, actor):
        """Complete or fail a staging intent whose native outcome was never stored."""
        try:
            candidate, checks = self._rebuild(current)
            if not all(checks.values()):
                raise TransitionError("Stored candidate is corrupt or incomplete.")
        except TransitionError as exc:
            failed = dict(current)
            failed.update({
                "status": "staging_failed",
                "release_status": "blocked_stage",
                "delivery_error": str(exc),
            })
            self.repository.update(failed)
            self._event(current, failed, "staging_failed", actor, str(exc))
            return failed
        base_model = json.loads(current["base_model"]) if current.get("base_model") else None
        try:
            # recover=True adopts only an inactive native version that matches
            # the reviewed candidate exactly, and stages nothing else twice.
            return self._stage_record(
                current, candidate, current.get("change_type"), base_model, actor,
                "Interrupted ES staging observed and completed.", recover=True,
            )
        except TransitionError:
            return self.repository.get(current["_key"])

    def _attempt_version_claim(self, record, claim):
        """The base-version claim of this attempt only; never another request's."""
        version_claim = self._live_claim(record, self._es_claim_scope(record))
        if (
            version_claim is None
            or version_claim.get("request_id") != record["_key"]
            or str(version_claim.get("nonce_key") or "") != str(claim.get("nonce_key") or "")
            or version_claim.get("phase") not in {"claimed", "activating"}
        ):
            return None
        return version_claim

    def _reconcile_decision_intent(self, current, claim, actor):
        """Complete an approval whose ES activation outlived its ledger write.

        An attempt that is not verifiably active cannot be told apart from one
        still in flight, so this observes only: it writes nothing and releases
        no claim unless ES is running the exact version the claim decided.
        """
        if (
            str(claim.get("candidate_hash") or "") != str(current.get("candidate_hash") or "")
            or not str(claim.get("actor") or "")
            or str(claim.get("actor")).casefold() == str(current.get("proposer") or "").casefold()
        ):
            return current
        try:
            candidate, checks = self._rebuild(current)
            if not all(checks.values()) or not self._require_delivery().verify_active(current, candidate):
                return current
        except (ESDeliveryError, TransitionError):
            return current
        version_claim = self._attempt_version_claim(current, claim)
        updated = dict(current)
        updated.update({
            "status": "approved",
            "release_status": "activated",
            "decided_by": str(claim.get("actor") or ""),
            "decided_at": self.now(),
            "activated_at": self.now(),
            "decision_comment": str(claim.get("comment") or ""),
            "es_active_version": current["es_version"],
            "es_activation_verified": True,
            "delivery_error": "",
        })
        self.repository.update(updated)
        self._set_claim_phase(claim, "activated")
        if version_claim is not None:
            self._set_claim_phase(version_claim, "activated")
        self._event(
            current, updated, "activation_reconciled", actor,
            "Exact ES version verified active for the recorded decision.",
        )
        return updated

    def _interrupted_decision_claim(self, current):
        if current.get("release_status") != "staged_inactive":
            return None
        claim = self._live_claim(current)
        if (
            claim is None
            or claim.get("action") != "approve"
            or claim.get("phase") not in {"claimed", "activating"}
        ):
            return None
        return claim

    def reconcile(self, request_id, actor):
        current = self.repository.get(request_id)
        if self._api_first(current) and current.get("release_status") == "active_content_unverified":
            return self._reconcile_active_content(current, actor)
        if self._api_first(current) and current.get("status") == "staging":
            return self._reconcile_staging(current, actor)
        if self._api_first(current) and current.get("release_status") == "activation_unverified":
            try:
                candidate, checks = self._rebuild(current)
                if not all(checks.values()):
                    raise ESDeliveryConflict("The stored candidate artifact changed.")
                if self._require_delivery().verify_active(current, candidate):
                    activation = {
                        "es_active_version": current["es_version"],
                        "es_activation_verified": True,
                    }
                else:
                    self._require_delivery().verify_staged(current, candidate)
                    try:
                        self._require_gate("activate")
                    except TransitionError:
                        # A closed gate withholds activation; it is not drift.
                        return current
                    activation = self._require_delivery().activate(current, candidate)
            except ESPostActivationConflict as exc:
                return self._mark_active_content_unverified(
                    current, current.get("activation_requested_by", ""),
                    current.get("decision_comment", ""), str(exc), (), event_actor=actor,
                )
            except ESDeliveryUnavailable:
                return current
            except (ESDeliveryConflict, TransitionError) as exc:
                updated = dict(current)
                updated.update({
                    "status": "stale",
                    "release_status": "blocked_es_drift",
                    "delivery_error": str(exc),
                })
                self.repository.update(updated)
                self._event(current, updated, "stale", actor, str(exc))
                return updated
            updated = dict(current)
            updated.update({
                "status": "approved",
                "release_status": "activated",
                "decided_by": current.get("activation_requested_by", ""),
                "decided_at": self.now(),
                "activated_at": self.now(),
                "delivery_error": "",
                **activation,
            })
            self.repository.update(updated)
            self._event(current, updated, "activation_reconciled", actor, "Exact ES version verified active.")
            return updated
        if self._api_first(current) and current.get("status") == "pending":
            interrupted = self._interrupted_decision_claim(current)
            if interrupted is not None:
                return self._reconcile_decision_intent(current, interrupted, actor)
        if current.get("status") != "pending":
            return current
        try:
            valid = self.review(current)["candidate_current"]
        except TransitionError:
            if self._api_first(current):
                return current
            valid = False
        if valid:
            return current
        claim = self._claim_transition(current, "reconcile", actor)
        if claim is None:
            return self.repository.get(request_id)
        current = self.repository.get(request_id)
        if current.get("status") != "pending":
            return current
        return self._mark_stale(
            current, actor,
            "ES staging verification failed." if self._api_first(current) else "Artifact verification failed.",
            claim,
            "blocked_es_drift" if self._api_first(current) else "blocked_tampered",
        )

    @staticmethod
    def _claim_generation_key(record, generation, content_base_hash=""):
        subject = (
            CONTENT_APP_ID + "\0" + content_base_hash if content_base_hash else record["_key"]
        )
        scope = subject if not generation else "%s\0retry\0%d" % (subject, generation)
        return claim_key("content", scope) if content_base_hash else transition_claim_key(scope)

    def _live_claim(self, record, content_base_hash=""):
        """Return the newest claim generation, which alone can still be active."""
        live = None
        for generation in range(MAX_CLAIM_GENERATIONS):
            existing = self.repository.get_claim_optional(
                self._claim_generation_key(record, generation, content_base_hash)
            )
            if existing is None:
                return live
            live = existing
        return live

    def _claim_transition(self, record, action, actor, nonce_key="", candidate_hash="", gate_fingerprint="", content_base_hash="", comment=""):
        content = bool(content_base_hash)
        # Random per attempt: repository read-back recovery only belongs to
        # this create, never to another HTTP invocation with the same action.
        # ES lock scopes contain NUL separators for deterministic identity.
        # Keep that identity/key unchanged, but never persist NUL in KV values.
        stored_base_hash = (
            hashlib.sha256(content_base_hash.encode("utf-8")).hexdigest()
            if "\0" in content_base_hash else content_base_hash
        )
        for generation in range(MAX_CLAIM_GENERATIONS):
            # A superseded claim proved its transition never activated anything.
            # Its successor is a new create-once key, so exactly one caller still
            # wins each generation and no claim is ever deleted or reassigned.
            key = self._claim_generation_key(record, generation, content_base_hash)
            claim = {"_key": key, "owner_id": uuid.uuid4().hex,
                     "claim_kind": "content_release" if content else "request_transition",
                     "request_id": record["_key"], "nonce_key": nonce_key, "action": action,
                     "actor": actor, "candidate_hash": candidate_hash, "comment": comment,
                     "content_base_hash": stored_base_hash, "gate_fingerprint": gate_fingerprint,
                     "generation": generation,
                     "claimed_at": self.now(), "phase": "claimed", "updated_at": self.now()}
            if self.repository.create_claim_once(claim):
                return claim
            existing = self.repository.get_claim_optional(key)
            if existing is None or existing.get("phase") != SUPERSEDED_PHASE:
                return None
        return None

    def _set_claim_phase(self, claim, phase):
        updated = dict(claim); updated["phase"] = phase; updated["updated_at"] = self.now(); self.repository.update_claim(updated)

    def _event(self, previous, updated, event_type, actor, comment):
        self.repository.append_event({"_key":"evt-%s" % uuid.uuid4().hex, "request_id":updated.get("_key", ""), "operation_id":updated.get("operation_id", ""), "event_type":event_type, "actor":actor, "event_time":self.now(), "previous_status":previous.get("status", ""), "new_status":updated.get("status", ""), "candidate_hash":updated.get("candidate_hash", ""), "comment":comment})
