"""Default-on, Four Eyes-local gate for exact reviewed ES-version activation."""

import datetime as dt
import hashlib
import json
import uuid

from four_eyes_logic import TransitionError


GATE_KEY = "es_activation_gate"
# Names the local ES approval contract, not the detection content schema.
APPROVAL_CONTRACT_PROFILE = "splunk-es-versioned-approval-v1"
DEFAULT_TTL_HOURS = 24
MAX_EVIDENCE_LENGTH = 512


def utc_now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


def parse_time(value):
    return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def contract_fingerprint(contract):
    encoded = json.dumps(contract, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ArtifactReleaseGate:
    """Allow reviewed activation unless an operator explicitly disables it."""

    def __init__(self, repository, contract_provider, now=utc_now, ttl_hours=DEFAULT_TTL_HOURS):
        self.repository = repository
        self.contract_provider = contract_provider
        self.now = now
        self.ttl_hours = int(ttl_hours)
        if self.ttl_hours < 1 or self.ttl_hours > 720:
            raise ValueError("Artifact release gate TTL must be between 1 and 720 hours.")

    def contract_report(self):
        report = self.contract_provider()
        if not isinstance(report, dict) or report.get("ok") is not True:
            raise TransitionError("The local ES delivery contract is unavailable.")
        contract = report.get("contract")
        if not isinstance(contract, dict) or contract.get("profile") != APPROVAL_CONTRACT_PROFILE:
            raise TransitionError("The local contract profile is unsupported.")
        fingerprint = contract_fingerprint(contract)
        if str(report.get("fingerprint") or fingerprint) != fingerprint:
            raise TransitionError("The local contract fingerprint is inconsistent.")
        return {"ok": True, "fingerprint": fingerprint, "contract": contract}

    def status(self):
        try:
            report = self.contract_report()
        except Exception as exc:
            return {"enabled": False, "reason": "contract_unavailable", "detail": type(exc).__name__, "fingerprint": ""}
        record = self.repository.get_control_optional(GATE_KEY)
        if not record:
            return {
                "enabled": True,
                "reason": "default_enabled",
                "fingerprint": report["fingerprint"],
                "policy": "default_on",
                "source": "default",
            }
        if record.get("enabled") is False:
            return {
                "enabled": False,
                "reason": "not_enabled",
                "fingerprint": report["fingerprint"],
                "policy": "default_on",
                "source": "operator_override",
                "disabled_by": str(record.get("disabled_by") or ""),
                "disabled_at": str(record.get("disabled_at") or ""),
            }
        if record.get("enabled") is not True:
            return {
                "enabled": False,
                "reason": "invalid_control_state",
                "fingerprint": report["fingerprint"],
                "policy": "default_on",
                "source": "invalid_control_state",
            }
        fallback_reason = ""
        if record.get("contract_profile") != APPROVAL_CONTRACT_PROFILE:
            fallback_reason = "profile_changed"
        elif record.get("fingerprint") != report["fingerprint"]:
            fallback_reason = "contract_changed"
        try:
            expired = parse_time(record.get("expires_at")) <= self.now()
        except (TypeError, ValueError):
            expired = True
        if expired and not fallback_reason:
            fallback_reason = "acknowledgement_expired"
        if fallback_reason:
            return {
                "enabled": True,
                "reason": "default_enabled",
                "fingerprint": report["fingerprint"],
                "policy": "default_on",
                "source": "default",
                "fallback_from": fallback_reason,
            }
        return {
            "enabled": True,
            "reason": "enabled",
            "fingerprint": report["fingerprint"],
            "policy": "default_on",
            "source": "operator_acknowledgement",
            "acknowledged_by": str(record.get("acknowledged_by") or ""),
            "acknowledged_at": str(record.get("acknowledged_at") or ""),
            "expires_at": str(record.get("expires_at") or ""),
            "evidence_reference": str(record.get("evidence_reference") or ""),
        }

    def require(self, operation, expected_fingerprint=""):
        if operation not in {"activate", "release"}:
            raise TransitionError("Four Eyes delivery gate only authorizes reviewed activation or legacy release.")
        state = self.status()
        if state.get("enabled") is not True:
            raise TransitionError("Four Eyes delivery gate is closed (%s)." % state.get("reason", "unknown"))
        if expected_fingerprint and expected_fingerprint != state["fingerprint"]:
            raise TransitionError("The action token belongs to a stale local artifact contract.")
        return state["fingerprint"]

    def enable(self, actor, expected_fingerprint, evidence_reference, operation_id=""):
        actor = str(actor or "").strip()
        evidence = str(evidence_reference or "").strip()
        if not actor:
            raise TransitionError("The authenticated administrator identity is missing.")
        if not evidence or len(evidence) > MAX_EVIDENCE_LENGTH:
            raise TransitionError("A short reference to the local contract verification is required.")
        report = self.contract_report()
        if not expected_fingerprint or expected_fingerprint != report["fingerprint"]:
            raise TransitionError("The confirmed local contract fingerprint is no longer current.")
        now = self.now()
        record = {"_key": GATE_KEY, "enabled": True, "fingerprint": report["fingerprint"], "contract_profile": APPROVAL_CONTRACT_PROFILE, "acknowledged_by": actor, "acknowledged_at": iso(now), "expires_at": iso(now + dt.timedelta(hours=self.ttl_hours)), "evidence_reference": evidence}
        self.repository.put_control(record)
        self._audit(actor, "es_activation_gate_enabled", report["fingerprint"], evidence, operation_id)
        return self.status()

    def disable(self, actor, reason, operation_id=""):
        actor = str(actor or "").strip()
        if not actor:
            raise TransitionError("The authenticated administrator identity is missing.")
        record = dict(self.repository.get_control_optional(GATE_KEY) or {"_key": GATE_KEY})
        record.update({"enabled": False, "disabled_by": actor, "disabled_at": iso(self.now())})
        self.repository.put_control(record)
        self._audit(actor, "es_activation_gate_disabled", str(record.get("fingerprint") or ""), str(reason or "").strip(), operation_id)
        return {
            "enabled": False,
            "reason": "not_enabled",
            "fingerprint": str(record.get("fingerprint") or ""),
            "policy": "default_on",
            "source": "operator_override",
            "disabled_by": actor,
            "disabled_at": record["disabled_at"],
        }

    def _audit(self, actor, event_type, fingerprint, comment, operation_id=""):
        self.repository.append_event({"_key": "evt-%s" % uuid.uuid4().hex, "request_id": "", "operation_id": str(operation_id or ""), "event_type": event_type, "actor": actor, "event_time": iso(self.now()), "previous_status": "", "new_status": "enabled" if event_type.endswith("enabled") else "disabled", "candidate_hash": fingerprint, "comment": comment})
