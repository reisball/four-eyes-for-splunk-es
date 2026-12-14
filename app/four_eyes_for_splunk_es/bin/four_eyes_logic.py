"""Pure validation logic for the Four Eyes workflow."""


class TransitionError(ValueError):
    """A workflow transition was rejected."""


class PersistenceVerificationError(RuntimeError):
    """A write returned, but its authoritative read-back was missing or changed."""

    def __init__(self, resource, mismatched_fields=None):
        self.resource = str(resource or "record")
        self.mismatched_fields = tuple(mismatched_fields or ())
        super().__init__(
            "Server-side write verification for %s failed; outcome unknown."
            % self.resource
        )


def verified_readback(expected, actual, fields, resource):
    """Return the stored object only when selected immutable/status fields match."""
    if not isinstance(actual, dict):
        raise PersistenceVerificationError(resource, ("missing",))
    mismatched = [name for name in fields if actual.get(name) != expected.get(name)]
    if mismatched:
        raise PersistenceVerificationError(resource, mismatched)
    return actual


def validate_decision(record, action, actor, comment, expected_candidate_hash):
    """Validate actor, state, hash binding, and rejection requirements."""
    action = (action or "").strip().lower()
    actor = (actor or "").strip()
    comment = (comment or "").strip()

    if action not in {"approve", "reject"}:
        raise TransitionError("Unknown decision.")
    if record.get("status") != "pending":
        raise TransitionError("The request is no longer pending.")
    if not actor:
        raise TransitionError("The Splunk identity is missing.")
    if actor.casefold() == str(record.get("proposer", "")).casefold():
        raise TransitionError("Self-approval is not allowed.")
    if not expected_candidate_hash or expected_candidate_hash != record.get("candidate_hash"):
        raise TransitionError("The candidate hash has changed; reload the view.")
    if action == "reject" and not comment:
        raise TransitionError("A comment is required for rejection.")

    return action, actor, comment


def decide(record, action, actor, comment, expected_candidate_hash, now):
    """Pure projection helper; approval marks an artifact ready and deploys nothing."""
    action, actor, comment = validate_decision(
        record, action, actor, comment, expected_candidate_hash
    )
    updated = dict(record)
    updated["status"] = "approved" if action == "approve" else "rejected"
    updated["decided_by"] = actor
    updated["decided_at"] = now
    updated["decision_comment"] = comment
    updated["release_status"] = "ready" if action == "approve" else "not_released"
    return updated
