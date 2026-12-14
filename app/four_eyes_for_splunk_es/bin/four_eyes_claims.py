"""Pure builders for immutable, create-once protocol claims."""

import hashlib
import uuid


def claim_key(kind, subject):
    normalized_kind = str(kind or "").strip().lower()
    normalized_subject = str(subject or "").strip()
    if normalized_kind not in {"nonce", "request", "content"} or not normalized_subject:
        raise ValueError("A supported claim kind and subject are required.")
    digest = hashlib.sha256(
        (normalized_kind + "\0" + normalized_subject).encode("utf-8")
    ).hexdigest()
    return "claim-%s-%s" % (normalized_kind, digest)


def nonce_claim(repository, nonce_key, nonce, operation, now, owner_id=None):
    claim = {
        "_key": claim_key("nonce", nonce_key),
        "owner_id": owner_id or uuid.uuid4().hex,
        "claim_kind": "nonce_consumption",
        "nonce_key": nonce_key,
        "request_id": str(nonce.get("request_id") or ""),
        "action": operation,
        "actor": str(nonce.get("actor") or ""),
        "candidate_hash": str(nonce.get("candidate_hash") or ""),
        "gate_fingerprint": str(nonce.get("gate_fingerprint") or ""),
        "claimed_at": now(),
        "phase": "consumed",
    }
    return claim if repository.create_claim_once(claim) else None
