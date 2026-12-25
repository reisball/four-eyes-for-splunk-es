"""Splunk KV persistence and public Detection-as-Code release-gate plumbing."""

import datetime as dt
import json
import re
from urllib.parse import quote

import splunk.rest as splunk_rest

from four_eyes_dac import CONTENT_APP_ID, CONTENT_MANIFEST_SCHEMA, DETECTION_CONTRACT_PROFILE
from four_eyes_es_delivery import EDITOR_BASE, VERSIONING_BASE, SplunkESVersionDelivery
from four_eyes_release_gate import APPROVAL_CONTRACT_PROFILE, ArtifactReleaseGate, contract_fingerprint

APP = "four_eyes_for_splunk_es"
APP_VERSION = "0.10.3"
REQUESTS = "four_eyes_requests"
EVENTS = "four_eyes_events"
NONCES = "four_eyes_nonces"
CLAIMS = "four_eyes_claims"
CONTROL = "four_eyes_control"
DRAFTS = "four_eyes_search_drafts"
REQUIRED_COLLECTIONS = (
    REQUESTS,
    EVENTS,
    NONCES,
    CLAIMS,
    CONTROL,
    DRAFTS,
)
NONCE_TTL_MINUTES = 5
NONCE_RETENTION_MINUTES = 60
KV_PAGE_SIZE = 1000
MAX_COLLECTION_RECORDS = 200000


class KVStorePreflightError(RuntimeError):
    """A required app-local KV collection is missing or inaccessible."""

    def __init__(self, collection, reason, status_code=None):
        self.collection = str(collection)
        self.reason = str(reason)
        self.status_code = status_code
        suffix = " (HTTP %s)" % status_code if status_code else ""
        super().__init__(
            "KV Store collection %s is unavailable: %s%s."
            % (self.collection, self.reason, suffix)
        )


def kv_uri(collection, key=None):
    uri = "/servicesNS/nobody/%s/storage/collections/data/%s" % (APP, collection)
    return uri if key is None else "%s/%s" % (uri, quote(key, safe=""))


def nonce_prune_cutoff(now):
    """Return the retention boundary for action nonces as a fixed-width UTC expiry.

    A nonce record may be deleted only once its own recorded expiry is older than
    this boundary, so every record is kept for its full lifetime plus
    ``NONCE_RETENTION_MINUTES`` of post-expiry evidence.
    """
    cutoff = now.astimezone(dt.timezone.utc) - dt.timedelta(minutes=NONCE_RETENTION_MINUTES)
    return cutoff.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def expired_nonce_query(cutoff):
    return json.dumps({"expires_at": {"$lt": str(cutoff)}})


def kv_config_uri(collection=None):
    uri = "/servicesNS/nobody/%s/storage/collections/config" % APP
    return uri if collection is None else "%s/%s" % (uri, quote(collection, safe=""))


def http_status(error):
    for name in ("statusCode", "status", "code"):
        value = getattr(error, name, None)
        try:
            if value is not None and int(value) >= 100:
                return int(value)
        except (TypeError, ValueError):
            pass
    match = re.search(r"\[HTTP\s+(\d{3})\]", str(error))
    return int(match.group(1)) if match else None


def already_exists(error):
    text = str(error).casefold()
    return http_status(error) == 409 or "already exists" in text or "duplicate" in text


class SplunkKVRepository:
    def __init__(self, session_key): self.session_key = session_key

    def ensure_collections(self):
        """Verify every Four Eyes collection and create only definitions that are absent.

        The operation never updates or deletes an existing definition or record.  A
        second request racing the first is accepted only when the create response
        explicitly says the definition already exists, followed by a successful
        data-endpoint read-back.
        """
        ready, created = [], []
        for collection in REQUIRED_COLLECTIONS:
            was_created = self._ensure_collection(collection)
            ready.append(collection)
            if was_created:
                created.append(collection)
        return {"ok": True, "ready": ready, "created": created}

    def _ensure_collection(self, collection):
        created = False
        try:
            splunk_rest.simpleRequest(
                kv_config_uri(collection), sessionKey=self.session_key,
                method="GET", raiseAllErrors=True,
            )
        except Exception as error:
            status = http_status(error)
            if status != 404:
                raise KVStorePreflightError(
                    collection,
                    "The Splunk system token cannot read the definition",
                    status,
                ) from error
            try:
                splunk_rest.simpleRequest(
                    kv_config_uri(), sessionKey=self.session_key, method="POST",
                    postargs={"name": collection, "enforceTypes": "true"},
                    raiseAllErrors=True,
                )
                created = True
            except Exception as create_error:
                if not already_exists(create_error):
                    raise KVStorePreflightError(
                        collection,
                        "The definition is missing and could not be created idempotently",
                        http_status(create_error),
                    ) from create_error

        try:
            splunk_rest.simpleRequest(
                kv_uri(collection), sessionKey=self.session_key, method="GET",
                getargs={"limit": "1"}, raiseAllErrors=True,
            )
        except Exception as error:
            status = http_status(error)
            reason = (
                "The definition exists, but the data collection is missing or hidden from the Splunk system token"
                if status == 404 else
                "The Splunk system token cannot use the data collection"
            )
            raise KVStorePreflightError(collection, reason, status) from error
        return created
    def get(self, key, collection=REQUESTS):
        _response, body = splunk_rest.simpleRequest(kv_uri(collection, key), sessionKey=self.session_key, method="GET", raiseAllErrors=True)
        value = json.loads(body)
        if not isinstance(value, dict): raise ValueError("KV Store record response is not an object.")
        return value
    def get_optional(self, key): return self.get_collection_optional(REQUESTS, key)
    def get_collection_optional(self, collection, key):
        """Read one record by its deterministic key instead of the collection.

        A key that is absent answers 404 and means absent; every other failure
        still surfaces, so a transport error is never read as a missing record.
        """
        if not str(key or ""): raise ValueError("A deterministic KV Store key is required.")
        try: return self.get(key, collection)
        except Exception as error:
            if http_status(error) == 404: return None
            raise
    def list_requests(self, key=None):
        """List the request queue, optionally narrowed to one deterministic key."""
        return self.list_collection(REQUESTS, query={"_key": str(key)} if key else None)
    def list_collection(self, collection, query=None):
        """Read a collection as explicit key-ordered pages.

        An implicit server-side result cap would silently answer part of the
        ledger as if it were all of it, so every page is requested with its own
        limit and offset and the inventory is refused once it exceeds the
        documented bound rather than completed from a truncated read.
        """
        records, skip = [], 0
        while True:
            getargs = {"limit": str(KV_PAGE_SIZE), "skip": str(skip), "sort": "_key"}
            if query: getargs["query"] = json.dumps(query, ensure_ascii=True)
            _response, body = splunk_rest.simpleRequest(kv_uri(collection), sessionKey=self.session_key, method="GET", getargs=getargs, raiseAllErrors=True)
            page = json.loads(body)
            if not isinstance(page, list): raise ValueError("KV Store collection response is not an array.")
            records.extend(page)
            if len(page) < KV_PAGE_SIZE: return records
            skip += len(page)
            if skip > MAX_COLLECTION_RECORDS:
                raise ValueError("KV Store collection %s exceeds the readable inventory bound." % collection)
    def create(self, record): self._create(REQUESTS, record)
    def update(self, record): self._update(REQUESTS, record)
    def put_nonce(self, record): self._create(NONCES, record)
    def update_nonce(self, record): self._update(NONCES, record)
    def prune_nonces(self, cutoff):
        """Delete nonce records whose recorded expiry is strictly older than cutoff.

        Only the nonce collection is addressed; the consumption claims and audit
        events that evidence a decision live in their own collections and are
        never touched.  The comparison is lexicographic over the fixed-width UTC
        expiry written by the controller, so a record that carries no expiry at
        all never matches and is retained.
        """
        splunk_rest.simpleRequest(
            kv_uri(NONCES), sessionKey=self.session_key, method="DELETE",
            getargs={"query": expired_nonce_query(cutoff)}, raiseAllErrors=True,
        )
    def get_draft_optional(self, key): return self.get_collection_optional(DRAFTS, key)
    def put_draft(self, record):
        if self.get_draft_optional(record.get("_key")) is None: self._create(DRAFTS, record)
        else: self._update(DRAFTS, record)
    def create_claim_once(self, record):
        key, owner = str(record.get("_key") or ""), str(record.get("owner_id") or "")
        if not key or not owner: raise ValueError("A deterministic claim key and owner_id are required.")
        try: self._create(CLAIMS, record); return True
        except Exception as original:
            existing = self.get_collection_optional(CLAIMS, key)
            if existing is None: raise original
            return str(existing.get("owner_id") or "") == owner
    def get_claim_optional(self, key): return self.get_collection_optional(CLAIMS, key)
    def update_claim(self, record): self._update(CLAIMS, record)
    def get_control_optional(self, key): return self.get_collection_optional(CONTROL, key)
    def put_control(self, record):
        if self.get_control_optional(record.get("_key")) is None: self._create(CONTROL, record)
        else: self._update(CONTROL, record)
    def append_event(self, record): self._create(EVENTS, record)
    def _create(self, collection, record):
        splunk_rest.simpleRequest(kv_uri(collection), sessionKey=self.session_key, method="POST", jsonargs=json.dumps(record, ensure_ascii=True), raiseAllErrors=True)
    def _update(self, collection, record):
        key = record.get("_key")
        if not key: raise ValueError("Cannot update a KV Store record without _key.")
        payload = {name:value for name,value in record.items() if not name.startswith("_")}
        splunk_rest.simpleRequest(kv_uri(collection, key), sessionKey=self.session_key, method="POST", jsonargs=json.dumps(payload, ensure_ascii=True), raiseAllErrors=True)


def delivery_contract_report():
    # The detection profile governs artifact identity, so it belongs in the
    # fingerprint: a change must read as a changed contract, not as tampering.
    contract = {
        "profile": APPROVAL_CONTRACT_PROFILE,
        "detection_contract_profile": DETECTION_CONTRACT_PROFILE,
        "app_version": APP_VERSION,
        "source_contract": "splunk/security_content@a02c60b2c7f132dda85c7e65b898317d1e9b97a9:schemas/EventBasedDetection.schema.json",
        "source_schema_sha256": "edd7f03dc62bcfa4d9d763d77bb60aed4e2b78c2f8deba6ccfc39a43cd0420d6",
        "artifact_schema": CONTENT_MANIFEST_SCHEMA,
        "output": "inactive-versioned-es-detection",
        "content_app_id": CONTENT_APP_ID,
        "content_app_enabled": True,
        "content_app_bootstrap_required": True,
        "es_versioning_required": True,
        "detections_disabled_on_submit": True,
        "release_effect": "activate-exact-reviewed-es-version",
        "activation_gate_default_enabled": True,
        "workflow_revision": "version-bound-request-and-es-base-claims-v1",
        "optional_execution_profile": "four-eyes-execution-v1",
        "audit_artifact": "deterministic-inactive-detection-snapshot-with-content-app-commitment",
        "private_es_write_routes": [
            EDITOR_BASE + "/detection/versioned",
            VERSIONING_BASE + "/detection/activation/{detection_name}",
        ],
    }
    return {"ok": True, "contract": contract, "fingerprint": contract_fingerprint(contract)}


def build_release_gate(repository):
    return ArtifactReleaseGate(repository, delivery_contract_report)


def build_es_delivery(system_token):
    return SplunkESVersionDelivery(system_token, app_name=CONTENT_APP_ID)


def public_record(record):
    allowed = {
        "_key", "detection_id", "detection_name", "app_name", "change_type",
        "proposer", "proposed_at", "operation_id", "reason", "base_version", "base_hash",
        "candidate_version", "candidate_hash", "candidate_model_hash",
        "candidate_conf_hash", "content_base_hash", "content_hash",
        "candidate_manifest_hash", "semantic_diff_hash", "candidate_manifest",
        "semantic_diff", "status", "release_status", "decided_by", "decided_at",
        "decision_comment", "source", "es_stanza_name", "es_detection_id",
        "es_version", "es_version_hash", "es_staged_content_hash",
        "es_previous_active_version", "es_previous_active_hash",
        "es_active_version", "es_activation_verified", "staged_at",
        "activated_at", "activation_requested_by", "activation_requested_at",
        "delivery_error",
    }
    return {name:value for name,value in record.items() if name in allowed}


def display_definition(candidate):
    if candidate is None: return "No canonical base model supplied."
    if isinstance(candidate, dict) and "conf" in candidate: return candidate["conf"]
    return json.dumps(candidate, ensure_ascii=False, indent=2, sort_keys=True)
