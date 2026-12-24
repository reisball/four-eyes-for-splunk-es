"""Server-bound draft and update model handling for the SPL search builder."""

import copy
import datetime as dt
import hashlib
import json
import re

from four_eyes_dac import CONTENT_APP_ID
from four_eyes_logic import PersistenceVerificationError, TransitionError, verified_readback


KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
CATALOG_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,160}$")
MAX_SEARCH_LENGTH = 50000
MAX_REASON_LENGTH = 2000
DRAFTS = "four_eyes_search_drafts"


def utc_now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def draft_key(actor, base_request_id):
    value = "%s\0%s" % (str(actor).strip().casefold(), str(base_request_id).strip())
    return "draft-" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:40]


def _catalog_values(value, label):
    if isinstance(value, str):
        try:
            value = json.loads(value or "[]")
        except ValueError as exc:
            raise TransitionError("%s is not a valid JSON array." % label) from exc
    if value is None:
        value = []
    if not isinstance(value, list) or len(value) > 50:
        raise TransitionError("%s must be an array with at most 50 entries." % label)
    result = []
    for item in value:
        name = str(item or "").strip()
        if not CATALOG_NAME_RE.fullmatch(name):
            raise TransitionError("Invalid catalog entry in %s." % label)
        if name not in result:
            result.append(name)
    return result


def _base_request(repository, base_request_id):
    if not KEY_RE.fullmatch(str(base_request_id or "")):
        raise TransitionError("A valid Four Eyes base request ID is required.")
    try:
        record = repository.get(str(base_request_id))
    except Exception as exc:
        raise TransitionError("The selected Four Eyes base was not found.") from exc
    if record.get("app_name") != CONTENT_APP_ID:
        raise TransitionError("The selected detection does not belong to the Four Eyes content app.")
    try:
        model = json.loads(record.get("candidate_model") or "")
    except (TypeError, ValueError) as exc:
        raise TransitionError("The selected Four Eyes base does not contain a valid canonical model.") from exc
    if not isinstance(model, dict) or not model.get("id") or not model.get("name"):
        raise TransitionError("The selected Four Eyes base is incomplete.")
    return record, model


def save_search_draft(repository, actor, payload, now=utc_now):
    actor = str(actor or "").strip()
    if not actor:
        raise TransitionError("The authenticated Splunk identity is missing.")
    base_request_id = str(payload.get("base_request_id") or "").strip()
    base_record, base_model = _base_request(repository, base_request_id)
    expected_base_hash = str(payload.get("base_candidate_hash") or "").strip()
    if expected_base_hash and expected_base_hash != str(base_record.get("candidate_hash") or ""):
        raise TransitionError("The selected Four Eyes base has changed; reload the detection.")
    activated = base_record.get("status") == "approved" and base_record.get("release_status") == "activated"
    if not activated and str(base_record.get("proposer") or "").casefold() != actor.casefold():
        raise TransitionError("Only the original submitter can use inactive Four Eyes versions as a draft.")
    search = str(payload.get("search") or "").strip()
    reason = str(payload.get("reason") or "").strip()
    if not search:
        raise TransitionError("The SPL search must not be empty.")
    if len(search) > MAX_SEARCH_LENGTH:
        raise TransitionError("The SPL search is too long.")
    if len(reason) > MAX_REASON_LENGTH:
        raise TransitionError("The change reason is too long.")
    macros = _catalog_values(payload.get("selected_macros"), "Macros")
    lookups = _catalog_values(payload.get("selected_lookups"), "Lookups")
    key = draft_key(actor, base_request_id)
    existing = repository.get_draft_optional(key)
    if existing is not None and str(existing.get("owner") or "").casefold() != actor.casefold():
        raise TransitionError("The saved draft belongs to another identity.")
    timestamp = now()
    draft = {
        "_key": key,
        "owner": actor,
        "base_request_id": base_request_id,
        "base_candidate_hash": str(base_record.get("candidate_hash") or ""),
        "detection_id": str(base_model.get("id") or ""),
        "detection_name": str(base_model.get("name") or ""),
        "base_version": str(base_model.get("version") or ""),
        "search": search,
        "selected_macros": json.dumps(macros, ensure_ascii=True),
        "selected_lookups": json.dumps(lookups, ensure_ascii=True),
        "reason": reason,
        "created_at": str((existing or {}).get("created_at") or timestamp),
        "updated_at": timestamp,
        "last_request_id": str((existing or {}).get("last_request_id") or ""),
        "submitted_at": str((existing or {}).get("submitted_at") or ""),
        "last_operation_id": str(payload.get("operation_id") or ""),
    }
    repository.put_draft(draft)
    try:
        read_back = repository.get_draft_optional(key)
    except Exception as exc:
        raise PersistenceVerificationError("Draft %s" % key, ("read_error",)) from exc
    stored = verified_readback(
        draft,
        read_back,
        (
            "_key", "owner", "base_request_id", "base_candidate_hash", "search",
            "selected_macros", "selected_lookups", "reason", "updated_at",
            "last_operation_id",
        ),
        "Draft %s" % key,
    )
    return stored, base_record, base_model


def build_update_model(base_record, base_model, actor, search, now=utc_now):
    if base_record.get("status") != "approved" or base_record.get("release_status") != "activated":
        raise TransitionError("Only an activated Four Eyes version can be submitted as a base.")
    if str(base_record.get("candidate_hash") or "") == "":
        raise TransitionError("The base hash is missing.")
    candidate = copy.deepcopy(base_model)
    try:
        candidate["version"] = int(base_model.get("version")) + 1
    except (TypeError, ValueError) as exc:
        raise TransitionError("The base version is invalid.") from exc
    candidate["search"] = str(search).strip()
    candidate["author"] = str(actor).strip()
    candidate["modification_date"] = now()[:10]
    return candidate


def submit_search_draft(repository, workflow, actor, payload, now=utc_now):
    draft, base_record, base_model = save_search_draft(repository, actor, payload, now=now)
    if draft["base_candidate_hash"] != str(base_record.get("candidate_hash") or ""):
        raise TransitionError("The Four Eyes base has changed since the draft was saved.")
    candidate = build_update_model(base_record, base_model, actor, draft["search"], now=now)
    record, created = workflow.submit(actor, {
        "change_type": "update",
        "reason": draft["reason"] or "SPL search updated in the Four Eyes search builder.",
        "model": candidate,
        "base_model": base_model,
        "operation_id": str(payload.get("operation_id") or ""),
    })
    updated = dict(draft)
    updated["last_request_id"] = record["_key"]
    updated["submitted_at"] = now()
    updated["last_operation_id"] = str(payload.get("operation_id") or "")
    repository.put_draft(updated)
    try:
        read_back = repository.get_draft_optional(updated["_key"])
    except Exception as exc:
        raise PersistenceVerificationError("Draft %s" % updated["_key"], ("read_error",)) from exc
    stored = verified_readback(
        updated,
        read_back,
        ("_key", "owner", "last_request_id", "submitted_at", "last_operation_id"),
        "Draft %s" % updated["_key"],
    )
    return stored, record, created


def _verify_current_versions(candidates, active_verifier):
    """Verify natively only the newest ledger-activated version per detection.

    Superseded versions keep the truthful historical state their own ledger
    records carry, so native reads stay bounded by the number of detections
    instead of growing with every approved revision ever recorded.
    """
    if active_verifier is None:
        for _ledger_key, item, _record, _model in candidates.values():
            item["active_check"] = "ledger"
            item["version_state"] = "active"
            item["eligible_for_submit"] = "true"
        return
    for _ledger_key, item, record, model in candidates.values():
        try:
            active_current = bool(active_verifier(record, model))
            item["active_check"] = "verified"
        except Exception:
            active_current = False
            item["active_check"] = "unavailable"
        if active_current:
            item["version_state"] = "active"
            item["eligible_for_submit"] = "true"


def builder_context(repository, actor, active_verifier=None):
    actor = str(actor or "").strip()
    versions = []
    candidates = {}
    for record in repository.list_requests():
        if record.get("app_name") != CONTENT_APP_ID:
            continue
        ledger_activated = record.get("status") == "approved" and record.get("release_status") == "activated"
        own_record = str(record.get("proposer") or "").casefold() == actor.casefold()
        if not ledger_activated and not own_record:
            continue
        try:
            model = json.loads(record.get("candidate_model") or "")
        except (TypeError, ValueError):
            continue
        if not isinstance(model, dict) or not model.get("id") or not model.get("name"):
            continue
        try:
            model_version = int(model.get("version"))
        except (TypeError, ValueError):
            continue
        if model_version < 1:
            continue
        detection_id = str(model.get("id") or "")
        item = {
            "row_kind": "version",
            "base_request_id": str(record.get("_key") or ""),
            "detection_id": detection_id,
            "detection_name": str(model.get("name") or record.get("detection_name") or ""),
            "base_version": str(model_version),
            "base_search": str(model.get("search") or ""),
            "base_candidate_hash": str(record.get("candidate_hash") or ""),
            "candidate_model": str(record.get("candidate_model") or ""),
            "es_version": str(record.get("es_version") or ""),
            "status": str(record.get("status") or ""),
            "release_status": str(record.get("release_status") or ""),
            "active_check": "ledger",
            "version_state": "historical" if ledger_activated else "inactive",
            "eligible_for_submit": "false",
            "proposed_at": str(record.get("proposed_at") or ""),
        }
        versions.append((item, record, model, ledger_activated))
        if not ledger_activated:
            continue
        ledger_key = (model_version, str(record.get("proposed_at") or ""), str(record.get("_key") or ""))
        if detection_id not in candidates or ledger_key > candidates[detection_id][0]:
            candidates[detection_id] = (ledger_key, item, record, model)
    _verify_current_versions(candidates, active_verifier)
    latest = {}
    for item, record, _model, ledger_activated in versions:
        sort_key = (
            1 if item["eligible_for_submit"] == "true" else 0,
            1 if ledger_activated else 0,
            int(item["base_version"]),
            item["proposed_at"],
            item["base_request_id"],
        )
        detection_id = item["detection_id"]
        if detection_id not in latest or sort_key > latest[detection_id][0]:
            latest[detection_id] = (sort_key, item)
    versions = [item for item, _record, _model, _activated in versions]
    detections = []
    for _sort_key, version in sorted(latest.values(), key=lambda item: item[0], reverse=True):
        detections.append({**version, "row_kind": "detection"})
    versions.sort(key=lambda item: (
        item["detection_name"].casefold(),
        0 if item["eligible_for_submit"] == "true" else 1,
        -int(item["base_version"] or 0),
        item["base_request_id"],
    ))
    drafts = []
    for draft in repository.list_collection(DRAFTS):
        if str(draft.get("owner") or "").casefold() != actor.casefold():
            continue
        drafts.append({
            "row_kind": "draft",
            **{name: draft.get(name, "") for name in (
                "_key", "base_request_id", "detection_id", "detection_name", "base_version",
                "search", "selected_macros", "selected_lookups", "reason", "created_at",
                "updated_at", "last_request_id", "submitted_at",
            )},
        })
    drafts.sort(key=lambda item: str(item.get("updated_at") or ""), reverse=True)
    return {"detections": detections, "versions": versions, "drafts": drafts}
