"""Authenticated one-time-token carrier for Dashboard Studio actions."""

import datetime as dt
import hashlib
import json
import logging
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from splunk.persistconn.application import PersistentServerConnectionApplication

from four_eyes_claims import nonce_claim
from four_eyes_logic import PersistenceVerificationError, TransitionError, verified_readback
from four_eyes_observability import configure_logger, log_event, new_operation_id
from four_eyes_runtime import (
    APP_VERSION,
    KVStorePreflightError,
    NONCES,
    SplunkKVRepository,
    build_es_delivery,
    build_release_gate,
    http_status,
    public_record,
)
from four_eyes_workflow import DetectionWorkflow
from four_eyes_search_builder import save_search_draft, submit_search_draft


KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def utc_now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_time(value):
    return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))


class FourEyesActionRestHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line, _command_arg):
        super().__init__()
        self.logger = configure_logger(logging.getLogger("four_eyes_for_splunk_es.action"))

    def handle(self, in_string):
        operation_id = new_operation_id()
        operation = "unknown"
        actor = ""
        started = time.monotonic()
        try:
            request = json.loads(in_string)
            payload = self._payload(request)
            operation_id = new_operation_id(payload.get("operation_id"))
            if str(request.get("method", "")).upper() != "POST":
                return self._finish(self._response(405, {"ok": False, "error": "Only POST is allowed."}), operation_id, operation, actor, started)
            session = request.get("session") or {}
            actor = str(session.get("user") or "").strip()
            if not actor or not session.get("authtoken"):
                return self._finish(self._response(401, {
                    "ok": False,
                    "error": "An authenticated Splunk session is required.",
                }), operation_id, operation, actor, started)
            system_token = request.get("system_authtoken")
            if not system_token:
                return self._finish(self._response(503, {"ok": False, "error": "System authentication is unavailable."}), operation_id, operation, actor, started)
            path = "/" + str(request.get("path_info", "")).strip("/")
            operation = {
                "/decide": "decide", "/submit": "submit",
                "/draft/save": "draft", "/builder/submit": "builder_submit",
            }.get(path)
            if not operation:
                return self._finish(self._response(404, {"ok": False, "error": "Unknown action endpoint."}), operation_id, "unknown", actor, started)
            log_event(
                self.logger, logging.INFO, "action.request_received",
                component="action_rest", operation_id=operation_id, actor=actor,
                operation=operation, path=path, http_method="POST", app_version=APP_VERSION,
            )
            result = self._run(
                system_token,
                operation,
                payload,
                actor,
                operation_id=operation_id,
            )
            return self._finish(result, operation_id, operation, actor, started)
        except TransitionError as exc:
            return self._finish(self._response(409, {"ok": False, "error": str(exc), "error_code": "transition_rejected"}), operation_id, operation, actor, started)
        except PersistenceVerificationError as exc:
            return self._finish(self._response(503, {
                "ok": False,
                "error": str(exc),
                "error_code": "persistence_readback_failed",
                "resource": exc.resource,
                "outcome": "unknown",
            }), operation_id, operation, actor, started)
        except KVStorePreflightError as exc:
            self.logger.error("Four Eyes KV Store preflight failed: %s", exc)
            return self._finish(self._response(503, {
                "ok": False,
                "error": str(exc),
                "error_code": "kv_store_preflight_failed",
                "collection": exc.collection,
            }), operation_id, operation, actor, started)
        except Exception as exc:
            self.logger.exception("Four Eyes carrier failed")
            return self._finish(self._response(500, {
                "ok": False,
                "error": "Detection workflow failed: %s" % type(exc).__name__,
                "error_code": "internal_error",
                "exception_type": type(exc).__name__,
            }), operation_id, operation, actor, started)

    def _run(self, system_token, operation, payload, authenticated_actor, operation_id=""):
        operation_id = new_operation_id(operation_id)
        payload = dict(payload)
        payload["operation_id"] = operation_id
        raw_token = str(payload.get("decision_token") or payload.get("action_token") or "")
        if not raw_token or len(raw_token) > 256:
            return self._response(400, {"ok": False, "error": "Invalid or missing action token."})
        nonce_key = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        repository = SplunkKVRepository(system_token)
        repository.ensure_collections()
        log_event(
            self.logger, logging.INFO, "kv.preflight_completed",
            component="action_rest", operation_id=operation_id, actor=authenticated_actor,
            operation=operation, outcome="ready", app_version=APP_VERSION,
        )
        nonce = self._nonce_or_none(repository, nonce_key)
        if nonce is None:
            return self._response(409, {
                "ok": False,
                "error": "The action token is unknown or no longer retained; reload the dashboard.",
                "error_code": "action_token_unknown",
            })
        if nonce.get("operation") != operation:
            return self._response(409, {"ok": False, "error": "The action token is not bound to this operation."})
        if parse_time(nonce.get("expires_at")) <= dt.datetime.now(dt.timezone.utc):
            return self._response(409, {"ok": False, "error": "The action token has expired; reload the dashboard."})

        actor = str(nonce.get("actor") or "")
        if not actor or actor.casefold() != str(authenticated_actor).strip().casefold():
            return self._response(403, {
                "ok": False,
                "error": "The action token is not bound to the signed-in Splunk identity.",
            })
        gate = build_release_gate(repository)
        workflow = DetectionWorkflow(
            repository,
            mutation_guard=gate.require,
            delivery=build_es_delivery(system_token),
        )

        if operation in {"submit", "draft", "builder_submit"}:
            if not self._claim_nonce(repository, nonce_key, nonce, operation):
                return self._response(409, {"ok": False, "error": "The action token has already been used."})

        if operation == "submit":
            record, created = workflow.submit(actor, dict(payload))
            record = self._verified_request(repository, record)
            log_event(
                self.logger, logging.INFO, "persistence.readback_verified",
                component="action_rest", operation_id=operation_id, actor=actor,
                operation=operation, request_id=record.get("_key"),
                detection_id=record.get("detection_id"), status=record.get("status"),
                release_status=record.get("release_status"), outcome="verified", app_version=APP_VERSION,
            )
            return self._response(200, {
                "ok": True, "created": created, "request": public_record(record),
                "operation_id": operation_id,
                "verification": {
                    "read_back": True, "queue_visible": True,
                    "resource": "request", "request_id": record.get("_key", ""),
                },
                "message": (
                    "Inactive ES version saved and immutably bound to the review request."
                    if created else
                    "No new review request: the same candidate already exists in the Four Eyes request ledger."
                ),
            })
        if operation == "draft":
            draft, _base_record, _base_model = save_search_draft(repository, actor, payload)
            log_event(
                self.logger, logging.INFO, "persistence.readback_verified",
                component="action_rest", operation_id=operation_id, actor=actor,
                operation=operation, draft_id=draft.get("_key"), outcome="verified", app_version=APP_VERSION,
            )
            return self._response(200, {
                "ok": True, "draft": draft,
                "operation_id": operation_id,
                "verification": {"read_back": True, "resource": "draft", "draft_id": draft.get("_key", "")},
                "message": "SPL draft saved for this user; it has not yet been submitted for approval.",
            })
        if operation == "builder_submit":
            draft, record, created = submit_search_draft(repository, workflow, actor, payload)
            record = self._verified_request(repository, record)
            log_event(
                self.logger, logging.INFO, "persistence.readback_verified",
                component="action_rest", operation_id=operation_id, actor=actor,
                operation=operation, draft_id=draft.get("_key"),
                request_id=record.get("_key"), detection_id=record.get("detection_id"),
                status=record.get("status"), release_status=record.get("release_status"),
                outcome="verified", app_version=APP_VERSION,
            )
            return self._response(200, {
                "ok": True, "created": created, "draft": draft,
                "request": public_record(record),
                "operation_id": operation_id,
                "verification": {
                    "read_back": True, "queue_visible": True,
                    "resource": "request", "request_id": record.get("_key", ""),
                    "draft_id": draft.get("_key", ""),
                },
                "message": (
                    "SPL change submitted for approval as an inactive ES version."
                    if created else
                    "No new review request: the same SPL change already exists in the Four Eyes request ledger."
                ),
            })
        request_id = str(payload.get("request_id") or "")
        candidate_hash = str(payload.get("candidate_hash") or "")
        if not KEY_RE.fullmatch(request_id):
            return self._response(400, {"ok": False, "error": "Invalid request ID."})
        if nonce.get("request_id") != request_id or nonce.get("candidate_hash") != candidate_hash:
            return self._response(409, {"ok": False, "error": "The action token does not match the candidate."})
        if str(payload.get("action") or "") not in nonce.get("allowed_actions", []):
            return self._response(409, {"ok": False, "error": "The action token does not allow this decision; reload the review."})
        if not self._claim_nonce(repository, nonce_key, nonce, operation):
            return self._response(409, {"ok": False, "error": "The action token has already been used."})
        current = repository.get(request_id)
        updated = workflow.decide(
            current,
            str(payload.get("action") or ""),
            actor,
            str(payload.get("comment") or ""),
            candidate_hash,
            nonce_key=nonce_key,
            gate_fingerprint=str(nonce.get("gate_fingerprint") or ""),
        )
        updated = self._verified_request(repository, updated)
        self._project_nonce_consumed(repository, nonce)
        message = (
            "The exact reviewed ES version has been activated."
            if updated["status"] == "approved" else "Rejection saved; the ES version remains inactive."
        )
        return self._response(200, {
            "ok": True, "request": public_record(updated), "message": message,
            "operation_id": operation_id,
            "verification": {"read_back": True, "resource": "request", "request_id": updated.get("_key", "")},
        })

    @staticmethod
    def _verified_request(repository, record):
        resource = "Request %s" % record.get("_key", "unknown")
        try:
            read_back = repository.get(record.get("_key"))
        except Exception as exc:
            raise PersistenceVerificationError(resource, ("read_error",)) from exc
        stored = verified_readback(
            record,
            read_back,
            (
                "_key", "candidate_hash", "detection_id", "proposer", "status",
                "release_status", "es_version",
            ),
            resource,
        )
        try:
            # Read back through the queue's own collection endpoint, narrowed to
            # this key: the same listing the approval queue reads, without
            # transferring every other request to prove this one is visible.
            listed = next(iter(repository.list_requests(key=stored.get("_key"))), None)
        except Exception as exc:
            raise PersistenceVerificationError(resource + " in the approval queue", ("list_error",)) from exc
        return verified_readback(
            stored,
            listed,
            (
                "_key", "candidate_hash", "detection_id", "proposer", "status",
                "release_status", "es_version",
            ),
            resource + " in the approval queue",
        )

    def _finish(self, response, operation_id, operation, actor, started):
        result = dict(response or {})
        payload = dict(result.get("payload") or {})
        payload.setdefault("operation_id", operation_id)
        result["payload"] = payload
        status_code = int(result.get("status") or 500)
        request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
        draft = payload.get("draft") if isinstance(payload.get("draft"), dict) else {}
        outcome = payload.get("outcome") or (
            "success" if 200 <= status_code < 300 else
            "rejected" if status_code < 500 else "error"
        )
        event_name = "action.failed" if status_code >= 400 else "action.completed"
        result_code = payload.get("error_code") or ("http_%s" % status_code if status_code >= 400 else "completed")
        if status_code < 400 and operation == "draft":
            event_name, result_code = "draft.saved", "draft_saved"
        elif status_code < 400 and operation in {"submit", "builder_submit"}:
            if payload.get("created") is False:
                event_name, result_code, outcome = "request.reused", "request_already_present", "unchanged"
            else:
                event_name, result_code = "request.submitted", "request_created"
        elif status_code < 400 and operation == "decide":
            if request.get("release_status") == "activated":
                event_name, result_code = "request.activated", "es_version_activated"
            elif request.get("status") == "rejected":
                event_name, result_code = "request.rejected", "request_rejected"
        log_event(
            self.logger,
            logging.INFO if status_code < 400 else logging.WARNING if status_code < 500 else logging.ERROR,
            event_name,
            component="action_rest", operation_id=operation_id, actor=actor,
            operation=operation, status_code=status_code, outcome=outcome,
            result_code=result_code, created=payload.get("created"),
            error_code=payload.get("error_code"), exception_type=payload.get("exception_type"),
            collection=payload.get("collection"), resource=payload.get("resource"), request_id=request.get("_key"),
            draft_id=draft.get("_key"), detection_id=request.get("detection_id"),
            change_type=request.get("change_type"), source=request.get("source"), es_version=request.get("es_version"),
            status=request.get("status"), release_status=request.get("release_status"),
            duration_ms=round((time.monotonic() - started) * 1000), app_version=APP_VERSION,
        )
        return result

    @staticmethod
    def _nonce_or_none(repository, nonce_key):
        """Read the nonce record, treating an absent one as an unusable token.

        A record retired after its retention window is gone, never spendable, so
        the caller rejects it like an expired token.  Any other transport failure
        still surfaces instead of being reported as a retired token.
        """
        try:
            return repository.get(nonce_key, NONCES)
        except Exception as error:
            if http_status(error) == 404:
                return None
            raise

    @staticmethod
    def _claim_nonce(repository, nonce_key, nonce, operation):
        claim = nonce_claim(repository, nonce_key, nonce, operation, utc_now)
        if claim is not None:
            FourEyesActionRestHandler._project_nonce_consumed(repository, nonce)
            return True
        return False

    @staticmethod
    def _project_nonce_consumed(repository, nonce):
        updated = dict(nonce)
        updated["consumed"] = True
        updated["consumed_at"] = utc_now()
        try:
            repository.update_nonce(updated)
        except Exception:
            # The immutable unique claim is authoritative; this field is UI-only.
            pass

    @staticmethod
    def _payload(request):
        payload = request.get("payload")
        if isinstance(payload, dict):
            return payload
        try:
            value = json.loads(payload or "{}")
            return value if isinstance(value, dict) else {}
        except (TypeError, ValueError):
            return {}

    @staticmethod
    def _response(status, payload):
        return {"status": status, "payload": payload}
