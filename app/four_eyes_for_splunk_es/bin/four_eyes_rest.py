"""Authenticated controller for immutable Detection-as-Code approval workflows."""

import datetime as dt
import hashlib
import json
import logging
import os
import re
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.rest as splunk_rest
from splunk.persistconn.application import PersistentServerConnectionApplication

from four_eyes_dac import CONTENT_APP_ID, CONTENT_APP_VERSION
from four_eyes_logic import TransitionError
from four_eyes_observability import configure_logger, log_event, new_operation_id
from four_eyes_rbac import (
    DECIDE_CAPABILITY,
    OPERATE_CAPABILITY,
    SUBMIT_CAPABILITY,
    permission_context,
)
from four_eyes_runtime import (
    NONCE_TTL_MINUTES,
    NONCES,
    REQUIRED_COLLECTIONS,
    KVStorePreflightError,
    SplunkKVRepository,
    build_es_delivery,
    build_release_gate,
    display_definition,
    nonce_prune_cutoff,
    public_record,
)
from four_eyes_workflow import DetectionWorkflow
from four_eyes_search_builder import builder_context


APP = "four_eyes_for_splunk_es"
VERSION = "0.10.3"
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


class FourEyesRestHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line, _command_arg):
        super().__init__()
        self.logger = configure_logger(logging.getLogger("four_eyes_for_splunk_es"))

    def handle(self, in_string):
        operation_id = new_operation_id()
        operation = "unknown"
        actor = ""
        started = time.monotonic()
        try:
            request = json.loads(in_string)
            payload = self._payload(request)
            operation_id = new_operation_id(payload.get("operation_id"))
            payload["operation_id"] = operation_id
            request["payload"] = payload
            method = str(request.get("method", "GET")).upper()
            path = "/" + str(request.get("path_info", "")).strip("/")
            operation = "%s %s" % (method, path)
            actor = str((request.get("session") or {}).get("user") or "").strip()
            log_event(
                self.logger, logging.INFO, "controller.request_received",
                component="controller_rest", operation_id=operation_id, actor=actor,
                operation=operation, path=path, http_method=method, app_version=VERSION,
            )
            return self._finish(self._dispatch(request), operation_id, operation, actor, started)
        except TransitionError as exc:
            return self._finish(self._response(409, {"ok": False, "error": str(exc), "error_code": "transition_rejected"}), operation_id, operation, actor, started)
        except KVStorePreflightError as exc:
            self.logger.error("Four Eyes KV Store preflight failed: %s", exc)
            return self._finish(self._response(503, {
                "ok": False,
                "error": str(exc),
                "error_code": "kv_store_preflight_failed",
                "collection": exc.collection,
            }), operation_id, operation, actor, started)
        except Exception as exc:
            self.logger.exception("Four Eyes request failed")
            return self._finish(self._response(500, {
                "ok": False,
                "error": "Detection workflow failed: %s" % type(exc).__name__,
                "error_code": "internal_error",
                "exception_type": type(exc).__name__,
            }), operation_id, operation, actor, started)

    def _dispatch(self, request):
        method = str(request.get("method", "GET")).upper()
        path = "/" + str(request.get("path_info", "")).strip("/")
        session = request.get("session") or {}
        fallback_actor = str(session.get("user") or "").strip()
        user_token = session.get("authtoken")
        system_token = request.get("system_authtoken")
        if not fallback_actor or not user_token:
            return self._response(401, {"ok": False, "error": "An authenticated Splunk session is required."})
        context = self._current_context(user_token, fallback_actor)
        if method == "GET" and path == "/":
            return self._response(200, {
                "ok": True, "app": APP, "version": VERSION, "mode": "es_version_approval_gate_default_on",
                "actor": context["actor"], "can_view": context["can_view"],
                "can_submit": context["can_submit"], "can_decide": context["can_decide"],
                "can_operate": context["can_operate"],
                "can_administer_gate": context["can_administer_gate"],
                "content_app_id": CONTENT_APP_ID,
                "content_app_version": CONTENT_APP_VERSION,
                "collections": list(REQUIRED_COLLECTIONS),
            })
        if method == "GET" and path == "/context":
            return self._response(200, {"ok": True, **context, "mode": "es_version_approval_gate_default_on"})

        if not system_token:
            return self._response(503, {
                "ok": False,
                "error": "Splunk system authentication is required for workflow operations.",
            })

        payload = self._payload(request)
        operation_id = new_operation_id(payload.get("operation_id"))
        repository = SplunkKVRepository(system_token)
        kv_store = repository.ensure_collections()
        log_event(
            self.logger, logging.INFO, "kv.preflight_completed",
            component="controller_rest", operation_id=operation_id,
            actor=context["actor"], operation="%s %s" % (method, path), outcome="ready", app_version=VERSION,
        )
        if method == "GET" and path == "/health":
            return self._response(200, {
                "ok": True, "app": APP, "version": VERSION,
                "actor": context["actor"], "kv_store": kv_store,
                "runtime_module": SplunkKVRepository.__module__,
                "content_app_id": CONTENT_APP_ID,
                "content_app_version": CONTENT_APP_VERSION,
            })
        gate = build_release_gate(repository)

        if path in {"/gate/contract", "/gate/enable", "/gate/disable", "/gate/status", "/reconcile"}:
            if not context["can_operate"]:
                return self._response(403, {"ok": False, "error": "Capability %s is required." % OPERATE_CAPABILITY})
            if method == "GET" and path == "/gate/contract":
                return self._response(200, {"ok": True, "contract": gate.contract_report(), "gate": gate.status()})
            if method == "GET" and path == "/gate/status":
                return self._response(200, {"ok": True, "gate": gate.status()})
            if method == "POST" and path == "/gate/enable":
                state = gate.enable(
                    context["actor"],
                    str(payload.get("fingerprint") or ""),
                    str(payload.get("evidence_reference") or ""),
                    operation_id,
                )
                return self._response(200, {"ok": True, "gate": state})
            if method == "POST" and path == "/gate/disable":
                state = gate.disable(context["actor"], str(payload.get("reason") or ""), operation_id)
                return self._response(200, {"ok": True, "gate": state})
            if method == "POST" and path == "/reconcile":
                request_id = str(payload.get("request_id") or "")
                if not KEY_RE.fullmatch(request_id):
                    return self._response(400, {"ok": False, "error": "Invalid request ID."})
                workflow = DetectionWorkflow(
                    repository,
                    mutation_guard=gate.require,
                    delivery=build_es_delivery(system_token),
                )
                record = workflow.reconcile(request_id, context["actor"])
                return self._response(200, {"ok": True, "request": public_record(record)})
            return self._response(405, {"ok": False, "error": "Method not allowed for the gate endpoint."})

        if method == "POST" and path == "/carrier":
            return self._issue_carrier_tokens(
                repository, gate, context,
                status_only=str(payload.get("mode") or "").strip().casefold() == "status",
                operation_id=operation_id,
            )
        if method == "POST" and path == "/builder/context":
            if not context["can_submit"]:
                return self._response(403, {"ok": False, "error": "Capability %s is required." % SUBMIT_CAPABILITY})
            delivery = build_es_delivery(system_token)
            return self._response(200, {
                "ok": True,
                **builder_context(
                    repository,
                    context["actor"],
                    active_verifier=lambda record, model: delivery.verify_active(record, {"model": model}),
                ),
            })
        if method == "POST" and path == "/nonce" and not context["can_decide"]:
            return self._response(403, {"ok": False, "error": "Capability %s is required." % DECIDE_CAPABILITY})
        if method == "POST" and path == "/submit" and not context["can_submit"]:
            return self._response(403, {"ok": False, "error": "Capability %s is required." % SUBMIT_CAPABILITY})
        workflow = DetectionWorkflow(
            repository,
            mutation_guard=gate.require,
            delivery=build_es_delivery(system_token),
        )
        if method == "POST" and path == "/nonce":
            return self._issue_decision_token(
                repository, workflow, gate, context["actor"], payload
            )
        if method == "POST" and path == "/submit":
            record, created = workflow.submit(context["actor"], payload)
            return self._response(200, {"ok": True, "created": created, "request": public_record(record)})
        return self._response(404, {"ok": False, "error": "Unknown workflow endpoint."})

    def _issue_carrier_tokens(self, repository, gate, context, status_only=False, operation_id=""):
        actor = context["actor"]
        gate_state = gate.status()
        submit = ("", {"expires_at": ""})
        builder_submit = ("", {"expires_at": ""})
        draft = ("", {"expires_at": ""})
        if not status_only:
            if context["can_submit"]:
                self._prune_nonces(repository, actor, operation_id)
                submit = self._new_nonce(repository, actor, "submit")
                builder_submit = self._new_nonce(repository, actor, "builder_submit")
                draft = self._new_nonce(repository, actor, "draft")
        return self._response(200, {
            "ok": True,
            "actor": actor,
            "minted": not status_only,
            "submit_token": submit[0],
            "builder_submit_token": builder_submit[0],
            "draft_token": draft[0],
            "expires_at": submit[1]["expires_at"],
            "release_gate_enabled": gate_state.get("enabled") is True,
            "can_submit": context["can_submit"],
            "can_manage_release_gate": context["can_operate"],
            "gate_reason": gate_state.get("reason", "unknown"),
        })

    def _issue_decision_token(self, repository, workflow, gate, actor, payload):
        request_id = str(payload.get("request_id") or "")
        candidate_hash = str(payload.get("candidate_hash") or "")
        if not KEY_RE.fullmatch(request_id):
            return self._response(400, {"ok": False, "error": "Invalid request ID."})
        current = repository.get(request_id)
        review_state = workflow.review(current)
        review = public_record(current)
        review["base_snapshot"] = display_definition(review_state["base"])
        review["candidate_snapshot"] = display_definition(review_state["candidate"])
        review["candidate_conf"] = review_state["candidate"]["conf"]
        review["semantic_diff"] = json.dumps(review_state["candidate"]["semantic_diff"], ensure_ascii=False, sort_keys=True)
        gate_state = gate.status()
        decision_ready = (
            current.get("release_status") == "staged_inactive"
            if current.get("source") == "es_version_submission"
            else current.get("release_status") == "not_released"
        )
        if current.get("status") != "pending" or not decision_ready:
            if current.get("release_status") == "activation_unverified":
                review["decision_error"] = "Activation outcome unknown; operator reconciliation is required."
            elif current.get("release_status") == "active_content_unverified":
                review["decision_error"] = (
                    "ES is running content that could not be verified against the approved "
                    "candidate; operator investigation is required."
                )
            return self._no_decision(actor, review, gate_state)
        if actor.casefold() == str(current.get("proposer", "")).casefold():
            return self._no_decision(actor, review, gate_state)
        if not candidate_hash or candidate_hash != current.get("candidate_hash"):
            return self._response(409, {"ok": False, "error": "The candidate hash has changed."})
        if not all(value for key, value in review_state["checks"].items() if key != "content_base_current"):
            workflow.reconcile(request_id, actor)
            return self._response(409, {"ok": False, "error": "The immutable candidate artifact is corrupt or incomplete."})
        if gate_state.get("enabled") is not True:
            review["decision_error"] = "Activation blocked: the local Four Eyes gate is closed (%s)." % gate_state.get("reason", "unknown")
        self._prune_nonces(repository, actor, str(payload.get("operation_id") or ""))
        token, nonce = self._new_nonce(
            repository, actor, "decide", request_id, candidate_hash,
            gate_fingerprint=gate_state.get("fingerprint", "") if gate_state.get("enabled") else "",
            allowed_actions=["reject", "approve"] if gate_state.get("enabled") is True and review_state["content_base_current"] else ["reject"],
        )
        return self._response(200, {
            "ok": True, "decision_token": token, "actor": actor,
            "can_decide": True, "can_reject": True,
            "can_approve": gate_state.get("enabled") is True and review_state["content_base_current"],
            "expires_at": nonce["expires_at"],
            "review": review, "gate": gate_state,
        })

    @staticmethod
    def _no_decision(actor, review, gate=None):
        return FourEyesRestHandler._response(200, {
            "ok": True, "decision_token": "", "actor": actor,
            "can_decide": False, "can_approve": False, "can_reject": False, "expires_at": "", "review": review,
            "gate": gate or {},
        })

    def _prune_nonces(self, repository, actor, operation_id=""):
        """Retire nonce records that outlived the documented retention window.

        Pruning runs only where nonces are created, so storage stays bounded by
        the mints of one retention window.  The create-once consumption claim,
        not the nonce record, decides whether a token was already spent, so a
        failed prune must never fail an authorized token request.
        """
        try:
            repository.prune_nonces(nonce_prune_cutoff(dt.datetime.now(dt.timezone.utc)))
        except Exception as exc:
            log_event(
                self.logger, logging.WARNING, "nonces.prune_failed",
                component="controller_rest", operation_id=operation_id, actor=actor,
                collection=NONCES, outcome="skipped", result_code="nonce_prune_failed",
                exception_type=type(exc).__name__, app_version=VERSION,
            )
            return False
        log_event(
            self.logger, logging.INFO, "nonces.pruned",
            component="controller_rest", operation_id=operation_id, actor=actor,
            collection=NONCES, outcome="success", result_code="nonces_pruned",
            app_version=VERSION,
        )
        return True

    @staticmethod
    def _new_nonce(
        repository, actor, operation, request_id="", candidate_hash="",
        gate_fingerprint="", allowed_actions=None,
    ):
        raw_token = secrets.token_urlsafe(32)
        key = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = dt.datetime.now(dt.timezone.utc)
        nonce = {
            "_key": key,
            "operation": operation,
            "request_id": request_id,
            "candidate_hash": candidate_hash,
            "actor": actor,
            "gate_fingerprint": gate_fingerprint,
            "created_at": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "expires_at": (now + dt.timedelta(minutes=NONCE_TTL_MINUTES)).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "consumed": False,
            "allowed_actions": allowed_actions or [],
        }
        repository.put_nonce(nonce)
        return raw_token, nonce

    @staticmethod
    def _current_context(token, fallback_actor):
        _response, body = splunk_rest.simpleRequest(
            "/services/authentication/current-context", sessionKey=token,
            getargs={"output_mode": "json"}, method="GET", raiseAllErrors=True,
        )
        content = ((json.loads(body).get("entry") or [{}])[0].get("content") or {})
        actor = str(content.get("username") or fallback_actor).strip()
        capabilities = set(content.get("capabilities") or [])
        permissions = permission_context(capabilities)
        return {
            "actor": actor,
            **permissions,
            "can_administer_gate": permissions["can_operate"],
            "submit_capability": SUBMIT_CAPABILITY,
            "decision_capability": DECIDE_CAPABILITY,
            "gate_admin_capability": OPERATE_CAPABILITY,
        }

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

    def _finish(self, response, operation_id, operation, actor, started):
        result = dict(response or {})
        payload = dict(result.get("payload") or {})
        payload.setdefault("operation_id", operation_id)
        result["payload"] = payload
        status_code = int(result.get("status") or 500)
        request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
        outcome = "success" if 200 <= status_code < 300 else "rejected" if status_code < 500 else "error"
        event_name = "controller.failed" if status_code >= 400 else "controller.completed"
        result_code = payload.get("error_code") or ("http_%s" % status_code if status_code >= 400 else "completed")
        gate = payload.get("gate") if isinstance(payload.get("gate"), dict) else {}
        if status_code < 400 and operation.endswith(" /carrier"):
            if payload.get("minted") is False:
                event_name, result_code = "gate.status_read", "gate_status_read"
            else:
                event_name, result_code = "tokens.issued", "action_tokens_issued"
        elif status_code < 400 and operation.endswith(" /builder/context"):
            event_name, result_code = "builder.context_loaded", "builder_context_loaded"
        elif status_code < 400 and operation.endswith(" /gate/enable"):
            event_name, result_code = "gate.enabled", "gate_enabled"
        elif status_code < 400 and operation.endswith(" /gate/disable"):
            event_name, result_code = "gate.disabled", "gate_disabled"
        elif status_code < 400 and operation.endswith(" /reconcile"):
            event_name, result_code = "request.reconciled", "request_reconciled"
        log_event(
            self.logger,
            logging.INFO if status_code < 400 else logging.WARNING if status_code < 500 else logging.ERROR,
            event_name,
            component="controller_rest", operation_id=operation_id, actor=actor,
            operation=operation, status_code=status_code, outcome=outcome,
            result_code=result_code,
            error_code=payload.get("error_code"), exception_type=payload.get("exception_type"),
            collection=payload.get("collection"), request_id=request.get("_key"),
            detection_id=request.get("detection_id"), change_type=request.get("change_type"),
            source=request.get("source"), es_version=request.get("es_version"), status=request.get("status"),
            release_status=request.get("release_status"),
            gate_enabled=gate.get("enabled"), gate_reason=gate.get("reason"),
            duration_ms=round((time.monotonic() - started) * 1000), app_version=VERSION,
        )
        return result
