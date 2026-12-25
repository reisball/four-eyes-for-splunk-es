#!/usr/bin/env python3
"""One explicit Studio action, authenticated ONLY as the invoking search user."""
import base64
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))

import splunk.rest as splunk_rest
from splunklib.searchcommands import Configuration, EventingCommand, dispatch

BASE = "/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval_action"
PATHS = {"submit": "/submit", "draft": "/draft/save", "builder_submit": "/builder/submit", "decide": "/decide"}
MAX_ENVELOPE_BYTES = 8 * 1024 * 1024
MAX_ENCODED = 4 * ((MAX_ENVELOPE_BYTES + 2) // 3)
OP_ID = re.compile(r"^op-[A-Za-z0-9_-]{8,96}$")


def execute(rows, settings, request=None):
    # Events-pipeline command: never execute preview, multiple input rows, or idle tokens.
    if any(str(settings.get(k, "")).lower() in {"1", "true"} for k in ("preview", "is_preview", "isPreview")):
        return []
    if not rows:
        return []
    operation_id = "op-invalid-input"
    invoked = False
    try:
        if len(rows) != 1:
            raise ValueError("Exactly one action request is required.")
        encoded = rows[0].get("four_eyes_action_payload", "")
        if not encoded or encoded.startswith("$"):
            return []
        if not isinstance(encoded, str) or len(encoded) > MAX_ENCODED:
            raise ValueError("The action request is too large or invalid.")
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) > MAX_ENVELOPE_BYTES:
            raise ValueError("The action request is too large or invalid.")
        envelope = json.loads(raw.decode("utf-8"))
        if not isinstance(envelope, dict) or set(envelope) != {"operation", "payload"}:
            raise ValueError("Invalid action request.")
        payload = envelope["payload"]
        if not isinstance(payload, dict) or not OP_ID.fullmatch(str(payload.get("operation_id", ""))):
            raise ValueError("A valid operation ID is required.")
        operation_id = payload["operation_id"]
        path = PATHS.get(envelope["operation"])
        if not path:
            raise ValueError("Action not allowed.")
        token = payload.get("decision_token") if envelope["operation"] == "decide" else payload.get("action_token")
        if not isinstance(token, str) or not token or len(token) > 256:
            raise ValueError("The action token is missing or invalid.")
        session_key = settings.get("sessionKey") or settings.get("session_key")
        if not session_key:
            raise ValueError("The search job did not receive a Splunk session token.")
        invoked = True
        response, body = (request or splunk_rest.simpleRequest)(
            BASE + path, sessionKey=session_key, method="POST",
            jsonargs=json.dumps(payload), raiseAllErrors=False,
        )
        result = json.loads(body)
        status = int(response.get("status", 0))
        if not isinstance(result, dict) or result.get("operation_id") != operation_id or not isinstance(result.get("ok"), bool):
            raise ValueError("Invalid or unmatched server response; outcome unknown.")
        if not 200 <= status < 300 and result["ok"]:
            raise ValueError("Inconsistent server response; outcome unknown.")
        if result["ok"]:
            proof = result.get("verification") or {}
            resource = "draft" if envelope["operation"] == "draft" else "request"
            record = result.get(resource) or {}
            if proof.get("read_back") is not True or not record.get("_key") or proof.get(resource + "_id") != record["_key"]:
                raise ValueError("Server-side write verification is missing; outcome unknown.")
            if envelope["operation"] in {"submit", "builder_submit"} and (proof.get("queue_visible") is not True or not isinstance(result.get("created"), bool)):
                raise ValueError("Server-side approval queue verification is missing; outcome unknown.")
        # Never echo input payloads/action tokens into search results.
    except (ValueError, TypeError, KeyError, UnicodeError) as exc:
        # Decoder/server parse errors can contain input; emit only our fixed messages.
        message = str(exc) if type(exc) is ValueError and str(exc) in {
            "Exactly one action request is required.", "The action request is too large or invalid.",
            "Invalid action request.", "A valid operation ID is required.", "Action not allowed.",
            "The action token is missing or invalid.", "The search job did not receive a Splunk session token.",
            "Invalid or unmatched server response; outcome unknown.",
            "Inconsistent server response; outcome unknown.",
            "Server-side write verification is missing; outcome unknown.",
            "Server-side approval queue verification is missing; outcome unknown.",
        } else "The action request or server response is invalid."
        result = {"ok": False, "operation_id": operation_id, "error": message,
                  "outcome": "unknown" if invoked else "not_sent"}
    except Exception:
        result = {"ok": False, "operation_id": operation_id,
                  "error": "Action transport failed; outcome unknown. Do not resubmit automatically.", "outcome": "unknown"}
    return [{"four_eyes_operation_id": operation_id, "four_eyes_action_result": json.dumps(result)}]


@Configuration()
class FourEyesAction(EventingCommand):
    """Events-pipeline command: splunkd runs it on the search head only.

    Protocol v2 delivers input in chunks, so the request rows are held until
    splunkd marks the last one and the backend is contacted exactly once.
    """

    def __init__(self):
        super().__init__()
        self._requests = []

    def transform(self, records):
        self._requests.extend(records)
        if not getattr(self.metadata, "finished", False):
            return []
        settings = {"sessionKey": getattr(self.metadata.searchinfo, "session_key", ""),
                    "preview": getattr(self.metadata, "preview", False)}
        return execute(self._requests, settings)


dispatch(FourEyesAction, sys.argv, sys.stdin, sys.stdout, __name__)
