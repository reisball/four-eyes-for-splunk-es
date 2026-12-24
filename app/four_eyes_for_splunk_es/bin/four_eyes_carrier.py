#!/usr/bin/env python3
"""Issue a session-bound submit token and local release-gate status.

An input row carrying ``four_eyes_mode="status"`` requests the gate status only,
so read-only views refresh without minting action tokens.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))

import splunk.rest as splunk_rest
from splunklib.searchcommands import Configuration, EventingCommand, dispatch


ENDPOINT = "/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval/carrier"


def carrier_row(session_key, status_only):
    row = {
        "workflow_actor": "", "submit_token": "", "builder_submit_token": "", "draft_token": "", "expires_at": "",
        "workflow_error": "", "release_gate_enabled": "false",
        "can_submit": "false", "can_manage_release_gate": "false",
        "gate_reason": "unknown",
    }
    if not session_key:
        row["workflow_error"] = "The search job did not receive a Splunk session token."
    else:
        try:
            _response, body = splunk_rest.simpleRequest(
                ENDPOINT, sessionKey=session_key, method="POST",
                jsonargs=json.dumps({"mode": "status" if status_only else "tokens"}),
                raiseAllErrors=False,
            )
            response = json.loads(body)
            if not response.get("ok"):
                raise ValueError(response.get("error") or "Token issuance failed.")
            row.update({
                "workflow_actor": response.get("actor", ""),
                "submit_token": response.get("submit_token", ""),
                "builder_submit_token": response.get("builder_submit_token", ""),
                "draft_token": response.get("draft_token", ""),
                "expires_at": response.get("expires_at", ""),
                "release_gate_enabled": "true" if response.get("release_gate_enabled") else "false",
                "can_submit": "true" if response.get("can_submit") else "false",
                "can_manage_release_gate": "true" if response.get("can_manage_release_gate") else "false",
                "gate_reason": response.get("gate_reason", "unknown"),
            })
        except Exception as exc:
            row["workflow_error"] = str(exc)[:300]
    return row


@Configuration()
class FourEyesCarrier(EventingCommand):
    """Events-pipeline command: splunkd runs it on the search head only.

    Protocol v2 delivers input in chunks, so the requested mode is collected
    until splunkd marks the last one and exactly one token row is issued.
    """

    def __init__(self):
        super().__init__()
        self._status_only = False

    def transform(self, records):
        self._status_only = any(
            str(event.get("four_eyes_mode") or "").strip().casefold() == "status"
            for event in records
        ) or self._status_only
        if not getattr(self.metadata, "finished", False):
            return []
        return [carrier_row(getattr(self.metadata.searchinfo, "session_key", ""), self._status_only)]


dispatch(FourEyesCarrier, sys.argv, sys.stdin, sys.stdout, __name__)
