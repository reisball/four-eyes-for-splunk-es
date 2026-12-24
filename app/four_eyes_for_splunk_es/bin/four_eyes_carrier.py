#!/usr/bin/env python3
"""Issue a session-bound submit token and local release-gate status.

An input row carrying ``four_eyes_mode="status"`` requests the gate status only,
so read-only views refresh without minting action tokens.
"""

import json

import splunk.Intersplunk as intersplunk
import splunk.rest as splunk_rest


ENDPOINT = "/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval/carrier"


def main():
    results, _unused, settings = intersplunk.getOrganizedResults()
    status_only = any(
        str(event.get("four_eyes_mode") or "").strip().casefold() == "status"
        for event in results or []
    )
    row = {
        "workflow_actor": "", "submit_token": "", "builder_submit_token": "", "draft_token": "", "expires_at": "",
        "workflow_error": "", "release_gate_enabled": "false",
        "can_submit": "false", "can_manage_release_gate": "false",
        "gate_reason": "unknown",
    }
    session_key = settings.get("sessionKey") or settings.get("session_key")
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
    intersplunk.outputResults([row])


if __name__ == "__main__":
    main()
