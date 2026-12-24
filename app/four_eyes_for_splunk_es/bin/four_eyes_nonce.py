#!/usr/bin/env python3
"""Attach a short-lived decision token to one selected approval request."""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))

import splunk.rest as splunk_rest
from splunklib.searchcommands import Configuration, EventingCommand, dispatch


ENDPOINT = "/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval/nonce"


def aligned(rows):
    """Give every row the union of all field names, as protocol v1 did.

    The SDK record writer takes its field set from the first record of a chunk,
    and a per-request review projection does not have to be uniform.
    """
    names = {}
    for row in rows:
        names.update(dict.fromkeys(row))
    return [{name: row.get(name, "") for name in names} for row in rows]


def decorate(results, session_key):
    for row in results:
        row["review_actor"] = ""
        row["can_decide"] = "false"
        row["can_approve"] = "false"
        row["can_reject"] = "false"
        row["decision_token"] = ""
        row["decision_error"] = ""
        row["release_gate_enabled"] = "false"
        row["gate_reason"] = "unknown"
        if not session_key:
            row["decision_error"] = "The search job did not receive a Splunk session token."
            continue
        try:
            _, body = splunk_rest.simpleRequest(
                ENDPOINT,
                sessionKey=session_key,
                method="POST",
                jsonargs=json.dumps({
                    "request_id": row.get("_key", ""),
                    "candidate_hash": row.get("candidate_hash", ""),
                }),
                raiseAllErrors=False,
            )
            response = json.loads(body)
            if not response.get("ok"):
                raise ValueError(response.get("error") or "Token issuance failed.")
            for name, value in (response.get("review") or {}).items():
                row[name] = value
            row["review_actor"] = response.get("actor", "")
            row["can_decide"] = "true" if response.get("can_decide") else "false"
            row["decision_token"] = response.get("decision_token", "")
            row["can_approve"] = "true" if response.get("can_approve") else "false"
            row["can_reject"] = "true" if response.get("can_reject") else "false"
            gate = response.get("gate") or {}
            row["release_gate_enabled"] = "true" if gate.get("enabled") else "false"
            row["gate_reason"] = str(gate.get("reason") or "unknown")[:120]
        except Exception as exc:
            row["decision_error"] = str(exc)[:300]
    return results


@Configuration()
class FourEyesNonce(EventingCommand):
    """Events-pipeline command: splunkd runs it on the search head only."""

    def transform(self, records):
        return aligned(decorate(list(records), getattr(self.metadata.searchinfo, "session_key", "")))


dispatch(FourEyesNonce, sys.argv, sys.stdin, sys.stdout, __name__)
