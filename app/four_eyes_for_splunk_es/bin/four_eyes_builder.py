#!/usr/bin/env python3
"""Project the authenticated user's safe SPL-builder catalog into Studio."""

import json

import splunk.Intersplunk as intersplunk
import splunk.rest as splunk_rest


ENDPOINT = "/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval/builder/context"


def main():
    _results, _unused, settings = intersplunk.getOrganizedResults()
    rows = []
    session_key = settings.get("sessionKey") or settings.get("session_key")
    if not session_key:
        rows.append({"row_kind": "error", "builder_error": "The search job did not receive a Splunk session token."})
    else:
        try:
            _response, body = splunk_rest.simpleRequest(
                ENDPOINT, sessionKey=session_key, method="POST", jsonargs="{}", raiseAllErrors=False,
            )
            response = json.loads(body)
            if not response.get("ok"):
                raise ValueError(response.get("error") or "Search builder context is unavailable.")
            rows.extend(response.get("detections") or [])
            rows.extend(response.get("versions") or [])
            rows.extend(response.get("drafts") or [])
            if not rows:
                rows.append({"row_kind": "empty", "builder_error": "No Four Eyes detections are available."})
        except Exception as exc:
            rows.append({"row_kind": "error", "builder_error": str(exc)[:300]})
    intersplunk.outputResults(rows)


if __name__ == "__main__":
    main()
