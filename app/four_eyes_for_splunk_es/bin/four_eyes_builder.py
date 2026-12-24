#!/usr/bin/env python3
"""Project the authenticated user's safe SPL-builder catalog into Studio."""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))

import splunk.rest as splunk_rest
from splunklib.searchcommands import Configuration, EventingCommand, dispatch


ENDPOINT = "/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval/builder/context"


def aligned(rows):
    """Give every row the union of all field names, as protocol v1 did.

    The SDK record writer takes its field set from the first record of a chunk,
    and the catalog mixes detection, version, draft and notice rows.
    """
    names = {}
    for row in rows:
        names.update(dict.fromkeys(row))
    return [{name: row.get(name, "") for name in names} for row in rows]


def builder_rows(session_key):
    rows = []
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
    return rows


@Configuration()
class FourEyesBuilder(EventingCommand):
    """Events-pipeline command: splunkd runs it on the search head only.

    Input rows are ignored, as under protocol v1; the catalog is fetched once,
    when splunkd marks the last chunk.
    """

    def transform(self, records):
        if not getattr(self.metadata, "finished", False):
            return []
        return aligned(builder_rows(getattr(self.metadata.searchinfo, "session_key", "")))


dispatch(FourEyesBuilder, sys.argv, sys.stdin, sys.stdout, __name__)
