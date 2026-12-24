"""Complete protocol v2 exchanges for the four migrated search commands.

Each test feeds a synthetic chunk stream to the shipped command and reads the
reply stream back, so the declared command type, the session key source, the
preview defence and the chunk boundaries are exercised, not described. No Splunk
instance is involved: the only replaced part is the splunkd transport.
"""
import base64
import csv
import io
import json
import pathlib
import re
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

BIN = pathlib.Path(__file__).parents[1] / "app/four_eyes_for_splunk_es/bin"
sys.path.insert(0, str(BIN))
for name in ("splunk", "splunk.rest"):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["splunk"].rest = sys.modules["splunk.rest"]

import four_eyes_action
import four_eyes_builder
import four_eyes_carrier
import four_eyes_nonce
from splunklib.searchcommands import dispatch

HEADER = re.compile(rb"chunked 1\.0,(\d+),(\d+)\n")
PAYLOAD = base64.b64encode(json.dumps({
    "operation": "submit",
    "payload": {"operation_id": "op-protocol1234", "action_token": "nonce", "reason": "ok"},
}).encode()).decode()


def chunk(metadata, body=""):
    metadata = json.dumps(metadata)
    return f"chunked 1.0,{len(metadata.encode())},{len(body.encode())}\n{metadata}{body}"


def rows(*records):
    """Encode records the way splunkd sends them, with multivalue columns."""
    fields = list(records[0])
    header = ",".join(f"{name},__mv_{name}" for name in fields)
    body = "".join(",".join(f"{record[name]}," for name in fields) + "\r\n" for record in records)
    return header + "\r\n" + body


def exchange(command_class, command_name, chunks, preview=False):
    """Run one command against a chunk stream and return its reply chunks."""
    getinfo = chunk({
        "action": "getinfo", "preview": preview,
        "searchinfo": {"args": [], "raw_args": [], "command": command_name, "sid": "sid-protocol",
                       "splunk_version": "10.0.0", "username": "alice", "owner": "alice",
                       "app": "four_eyes_for_splunk_es", "session_key": "user-session-key",
                       "splunkd_uri": "https://127.0.0.1:8089", "dispatch_dir": tempfile.gettempdir(),
                       "search": "", "earliest_time": "0", "latest_time": "0", "maxresultrows": 50000},
    })
    ifile = io.TextIOWrapper(io.BytesIO((getinfo + "".join(chunks)).encode()))
    ofile = io.TextIOWrapper(io.BytesIO(), write_through=True)
    previous = tempfile.tempdir
    try:
        dispatch(command_class, [command_name + ".py"], ifile, ofile, None)
    finally:
        tempfile.tempdir = previous
    raw, replies, offset = ofile.buffer.getvalue(), [], 0
    while offset < len(raw):
        match = HEADER.match(raw, offset)
        start, lengths = match.end(), [int(group) for group in match.groups()]
        metadata = json.loads(raw[start:start + lengths[0]].decode())
        replies.append((metadata, raw[start + lengths[0]:start + sum(lengths)].decode()))
        offset = start + sum(lengths)
    return replies


def records(replies):
    """Read the reply records back, without the multivalue companion columns."""
    results = []
    for _metadata, body in replies:
        if not body:
            continue
        reader = csv.reader(io.StringIO(body))
        fields = [name for name in next(reader) if not name.startswith("__mv_")]
        for values in reader:
            results.append(dict(zip(fields, values[::2])))
    return results


def responder(payload):
    sent = []

    def simple_request(uri, **kwargs):
        sent.append((uri, kwargs))
        return {"status": 200}, json.dumps(payload)

    return sent, simple_request


class ProtocolTests(unittest.TestCase):
    def test_every_command_runs_in_the_search_head_events_pipeline(self):
        # type=events replaces the retired "local = true": events never distribute.
        for module, command, name in [
            (four_eyes_action, four_eyes_action.FourEyesAction, "foureyesaction"),
            (four_eyes_builder, four_eyes_builder.FourEyesBuilder, "foureyesbuilder"),
            (four_eyes_carrier, four_eyes_carrier.FourEyesCarrier, "foureyescarrier"),
            (four_eyes_nonce, four_eyes_nonce.FourEyesNonce, "foureyesnonce"),
        ]:
            with self.subTest(command=name):
                _sent, transport = responder({"ok": True})
                with patch.object(module.splunk_rest, "simpleRequest", transport, create=True):
                    replies = exchange(command, name, [chunk({"action": "execute", "finished": True})])
                self.assertEqual(replies[0][0], {"type": "events"})

    def test_action_uses_the_session_key_and_posts_once_across_chunks(self):
        sent, transport = responder({"ok": True, "operation_id": "op-protocol1234", "created": True,
                                     "request": {"_key": "k1"},
                                     "verification": {"read_back": True, "queue_visible": True, "request_id": "k1"}})
        with patch.object(four_eyes_action.splunk_rest, "simpleRequest", transport, create=True):
            replies = exchange(four_eyes_action.FourEyesAction, "foureyesaction", [
                chunk({"action": "execute", "finished": False}, rows({"four_eyes_action_payload": PAYLOAD})),
                chunk({"action": "execute", "finished": True}),
            ])
        self.assertEqual([uri for uri, _ in sent], [four_eyes_action.BASE + "/submit"])
        self.assertEqual(sent[0][1]["sessionKey"], "user-session-key")
        result = records(replies)
        self.assertEqual(len(result), 1)
        self.assertTrue(json.loads(result[0]["four_eyes_action_result"])["ok"])

    def test_action_in_preview_never_reaches_the_backend(self):
        sent, transport = responder({"ok": True})
        with patch.object(four_eyes_action.splunk_rest, "simpleRequest", transport, create=True):
            replies = exchange(four_eyes_action.FourEyesAction, "foureyesaction", [
                chunk({"action": "execute", "finished": True}, rows({"four_eyes_action_payload": PAYLOAD})),
            ], preview=True)
        self.assertEqual(sent, [])
        self.assertEqual(records(replies), [])

    def test_carrier_keeps_the_status_mode_of_an_earlier_chunk_and_issues_one_row(self):
        sent, transport = responder({"ok": True, "actor": "alice", "release_gate_enabled": True,
                                     "can_submit": True, "gate_reason": "open"})
        with patch.object(four_eyes_carrier.splunk_rest, "simpleRequest", transport, create=True):
            replies = exchange(four_eyes_carrier.FourEyesCarrier, "foureyescarrier", [
                chunk({"action": "execute", "finished": False}, rows({"four_eyes_mode": "status"})),
                chunk({"action": "execute", "finished": True}),
            ])
        self.assertEqual([json.loads(kwargs["jsonargs"])["mode"] for _uri, kwargs in sent], ["status"])
        result = records(replies)
        self.assertEqual([row["workflow_actor"] for row in result], ["alice"])
        self.assertEqual(result[0]["gate_reason"], "open")

    def test_builder_projects_every_field_of_mixed_catalog_rows(self):
        # Protocol v1 wrote the union of all keys; the SDK writer alone would
        # take its field set from the first record only.
        sent, transport = responder({
            "ok": True,
            "detections": [{"row_kind": "detection", "name": "D1", "only_on_detection": "x"}],
            "versions": [{"row_kind": "version", "name": "D1", "only_on_version": "v"}],
            "drafts": [{"row_kind": "draft", "only_on_draft": "d"}],
        })
        with patch.object(four_eyes_builder.splunk_rest, "simpleRequest", transport, create=True):
            replies = exchange(four_eyes_builder.FourEyesBuilder, "foureyesbuilder", [
                chunk({"action": "execute", "finished": True}, rows({"_four_eyes_refresh": "7"})),
            ])
        self.assertEqual([uri for uri, _ in sent], [four_eyes_builder.ENDPOINT])
        result = records(replies)
        self.assertEqual([row["row_kind"] for row in result], ["detection", "version", "draft"])
        self.assertEqual([row["only_on_version"] for row in result], ["", "v", ""])
        self.assertEqual([row["only_on_draft"] for row in result], ["", "", "d"])

    def test_nonce_enriches_each_selected_request(self):
        sent, transport = responder({"ok": True, "actor": "alice", "can_decide": True,
                                     "decision_token": "token", "can_approve": True, "can_reject": False,
                                     "gate": {"enabled": True, "reason": "open"}})
        with patch.object(four_eyes_nonce.splunk_rest, "simpleRequest", transport, create=True):
            replies = exchange(four_eyes_nonce.FourEyesNonce, "foureyesnonce", [
                chunk({"action": "execute", "finished": True},
                      rows({"_key": "r1", "candidate_hash": "h1"}, {"_key": "r2", "candidate_hash": "h2"})),
            ])
        self.assertEqual([json.loads(kwargs["jsonargs"])["request_id"] for _uri, kwargs in sent], ["r1", "r2"])
        result = records(replies)
        self.assertEqual([row["_key"] for row in result], ["r1", "r2"])
        self.assertEqual([row["decision_token"] for row in result], ["token", "token"])
        self.assertEqual([row["can_reject"] for row in result], ["false", "false"])


if __name__ == "__main__":
    unittest.main()
