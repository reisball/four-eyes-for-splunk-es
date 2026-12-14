import json
import logging
import pathlib
import sys
import unittest


BIN = pathlib.Path(__file__).parents[1] / "app" / "four_eyes_for_splunk_es" / "bin"
sys.path.insert(0, str(BIN))

from four_eyes_observability import MARKER, configure_logger, log_event, new_operation_id


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(); self.messages=[]
    def emit(self, record): self.messages.append(record.getMessage())


class ObservabilityTests(unittest.TestCase):
    def test_operation_ids_are_validated_and_generated(self):
        self.assertEqual(new_operation_id("op-client123"), "op-client123")
        self.assertRegex(new_operation_id("bad id"), r"^op-[0-9a-f]{32}$")

    def test_structured_log_is_single_line_json_and_drops_payloads(self):
        logger=logging.getLogger("four-eyes-test-observability");logger.handlers=[];logger.propagate=False;logger.setLevel(logging.INFO)
        capture=Capture();logger.addHandler(capture)
        payload=log_event(logger,logging.INFO,"action.completed",operation_id="op-client123",actor="alice",status_code=200,model="secret model",action_token="secret-token")
        self.assertEqual(len(capture.messages),1);self.assertTrue(capture.messages[0].startswith(MARKER))
        decoded=json.loads(capture.messages[0][len(MARKER):])
        self.assertEqual(decoded["operation_id"],"op-client123");self.assertEqual(decoded["status_code"],200)
        self.assertNotIn("model",decoded);self.assertNotIn("action_token",decoded)
        self.assertEqual(payload,decoded)

    def test_persistent_logger_has_one_info_capable_non_propagating_handler(self):
        logger=logging.getLogger("four-eyes-test-persistent");logger.handlers=[];logger.propagate=True;logger.setLevel(logging.WARNING)
        configured=configure_logger(logger);configured_again=configure_logger(logger)
        handlers=[handler for handler in configured.handlers if getattr(handler,"_four_eyes_structured",False)]
        self.assertIs(configured,configured_again);self.assertEqual(len(handlers),1)
        self.assertEqual(configured.level,logging.INFO);self.assertEqual(handlers[0].level,logging.INFO)
        self.assertFalse(configured.propagate)


if __name__ == "__main__": unittest.main()
