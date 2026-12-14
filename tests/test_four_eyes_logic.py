import importlib.util
import pathlib
import unittest


MODULE = pathlib.Path(__file__).parents[1] / "app" / "four_eyes_for_splunk_es" / "bin" / "four_eyes_logic.py"
SPEC = importlib.util.spec_from_file_location("four_eyes_logic", MODULE)
four_eyes_logic = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(four_eyes_logic)


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "status": "pending",
            "proposer": "alice",
            "candidate_hash": "abc123",
        }

    def test_foreign_approval_is_hash_bound(self):
        result = four_eyes_logic.decide(self.record, "approve", "bob", "ok", "abc123", "now")
        self.assertEqual(result["status"], "approved")
        self.assertEqual(result["decided_by"], "bob")
        self.assertEqual(result["release_status"], "ready")
        self.assertNotIn("activation_result", result)
        self.assertEqual(self.record["status"], "pending")

    def test_self_approval_is_rejected_case_insensitively(self):
        with self.assertRaisesRegex(four_eyes_logic.TransitionError, "Self-approval"):
            four_eyes_logic.decide(self.record, "approve", "ALICE", "", "abc123", "now")

    def test_changed_hash_is_rejected(self):
        with self.assertRaisesRegex(four_eyes_logic.TransitionError, "candidate hash"):
            four_eyes_logic.decide(self.record, "approve", "bob", "", "different", "now")

    def test_rejection_requires_comment(self):
        with self.assertRaisesRegex(four_eyes_logic.TransitionError, "comment"):
            four_eyes_logic.decide(self.record, "reject", "bob", "", "abc123", "now")

    def test_decided_request_cannot_be_decided_twice(self):
        self.record["status"] = "approved"
        with self.assertRaisesRegex(four_eyes_logic.TransitionError, "no longer pending"):
            four_eyes_logic.decide(self.record, "approve", "bob", "", "abc123", "now")


if __name__ == "__main__":
    unittest.main()
