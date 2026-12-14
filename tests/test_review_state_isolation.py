"""Draft UUID and request-selection isolation using real JS and synthetic Studio data."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "review_state_isolation.cjs"


class ReviewStateIsolationTests(unittest.TestCase):
    def check_case(self, name):
        result = subprocess.run(["node", str(HARNESS), name], cwd=ROOT, text=True,
                                capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), name + ": ok")

    def test_creator_new_name(self):
        self.check_case("creator_new_name")

    def test_creator_retry_reload(self):
        self.check_case("creator_retry_reload")

    def test_creator_edits_and_explicit_new(self):
        self.check_case("creator_edits_and_explicit_new")

    def test_creator_unsubmitted_restart_and_reload(self):
        self.check_case("creator_unsubmitted_restart_and_reload")

    def test_creator_explicit_identity(self):
        self.check_case("creator_explicit_identity")

    def test_creator_submit_race(self):
        self.check_case("creator_submit_race")

    def test_decision_failure_switch(self):
        self.check_case("decision_failure_switch")

    def test_decision_busy_error(self):
        self.check_case("decision_busy_error")

    def test_decision_busy_success(self):
        self.check_case("decision_busy_success")

    def test_decision_away_back_and_deselect(self):
        self.check_case("decision_away_back_and_deselect")

    def test_decision_detached_input_after_reselect(self):
        self.check_case("decision_detached_input_after_reselect")

    def test_decision_wrong_request(self):
        self.check_case("decision_wrong_request")


if __name__ == "__main__":
    unittest.main()
