"""Bounded regressions for the costs that must not grow with approved history.

These run the shipped repository, workflow, delivery and builder code over the
in-memory harness in scripts/measure_scaling.py. They are synthetic local
measurements, not installed Splunk qualification; the thresholds only separate
bounded growth from the quadratic growth this suite exists to prevent.
"""

import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / "app" / "four_eyes_for_splunk_es" / "bin"
sys.path.insert(0, str(BIN))

_SPEC = importlib.util.spec_from_file_location("measure_scaling", ROOT / "scripts/measure_scaling.py")
harness = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(harness)

from four_eyes_logic import TransitionError  # noqa: E402

SMALL = 4
LARGE = 16


class LedgerScalingTests(unittest.TestCase):
    """One approved detection must not make the next request more expensive."""

    @classmethod
    def setUpClass(cls):
        cls.small = harness.measure(SMALL)
        cls.large = harness.measure(LARGE)

    def test_a_request_record_does_not_grow_with_the_approved_ledger(self):
        self.assertLess(
            self.large["last_request_bytes"], self.small["last_request_bytes"] * 1.05,
        )
        self.assertLess(
            self.large["requests_collection_bytes"],
            self.small["requests_collection_bytes"] * (LARGE / SMALL) * 1.1,
        )

    def test_submission_cost_stays_linear_in_the_ledger_it_must_verify(self):
        self.assertEqual(self.large["submit_kv_calls"], self.small["submit_kv_calls"])
        self.assertEqual(self.large["submit_es_calls"], self.small["submit_es_calls"])
        self.assertLess(
            self.large["submit_kv_read_bytes"],
            self.small["submit_kv_read_bytes"] * (LARGE / SMALL) * 1.3,
        )

    def test_a_decision_reads_only_its_own_request_and_claims(self):
        for name in ("decide_kv_calls", "decide_es_calls"):
            self.assertEqual(self.large[name], self.small[name])
        self.assertLess(self.large["decide_kv_read_bytes"], self.small["decide_kv_read_bytes"] * 1.1)

    def test_queue_readback_stays_bound_to_the_written_request(self):
        self.assertEqual(
            self.large["queue_readback_kv_calls"], self.small["queue_readback_kv_calls"],
        )
        self.assertLess(
            self.large["queue_readback_read_bytes"],
            self.small["queue_readback_read_bytes"] * 1.05,
        )

    def test_builder_native_reads_follow_detections_not_revisions(self):
        revised = harness.measure(SMALL, revisions=2)
        self.assertEqual(revised["requests"], SMALL * 3)
        self.assertEqual(revised["builder_es_calls"], self.small["builder_es_calls"])
        self.assertEqual(revised["builder_kv_calls"], self.small["builder_kv_calls"])
        self.assertEqual(revised["builder_rows"], SMALL * 3)


class LedgerVerificationUnderGrowthTests(unittest.TestCase):
    """Cheaper submissions must still refuse a corrupt approved ledger."""

    def test_a_corrupt_approved_record_still_fails_the_next_submission(self):
        with harness.Scenario() as scenario:
            for index in range(3):
                record, _seconds, _kv, _es = scenario.submit(harness.detection_model(index))
                scenario.decide(record)
            approved = scenario.repository.get(record["_key"])
            scenario.repository.update(dict(approved, content_hash="0" * 64))
            with self.assertRaisesRegex(TransitionError, "corrupt approved artifact"):
                scenario.submit(harness.detection_model(99))

    def test_an_unchanged_detection_is_never_copied_into_another_request(self):
        with harness.Scenario() as scenario:
            first = harness.detection_model(0)
            record, _seconds, _kv, _es = scenario.submit(first)
            scenario.decide(record)
            other, _seconds, _kv, _es = scenario.submit(harness.detection_model(1))
            stored = scenario.repository.get(other["_key"])
            serialized = json.dumps(stored)
            self.assertNotIn(first["id"], serialized)
            self.assertNotIn(first["search"], serialized)
            # The approved detection stays bound by the commitment hash alone.
            self.assertEqual(stored["content_base_hash"], record["content_hash"])


if __name__ == "__main__":
    unittest.main()
