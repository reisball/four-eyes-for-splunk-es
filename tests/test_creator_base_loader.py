"""Base-loader binding across independent mounts, using real JS and a validated base."""
import json
import pathlib
import subprocess
import unittest

from test_dac import model
from four_eyes_dac import validate_model

ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "creator_base_loader.cjs"


class BaseLoaderMountTests(unittest.TestCase):
    def check_case(self, name):
        payload = json.dumps({"base": validate_model(model())})
        result = subprocess.run(["node", str(HARNESS), name], cwd=ROOT, input=payload,
                                text=True, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), name + ": ok")

    def test_remount_of_bound_base_preserves_edits(self):
        self.check_case("remount_of_bound_base_preserves_edits")

    def test_mount_before_results_preserves_binding(self):
        self.check_case("mount_before_results_preserves_binding")

    def test_unbound_selection_imports_exactly_once(self):
        self.check_case("unbound_selection_imports_exactly_once")

    def test_different_selection_imports_exactly_once(self):
        self.check_case("different_selection_imports_exactly_once")

    def test_changed_base_content_imports_exactly_once(self):
        self.check_case("changed_base_content_imports_exactly_once")

    def test_cleared_binding_is_imported_again(self):
        self.check_case("cleared_binding_is_imported_again")


if __name__ == "__main__":
    unittest.main()
