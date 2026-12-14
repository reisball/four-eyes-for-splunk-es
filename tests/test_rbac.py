import pathlib
import sys
import unittest


ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "app" / "four_eyes_for_splunk_es" / "bin"))

from four_eyes_rbac import (  # noqa: E402
    DECIDE_CAPABILITY,
    OPERATE_CAPABILITY,
    SUBMIT_CAPABILITY,
    VIEW_CAPABILITY,
    permission_context,
)


class RBACPermissionTests(unittest.TestCase):
    def test_no_capabilities_grant_no_workflow_permission(self):
        self.assertEqual(
            permission_context([]),
            {
                "can_view": False,
                "can_submit": False,
                "can_decide": False,
                "can_operate": False,
            },
        )

    def test_each_custom_capability_grants_only_its_operation(self):
        matrix = {
            VIEW_CAPABILITY: "can_view",
            SUBMIT_CAPABILITY: "can_submit",
            DECIDE_CAPABILITY: "can_decide",
            OPERATE_CAPABILITY: "can_operate",
        }
        for capability, granted in matrix.items():
            with self.subTest(capability=capability):
                permissions = permission_context([capability])
                self.assertTrue(permissions[granted])
                self.assertFalse(any(
                    value for name, value in permissions.items() if name != granted
                ))

    def test_splunk_admin_is_explicit_superuser_override(self):
        self.assertTrue(all(permission_context(["admin_all_objects"]).values()))


if __name__ == "__main__":
    unittest.main()
