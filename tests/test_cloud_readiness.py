import configparser
import pathlib
import unittest


ROOT = pathlib.Path(__file__).parents[1]
APP = ROOT / "app" / "four_eyes_for_splunk_es"


def read_conf(relative_path):
    parser = configparser.RawConfigParser(strict=True)
    parser.optionxform = str
    parser.read(APP / relative_path, encoding="utf-8")
    return parser


class CloudReadinessTests(unittest.TestCase):
    def test_app_has_cloud_install_identity(self):
        app_conf = read_conf("default/app.conf")
        self.assertEqual(app_conf["package"]["check_for_updates"], "false")
        self.assertEqual(app_conf["id"]["name"], "four_eyes_for_splunk_es")
        self.assertEqual(app_conf["id"]["version"], "0.10.3")
        self.assertEqual(app_conf["launcher"]["version"], "0.10.3")
        self.assertEqual(app_conf["triggers"]["reload.transforms-lookup"], "simple")
        self.assertEqual(app_conf["triggers"]["restart.splunkd"], "simple")
        self.assertFalse((APP / "default/server.conf").exists())

    def test_python_entry_points_declare_appinspect_compatible_version(self):
        commands = read_conf("default/commands.conf")
        for stanza in ("foureyesnonce", "foureyescarrier", "foureyesbuilder"):
            self.assertEqual(commands[stanza]["python.version"], "python3")

        restmap = read_conf("default/restmap.conf")
        for stanza in ("script:four_eyes_approval", "script:four_eyes_approval_action"):
            self.assertEqual(restmap[stanza]["python.version"], "python3")
            self.assertEqual(restmap[stanza]["requireAuthentication"], "true")

    def test_cloud_admin_manages_all_restricted_knowledge_objects(self):
        metadata = (APP / "metadata" / "default.meta").read_text(encoding="utf-8")
        self.assertIn("write : [ admin, sc_admin ]", metadata)
        self.assertNotIn("read : [ admin ]", metadata)
        for stanza in (
            "collections/four_eyes_nonces",
            "collections/four_eyes_claims",
            "collections/four_eyes_control",
            "collections/four_eyes_search_drafts",
            "commands/foureyesnonce",
            "commands/foureyescarrier",
            "commands/foureyesbuilder",
        ):
            block = metadata.split("[%s]" % stanza, 1)[1].split("\n\n", 1)[0]
            self.assertIn("sc_admin", block)

    def test_system_token_can_use_private_collections_without_exposing_lookups(self):
        metadata = (APP / "metadata" / "default.meta").read_text(encoding="utf-8")
        for collection in (
            "four_eyes_requests", "four_eyes_events", "four_eyes_nonces", "four_eyes_claims",
            "four_eyes_control", "four_eyes_search_drafts",
        ):
            block = metadata.split("[collections/%s]" % collection, 1)[1].split("\n\n", 1)[0]
            self.assertIn("splunk-system-role", block)
            self.assertIn("export = none", block)
            lookup = metadata.split("[transforms-lookup/%s]" % collection, 1)[1].split("\n\n", 1)[0]
            self.assertIn("export = none", lookup)

        transforms = read_conf("default/transforms.conf")
        self.assertEqual(transforms["four_eyes_search_drafts"]["collection"], "four_eyes_search_drafts")
        self.assertIn("base_candidate_hash", transforms["four_eyes_search_drafts"]["fields_list"])

    def test_sc_admin_receives_the_same_four_eyes_capabilities_as_admin(self):
        authorize = read_conf("default/authorize.conf")
        for role in ("role_admin", "role_sc_admin"):
            self.assertEqual(
                {key for key, value in authorize[role].items() if value == "enabled"},
                {"four_eyes_view", "four_eyes_submit", "four_eyes_decide", "four_eyes_operate"},
            )


if __name__ == "__main__":
    unittest.main()
