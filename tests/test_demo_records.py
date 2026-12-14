import configparser
import pathlib
import unittest


ROOT = pathlib.Path(__file__).parents[1]
APP = ROOT / "app" / "four_eyes_for_splunk_es"


class RequestStorageTests(unittest.TestCase):
    def test_request_collection_does_not_duplicate_detection_content(self):
        parser = configparser.RawConfigParser(strict=True)
        parser.read(APP / "default" / "transforms.conf", encoding="utf-8")
        fields = {item.strip() for item in parser["four_eyes_requests"]["fields_list"].split(",")}
        self.assertNotIn("base_search", fields)
        self.assertNotIn("candidate_search", fields)
        self.assertNotIn("definition", fields)
        self.assertTrue({"candidate_hash", "base_hash", "candidate_version", "base_version"} <= fields)

    def test_demo_reset_and_synthetic_records_are_removed(self):
        source = (APP / "bin" / "four_eyes_rest.py").read_text(encoding="utf-8")
        self.assertNotIn("_demo_records", source)
        self.assertNotIn("/demo/reset", source)


if __name__ == "__main__":
    unittest.main()
