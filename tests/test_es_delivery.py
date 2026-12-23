import copy
import hashlib
import json
import pathlib
import sys
import types
import unittest
from urllib.parse import unquote


BIN = pathlib.Path(__file__).parents[1] / "app" / "four_eyes_for_splunk_es" / "bin"
sys.path.insert(0, str(BIN))

for name in ("splunk", "splunk.rest"):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["splunk"].rest = sys.modules["splunk.rest"]

from four_eyes_dac import CONTENT_APP_ID, build_candidate, stanza_name
from four_eyes_es_delivery import (
    ESDeliveryConflict,
    ESDeliveryUnavailable,
    SplunkESVersionDelivery,
    managed_hash,
    parse_savedsearch_fields,
)
from test_dac import model


class FakeES:
    def __init__(self):
        self.versions = {}
        self.active_version = ""
        self.posts = []

    @staticmethod
    def _entry(content):
        return {"entry": [{"content": copy.deepcopy(content)}]}

    @staticmethod
    def _metadata(content):
        value = content["action.correlationsearch.metadata"]
        return value if isinstance(value, dict) else json.loads(value)

    def _saved(self):
        version = self.active_version or max(self.versions, key=self._version_tuple)
        content = copy.deepcopy(self.versions[version])
        content["disabled"] = "0" if self.active_version else "1"
        return content

    def _editor(self, version):
        content = copy.deepcopy(self.versions[version])
        for key, default in (
            ("action.notable", "0"),
            ("action.risk", "0"),
            ("action.risk.param._risk_score", "0"),
            ("alert.digest_mode", "1"),
            ("schedule_window", "0"),
            ("schedule_priority", "default"),
        ):
            if str(content.get(key)) == default:
                content.pop(key, None)
        for key, alias in (
            ("alert_type", "counttype"),
            ("alert_comparator", "relation"),
            ("alert_threshold", "quantity"),
        ):
            if key in content and str(content[key]) == str(content.get(alias)):
                content.pop(key)
        return content

    @staticmethod
    def _version_tuple(value):
        return tuple(int(part) for part in value.split("."))

    def __call__(self, path, method="GET", getargs=None, payload=None):
        getargs = getargs or {}
        if path.endswith("/activation") and method == "GET":
            return {"versioningActivated": True, "versioningInitialized": True}
        if path.endswith("/versioning_apps"):
            return {
                "content": [{"name": CONTENT_APP_ID, "status": "active", "disabled": False}],
                "pagination": {"offset": 0, "total": 1},
            }
        if path.endswith("/detection/version") and method == "GET":
            latest = max(self.versions, key=self._version_tuple)
            current = self.active_version or latest
            return {
                "metadata": self._metadata(self.versions[current]),
                "is_active": bool(self.active_version),
            }
        if path.endswith("/content_management/detection/batch") and method == "POST":
            latest = max(self.versions, key=self._version_tuple)
            saved = self._saved()
            name = payload["search_list"][0]["stanza_name"]
            key = "%s:%s" % (name, CONTENT_APP_ID)
            return {
                "matched_count": 1,
                "requested_count": 1,
                "detections": {
                    key: {
                        "detection_id": self._metadata(saved)["detection_id"],
                        "version": self.active_version or latest,
                        "latest_version": latest,
                    },
                },
            }
        if "/saved/searches/" in path:
            requested = unquote(path.rsplit("/", 1)[-1])
            saved = self._saved()
            if requested != saved["name"]:
                raise AssertionError((requested, saved["name"]))
            return self._entry(saved)
        if path.endswith("/detection/versions/metadata"):
            values = [self._metadata(self.versions[version]) for version in self.versions]
            return {
                "content": json.dumps(values),
                "pagination": {
                    "current_page": 0,
                    "total_pages": 1,
                    "total_entries": len(values),
                    "current_entries": len(values),
                },
            }
        if path.endswith("/detection/versioned") and method == "GET":
            return self._entry(self._editor(str(getargs["version"])))
        if path.endswith("/detection/versioned") and method == "POST":
            content = copy.deepcopy(payload)
            incoming = self._metadata(content)
            is_new = getargs.get("is_new") == "true"
            if is_new:
                version = "1.1"
                detection_id = incoming["detection_id"]
            else:
                self.posts.append(copy.deepcopy(content))
                self.assert_version_metadata_preserved(incoming)
                latest = max(self.versions, key=self._version_tuple)
                major, minor = self._version_tuple(latest)
                version = "%d.%d" % (major, minor + 1)
                detection_id = incoming["detection_id"]
            metadata = dict(incoming)
            metadata.update({
                "detection_id": detection_id,
                "detection_version": version,
                "minor_version": int(version.split(".")[1]),
                "parent_detection_version": self.active_version,
                "version": version,
                "version_hash": hashlib.sha256(version.encode("ascii")).hexdigest(),
            })
            content["action.correlationsearch.metadata"] = json.dumps(metadata, sort_keys=True)
            content["disabled"] = "1"
            self.versions[version] = content
            return self._entry(content)
        if "/detection/activation/" in path and method == "POST":
            self.active_version = str(payload["version"])
            return {"success": True}
        raise AssertionError((path, method, getargs, payload))

    @staticmethod
    def assert_version_metadata_preserved(metadata):
        required = {
            "detection_id", "detection_version", "minor_version",
            "parent_detection_version", "version", "version_hash",
        }
        missing = required - set(metadata)
        if missing:
            raise AssertionError("version metadata was not preserved: %s" % sorted(missing))


class ESVersionDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeES()
        self.delivery = SplunkESVersionDelivery("system", requester=self.fake)
        self.base = dict(
            model(),
            version=1,
            search="index=old",
            modification_date="2026-09-02",
        )

    def record(self, candidate, binding):
        return {
            "app_name": CONTENT_APP_ID,
            "detection_name": candidate["model"]["name"],
            "base_model": json.dumps(self.base),
            **binding,
        }

    def test_editor_omissions_map_only_to_exact_reviewed_defaults(self):
        expected = {
            "action.notable": "0",
            "action.risk": "0",
            "action.risk.param._risk_score": "0",
            "alert.digest_mode": "1",
            "schedule_window": "0",
            "schedule_priority": "default",
        }
        self.assertEqual(managed_hash({}, expected), managed_hash(expected, expected))
        changed = dict(expected, **{"action.notable": "1"})
        self.assertNotEqual(managed_hash({}, changed), managed_hash(changed, changed))
        for priority in ("higher", "highest"):
            changed = dict(expected, schedule_priority=priority)
            self.assertNotEqual(managed_hash({}, changed), managed_hash(changed, changed))
            self.assertNotEqual(managed_hash({"schedule_priority": priority}, expected), managed_hash(expected, expected))
        with self.assertRaisesRegex(ESDeliveryConflict, "missing reviewed field search"):
            managed_hash({}, {"search": "index=main"})

    def test_editor_alias_omissions_use_the_equivalent_savedsearch_fields(self):
        expected = {
            "counttype": "number of events",
            "relation": "greater than",
            "quantity": "2",
            "alert_type": "number of events",
            "alert_comparator": "greater than",
            "alert_threshold": "2",
        }
        editor = {
            "counttype": "number of events",
            "relation": "greater than",
            "quantity": "2",
        }
        self.assertEqual(managed_hash(editor, expected), managed_hash(expected, expected))
        with self.assertRaisesRegex(ESDeliveryConflict, "missing reviewed field alert_comparator"):
            managed_hash({"counttype": "number of events", "quantity": "2"}, expected)

    def test_create_stage_activate_update_and_exact_activation(self):
        initial = build_candidate(self.base)
        first = self.delivery.stage(initial, "create")
        self.assertEqual(first["es_version"], "1.1")
        self.assertEqual(first["es_stanza_name"], stanza_name(self.base))
        self.assertTrue(self.delivery.verify_staged(self.record(initial, first), initial)["verified"])
        activated = self.delivery.activate(self.record(initial, first), initial)
        self.assertEqual(activated["es_active_version"], "1.1")

        changed = build_candidate(model(), self.base)
        second = self.delivery.stage(changed, "update", self.base)
        self.assertEqual(second["es_version"], "1.2")
        self.assertEqual(second["es_previous_active_version"], "1.1")
        self.assertEqual(self.fake.active_version, "1.1")
        second_record = self.record(changed, second)
        self.assertTrue(self.delivery.verify_staged(second_record, changed)["verified"])
        self.delivery.activate(second_record, changed)
        self.assertEqual(self.fake.active_version, "1.2")
        self.assertTrue(self.delivery.verify_active(second_record, changed))
        self.assertTrue(self.fake.posts)

    def test_review_fails_closed_when_staged_content_drifts(self):
        candidate = build_candidate(self.base)
        binding = self.delivery.stage(candidate, "create")
        self.fake.versions["1.1"]["search"] = "index=tampered"
        with self.assertRaisesRegex(ESDeliveryConflict, "content changed"):
            self.delivery.verify_staged(self.record(candidate, binding), candidate)

    def test_create_review_rejects_activation_outside_dap(self):
        candidate = build_candidate(self.base)
        binding = self.delivery.stage(candidate, "create")
        self.fake.active_version = binding["es_version"]
        with self.assertRaisesRegex(ESDeliveryConflict, "outside Four Eyes"):
            self.delivery.verify_staged(self.record(candidate, binding), candidate)

    def test_update_removes_optional_fields_no_longer_in_the_model(self):
        base = copy.deepcopy(self.base)
        base["execution"] = {
            "severity": "high",
            "comparator": "greater than",
            "threshold": 2,
            "throttle": True,
            "throttle_period": "5m",
            "throttle_fields": ["user"],
            "schedule_priority": "higher",
        }
        initial = build_candidate(base)
        first = self.delivery.stage(initial, "create")
        first_record = self.record(initial, first)
        first_record["base_model"] = json.dumps(base)
        self.delivery.activate(first_record, initial)

        changed_model = copy.deepcopy(model())
        changed = build_candidate(changed_model, base)
        self.delivery.stage(changed, "update", base)
        posted = self.fake.posts[-1]
        for field in (
            "alert.suppress", "alert.suppress.period", "alert.suppress.fields",
            "schedule_priority", "action.notable.param.severity",
        ):
            self.assertNotIn(field, posted)

    def test_target_app_must_be_versioning_enabled(self):
        original = self.fake

        def missing_app(path, **kwargs):
            if path.endswith("/versioning_apps"):
                return {"content": [], "pagination": {"offset": 0, "total": 0}}
            return original(path, **kwargs)

        delivery = SplunkESVersionDelivery("system", requester=missing_app)
        with self.assertRaisesRegex(ESDeliveryConflict, "not enabled"):
            delivery.preflight()

    def test_versioning_app_pagination_must_be_complete(self):
        original = self.fake

        def incomplete(path, **kwargs):
            if path.endswith("/versioning_apps"):
                return {
                    "content": [{"name": CONTENT_APP_ID, "status": "active", "disabled": False}],
                    "pagination": {"offset": 0, "total": 2},
                }
            return original(path, **kwargs)

        delivery = SplunkESVersionDelivery("system", requester=incomplete)
        with self.assertRaisesRegex(ESDeliveryUnavailable, "incomplete"):
            delivery.preflight()

    def test_recovery_reuses_only_the_exact_inactive_version(self):
        candidate = build_candidate(self.base)
        first = self.delivery.stage(candidate, "create")
        recovered = self.delivery.stage(candidate, "create", recover=True)
        self.assertEqual(recovered["es_version"], first["es_version"])
        self.assertEqual(len(self.fake.versions), 1)
        self.fake.versions["1.1"]["search"] = "index=other"
        with self.assertRaisesRegex(ESDeliveryConflict, "differs"):
            self.delivery.stage(candidate, "create", recover=True)


if __name__ == "__main__":
    unittest.main()


class EmptyFindingEntityReadbackTests(unittest.TestCase):
    def test_only_exact_native_empty_entity_sentinel_matches_empty_review(self):
        from four_eyes_es_delivery import managed_hash
        key='action.notable.param._entities'
        expected={key:'[]'}
        sentinel={'risk_object_field':'N/A','risk_object_type':'N/A','risk_score':0}
        self.assertEqual(managed_hash({key:[sentinel]},expected),managed_hash(expected,expected))
        for changed in (dict(sentinel,risk_score=1),dict(sentinel,risk_object_field='user'),dict(sentinel,extra='x')):
            self.assertNotEqual(managed_hash({key:[changed]},expected),managed_hash(expected,expected))
        real={key:'[{"risk_object_field":"user","risk_object_type":"user","risk_score":0}]'}
        self.assertNotEqual(managed_hash({key:[sentinel]},real),managed_hash(real,real))


MULTILINE_SEARCHES = (
    'index=main sourcetype="linux:audit" user!="svc account"',
    'index=main\n| stats count by user, dest',
    'index=main\n| stats count by user, dest\n| where count > 0',
    '\n'.join([
        'index=main sourcetype="linux:audit"',
        '| rex field=_raw "(?<command>.+)"',
        '    | eval label="multi word \\"quoted\\" value"',
        '        | stats count by user, dest, label',
        '| where count > 1 AND label!="ignored"',
        '| eval note="trailing spaces kept   "',
        '| eval empty_line_follows=1',
        '',
        '| fields user dest count label',
        '| sort - count',
    ]),
)
MULTILINE_DESCRIPTION = 'Detects credential access.\nSecond line with "quotes".\n    Indented third line.'


class MultilineSPLPayloadTests(unittest.TestCase):
    """SPL must survive serialization and native payload construction unchanged."""

    def test_parsed_fields_equal_the_reviewed_values_for_one_to_many_lines(self):
        for search in MULTILINE_SEARCHES:
            value = dict(model(), search=search, description=MULTILINE_DESCRIPTION)
            fields = parse_savedsearch_fields(value)
            self.assertEqual(fields["search"], search)
            self.assertEqual(fields["description"], MULTILINE_DESCRIPTION)
            self.assertEqual(fields["action.notable.param.rule_description"], MULTILINE_DESCRIPTION)
            for key, parsed in fields.items():
                for line in parsed.split("\n"):
                    self.assertFalse(line.endswith("\\"), (key, line))

    def test_unicode_line_separators_stay_inside_one_conf_field(self):
        value = dict(model(), description="alpha\u2028disabled = 0\u0085beta")
        fields = parse_savedsearch_fields(value)
        self.assertEqual(fields["description"], value["description"])
        self.assertEqual(fields["disabled"], "1")

    def test_approved_es_payload_search_equals_the_reviewed_model_search(self):
        for search in MULTILINE_SEARCHES:
            fake = FakeES()
            delivery = SplunkESVersionDelivery("system", requester=fake)
            base = dict(
                model(), version=1, modification_date="2026-09-02",
                search=search, description=MULTILINE_DESCRIPTION,
            )
            initial = build_candidate(base)
            first = delivery.stage(initial, "create")
            record = {"app_name": CONTENT_APP_ID, "base_model": json.dumps(base), **first}
            delivery.activate(record, initial)
            active = fake.versions[fake.active_version]
            self.assertEqual(active["search"], search)
            self.assertEqual(active["description"], MULTILINE_DESCRIPTION)
            self.assertTrue(delivery.verify_active(record, initial))

            updated = dict(base, version=2, modification_date="2026-09-06", search=search + '\n| head 10')
            candidate = build_candidate(updated, base)
            second = delivery.stage(candidate, "update", base)
            second_record = {"app_name": CONTENT_APP_ID, "base_model": json.dumps(base), **second}
            delivery.activate(second_record, candidate)
            approved = fake.versions[fake.active_version]
            self.assertEqual(fake.active_version, second["es_version"])
            self.assertEqual(approved["search"], updated["search"])
            self.assertEqual(fake.posts[-1]["search"], updated["search"])
            self.assertTrue(delivery.verify_active(second_record, candidate))
