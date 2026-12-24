import copy
import gzip
import hashlib
import io
import json
import pathlib
import sys
import tarfile
import unittest

BIN = pathlib.Path(__file__).parents[1] / "app" / "four_eyes_for_splunk_es" / "bin"
sys.path.insert(0, str(BIN))

from four_eyes_dac import (
    CONTENT_APP_ID,
    DacValidationError,
    build_candidate,
    canonical_json,
    content_models_hash,
    serialize_savedsearch,
    validate_model,
)


def model(kind="TTP"):
    value = {
        "name":"Credential Access", "id":"12345678-1234-4234-8234-123456789abc", "version":2,
        "creation_date":"2026-09-01", "modification_date":"2026-09-05", "author":"alice",
        "status":"production", "description":"Detects credential access.",
        "search":"index=main\n| stats count by user, dest",
        "how_to_implement":"Enable the required data source.", "known_false_positives":"Administrative activity.",
        "security_domain":"threat", "data_source":["Endpoint.Processes"],
        "product":["Splunk Enterprise","Splunk Enterprise Security","Splunk Cloud"], "type":kind,
        "finding":{"title":"Credential access by $user$", "entity":{"field":"user","type":"user","score":70}},
        "intermediate_findings":None, "threat_objects":[{"field":"dest","type":"system"}],
        "analytic_story":["Credential Access"], "mitre_attack_id":["T1003"],
        "asset_type":"Endpoint", "category":"Adversary Tactics", "schedule":None,
        "custom_schedule":{"cron_schedule":"*/5 * * * *","schedule_window":"auto","earliest_time":"-10m@m","latest_time":"-5m@m"},
    }
    if kind == "Anomaly":
        value["finding"] = None
        value["intermediate_findings"] = {"entities":[
            {"field":"user","type":"user","score":55,"message":"Anomaly for $user$"},
            {"field":"dest","type":"system","score":35,"message":"Anomaly on $dest$"},
        ]}
    elif kind == "Correlation":
        value["intermediate_findings"] = None
    elif kind == "Hunting":
        value["finding"] = None; value["intermediate_findings"] = None; value["threat_objects"] = []
    return value


class DacContractTests(unittest.TestCase):
    def test_analytic_metadata_does_not_restrict_output(self):
        for kind in ("TTP", "Anomaly", "Correlation", "Hunting"):
            for finding, intermediate in ((True,False),(False,True),(True,True)):
                value=model(kind)
                value["finding"]=model()["finding"] if finding else None
                value["intermediate_findings"]=model("Anomaly")["intermediate_findings"] if intermediate else None
                self.assertEqual(validate_model(value)["type"],kind)

    def test_plain_titles_messages_and_optional_content_metadata(self):
        value=model();value["finding"]={"title":"test", "entity":None}
        for field in ("how_to_implement","known_false_positives","data_source","analytic_story","asset_type","category","product"):
            value.pop(field)
        validated=validate_model(value)
        self.assertEqual(validated["analytic_story"],[])
        self.assertEqual(validated["asset_type"],"")
        self.assertIn('action.notable.param.rule_title = test',serialize_savedsearch(value))
        self.assertIn('action.notable.param._entities = []',serialize_savedsearch(value))
        for title in ('Anmeldung','Anmeldung für $user$','Kosten $5','Literal $user'):
            value["finding"]["title"]=title
            self.assertEqual(validate_model(value)["finding"]["title"],title)
        value=model('Anomaly');value['intermediate_findings']['entities'][0]['message']='Statische Risikomeldung'
        self.assertEqual(validate_model(value)['intermediate_findings']['entities'][0]['message'],'Statische Risikomeldung')

    def test_exact_finding_intermediate_and_threat_serialization(self):
        finding = serialize_savedsearch(model("TTP"))
        self.assertIn('action.notable.param._entities = [{"risk_object_field":"user","risk_object_type":"user","risk_score":70}]', finding)
        self.assertIn('action.risk.param._risk = [{"threat_object_field":"dest","threat_object_type":"system"}]', finding)
        anomaly = serialize_savedsearch(model("Anomaly"))
        expected = ('action.risk.param._risk = '
                    '[{"risk_message":"Anomaly for $user$","risk_object_field":"user","risk_object_type":"user","risk_score":55},'
                    '{"risk_message":"Anomaly on $dest$","risk_object_field":"dest","risk_object_type":"system","risk_score":35},'
                    '{"threat_object_field":"dest","threat_object_type":"system"}]')
        self.assertIn(expected, anomaly)

    def test_exact_conf_snapshot(self):
        expected = '''[Four Eyes - Credential Access - Rule]
action.correlationsearch.enabled = 1
action.correlationsearch.detection_type = ebd
action.correlationsearch.label = Credential Access
action.correlationsearch.annotations = {"analytic_story":["Credential Access"],"mitre_attack":["T1003"]}
action.correlationsearch.metadata = {"contract_profile":"splunk-security-content-eventbased-v1","detection_id":"12345678-1234-4234-8234-123456789abc","status":"production","version":2}
action.notable = 1
action.notable.param.rule_title = Credential access by $user$
action.notable.param.rule_description = Detects credential access.
action.notable.param._entities = [{"risk_object_field":"user","risk_object_type":"user","risk_score":70}]
action.notable.param.security_domain = threat
action.risk = 1
action.risk.param._risk = [{"threat_object_field":"dest","threat_object_type":"system"}]
action.risk.param._risk_score = 0
action.risk.param.verbose = 0
cron_schedule = */5 * * * *
dispatch.earliest_time = -10m@m
dispatch.latest_time = -5m@m
schedule_window = auto
alert.digest_mode = 1
counttype = number of events
relation = greater than
quantity = 0
realtime_schedule = 0
enableSched = 1
disabled = 1
description = Detects credential access.
search = index=main \\
    | stats count by user, dest
'''
        self.assertEqual(serialize_savedsearch(model()), expected)

    def test_injection_and_control_characters_fail_closed(self):
        attacks = [("search", "index=x\r\ndisabled=0"), ("author", "x\x00y"), ("description", "x\ty")]
        for field, payload in attacks:
            value = model(); value[field] = payload
            with self.assertRaises(DacValidationError, msg=field): validate_model(value)
        value = model(); value["finding"]["entity"]["field"] = "user]\nfoo"
        with self.assertRaises(DacValidationError): validate_model(value)
        value = model(); value["name"] = "x\nfoo"
        with self.assertRaises(DacValidationError): serialize_savedsearch(value)

    def test_candidate_artifact_and_hash_are_deterministic_and_self_consistent(self):
        first, second = build_candidate(model()), build_candidate(copy.deepcopy(model()))
        self.assertEqual(first["artifact"], second["artifact"])
        self.assertEqual(first["artifact_sha256"], hashlib.sha256(first["artifact"]).hexdigest())
        with tarfile.open(fileobj=io.BytesIO(first["artifact"]), mode="r:gz") as archive:
            names = archive.getnames(); root = CONTENT_APP_ID + "/"
            self.assertEqual(names, sorted(names))
            manifest = json.load(archive.extractfile(root + "manifest.json"))
            conf = archive.extractfile(root + "default/savedsearches.conf").read()
            stored_model = archive.extractfile(root + "detections/12345678-1234-4234-8234-123456789abc.json").read()
            app_conf = archive.extractfile(root + "default/app.conf").read().decode()
            metadata = archive.extractfile(root + "metadata/default.meta").read().decode()
            nav = archive.extractfile(root + "default/data/ui/nav/default.xml").read()
        self.assertEqual(manifest["schema"], "four-eyes-content-app-manifest-v2")
        self.assertEqual(CONTENT_APP_ID, "DA-four_eyes_for_splunk_es")
        self.assertEqual(manifest["content_app_id"], CONTENT_APP_ID)
        self.assertEqual(manifest["content_app_version"], "0.10.3")
        self.assertTrue(manifest["app_enabled"])
        self.assertTrue(manifest["detections_disabled"])
        self.assertEqual(manifest["files"], sorted([
            "default/app.conf", "default/data/ui/nav/default.xml",
            "default/savedsearches.conf",
            "detections/12345678-1234-4234-8234-123456789abc.json",
            "manifest.json", "metadata/default.meta",
        ]))
        self.assertEqual(manifest["savedsearches_sha256"], hashlib.sha256(conf).hexdigest())
        self.assertEqual(manifest["model_sha256"], hashlib.sha256(stored_model).hexdigest())
        self.assertEqual(first["manifest_hash"], hashlib.sha256((canonical_json(manifest)+"\n").encode()).hexdigest())
        self.assertEqual(first["diff_hash"], hashlib.sha256((canonical_json(first["semantic_diff"])+"\n").encode()).hexdigest())
        self.assertIn("state = enabled", app_conf)
        self.assertIn("name = " + CONTENT_APP_ID, app_conf)
        self.assertNotIn("[package]", app_conf)
        self.assertIn("[savedsearches]\nexport = system", metadata)
        self.assertEqual(nav, b"<nav/>\n")
        self.assertEqual(conf.count(b"disabled = 1"), 1)

    def test_shared_content_app_merges_multiple_detections_deterministically(self):
        existing = model()
        new = model("Anomaly")
        new.update({
            "id": "aaaaaaaa-1234-4234-8234-123456789abc",
            "name": "Account Anomaly",
            "version": 1,
        })
        candidate = build_candidate(new, content_base_models=[existing])
        self.assertEqual([item["id"] for item in candidate["content_models"]], sorted([existing["id"], new["id"]]))
        # The artifact carries the reviewed detection; the unchanged content app
        # stays bound by the commitment hashes rather than copied beside it.
        self.assertEqual(candidate["conf"].count("disabled = 1"), 1)
        self.assertNotIn("[Four Eyes - Credential Access - Rule]", candidate["conf"])
        self.assertIn("[Four Eyes - Account Anomaly - Rule]", candidate["conf"])
        self.assertEqual(
            candidate["content_base_hash"], content_models_hash([existing]),
        )
        self.assertEqual(
            candidate["content_hash"], content_models_hash([existing, new]),
        )
        self.assertEqual(
            [item["detection_id"] for item in candidate["manifest"]["content_inventory"]],
            [new["id"]],
        )
        with tarfile.open(fileobj=io.BytesIO(candidate["artifact"]), mode="r:gz") as archive:
            names = archive.getnames()
        self.assertNotIn(CONTENT_APP_ID + "/detections/" + existing["id"] + ".json", names)
        self.assertIn(CONTENT_APP_ID + "/detections/" + new["id"] + ".json", names)

    def test_a_rebuilt_candidate_binds_the_recorded_content_app_commitment(self):
        existing = model()
        new = dict(model("Anomaly"), id="aaaaaaaa-1234-4234-8234-123456789abc", name="Account Anomaly", version=1)
        submitted = build_candidate(new, content_base_models=[existing])
        commitment = {
            "content_base_sha256": submitted["content_base_hash"],
            "content_models_sha256": submitted["content_hash"],
        }
        rebuilt = build_candidate(copy.deepcopy(new), commitment=commitment)
        self.assertEqual(rebuilt["artifact_sha256"], submitted["artifact_sha256"])
        for altered in ({**commitment, "content_base_sha256": "0" * 64},
                        {**commitment, "content_models_sha256": "0" * 64}):
            self.assertNotEqual(
                build_candidate(copy.deepcopy(new), commitment=altered)["artifact_sha256"],
                submitted["artifact_sha256"],
            )
        for invalid in ({"content_base_sha256": "0" * 64}, {**commitment, "content_base_sha256": "nope"}):
            with self.assertRaises(DacValidationError):
                build_candidate(copy.deepcopy(new), commitment=invalid)

    def test_shared_content_app_rejects_create_update_and_stanza_conflicts(self):
        existing = model()
        with self.assertRaisesRegex(DacValidationError, "Create conflicts"):
            build_candidate(copy.deepcopy(existing), content_base_models=[existing])
        update = copy.deepcopy(existing)
        update["version"] += 1
        update["modification_date"] = "2026-09-06"
        wrong_base = copy.deepcopy(existing)
        wrong_base["search"] = "index=other"
        with self.assertRaisesRegex(DacValidationError, "does not match"):
            build_candidate(update, wrong_base, [existing])
        renamed = copy.deepcopy(update)
        renamed["name"] = "Renamed Detection"
        with self.assertRaisesRegex(DacValidationError, "rename is unsupported"):
            build_candidate(renamed, existing, [existing])
        same_stanza = copy.deepcopy(existing)
        same_stanza["id"] = "aaaaaaaa-1234-4234-8234-123456789abc"
        with self.assertRaisesRegex(DacValidationError, "duplicate stanza"):
            build_candidate(update, existing, [existing, same_stanza])

    def test_update_binds_exact_base_and_semantic_diff(self):
        base = model(); base["version"] = 1; base["modification_date"] = "2026-09-02"; base["search"] = "index=old"
        candidate = build_candidate(model(), base)
        self.assertEqual(candidate["manifest"]["base_model_sha256"], hashlib.sha256((canonical_json(validate_model(base))+"\n").encode()).hexdigest())
        paths = {item["path"] for item in candidate["semantic_diff"]}
        self.assertEqual(paths, {"/modification_date", "/search", "/version"})
        wrong = copy.deepcopy(base); wrong["id"] = "aaaaaaaa-1234-4234-8234-123456789abc"
        with self.assertRaisesRegex(DacValidationError, "retain id"): build_candidate(model(), wrong)


if __name__ == "__main__": unittest.main()
