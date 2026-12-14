import copy
import json
import pathlib
import sys
import subprocess
import unittest


BIN = pathlib.Path(__file__).parents[1] / "app" / "four_eyes_for_splunk_es" / "bin"
sys.path.insert(0, str(BIN))

from four_eyes_logic import PersistenceVerificationError, TransitionError
from four_eyes_search_builder import builder_context, build_update_model, draft_key, save_search_draft, submit_search_draft
from test_dac import model


NOW = lambda: "2026-09-08T12:34:56Z"


def base_record(status="approved", release_status="activated", proposer="alice", key="four-eyes-base"):
    base = dict(model(), version=4, search="index=windows | stats count", author="alice", modification_date="2026-09-01")
    return {
        "_key": key, "app_name": "DA-four_eyes_for_splunk_es", "detection_id": base["id"],
        "detection_name": base["name"], "candidate_model": json.dumps(base),
        "candidate_hash": "a" * 64, "status": status, "release_status": release_status,
        "proposer": proposer, "proposed_at": "2026-09-01T00:00:00Z",
    }


class Repo:
    def __init__(self, records=None):
        self.records = {item["_key"]: copy.deepcopy(item) for item in (records or [])}
        self.drafts = {}
    def get(self, key): return copy.deepcopy(self.records[key])
    def list_requests(self): return [copy.deepcopy(item) for item in self.records.values()]
    def list_collection(self, collection):
        self.assert_collection(collection)
        return [copy.deepcopy(item) for item in self.drafts.values()]
    @staticmethod
    def assert_collection(collection):
        if collection != "four_eyes_search_drafts": raise AssertionError(collection)
    def get_draft_optional(self, key): return copy.deepcopy(self.drafts.get(key))
    def put_draft(self, value): self.drafts[value["_key"]] = copy.deepcopy(value)


class Workflow:
    def __init__(self): self.calls = []
    def submit(self, actor, payload):
        self.calls.append((actor, copy.deepcopy(payload)))
        return {"_key": "four-eyes-update"}, True


class SearchBuilderTests(unittest.TestCase):
    def test_draft_key_is_stable_per_casefolded_actor_and_base(self):
        self.assertEqual(draft_key("Alice", "four-eyes-base"), draft_key(" alice ", "four-eyes-base"))
        self.assertNotEqual(draft_key("bob", "four-eyes-base"), draft_key("alice", "four-eyes-base"))

    def test_save_is_owner_bound_and_records_catalog_choices(self):
        base = base_record(); repo = Repo([base])
        draft, _record, _model = save_search_draft(repo, "alice", {
            "base_request_id": "four-eyes-base", "base_candidate_hash": "a" * 64,
            "search": "index=windows | `four_eyes_authentication_filter`",
            "reason": "Auth-Suche eingrenzen", "selected_macros": ["four_eyes_authentication_filter"],
            "selected_lookups": ["identity_lookup_expanded"],
        }, now=NOW)
        self.assertEqual(draft["owner"], "alice")
        self.assertEqual(json.loads(draft["selected_macros"]), ["four_eyes_authentication_filter"])
        self.assertEqual(repo.drafts[draft["_key"]]["search"], draft["search"])

    def test_save_requires_authoritative_readback(self):
        class MissingReadBackRepo(Repo):
            def get_draft_optional(self, key): return None
        with self.assertRaisesRegex(PersistenceVerificationError, "outcome unknown"):
            save_search_draft(MissingReadBackRepo([base_record()]), "alice", {
                "base_request_id":"four-eyes-base", "search":"index=windows", "operation_id":"op-12345678",
            }, now=NOW)

    def test_stale_hash_foreign_inactive_and_unsafe_catalog_fail_closed(self):
        repo = Repo([base_record(status="pending", release_status="staged_inactive", proposer="alice")])
        common = {"base_request_id":"four-eyes-base", "search":"index=windows"}
        with self.assertRaisesRegex(TransitionError, "original submitter"):
            save_search_draft(repo, "bob", common, now=NOW)
        with self.assertRaisesRegex(TransitionError, "changed"):
            save_search_draft(repo, "alice", dict(common, base_candidate_hash="b" * 64), now=NOW)
        with self.assertRaisesRegex(TransitionError, "catalog entry"):
            save_search_draft(repo, "alice", dict(common, selected_macros=["bad macro()`"]), now=NOW)

    def test_submit_changes_only_search_version_author_and_modification_date(self):
        base = base_record(); repo = Repo([base]); workflow = Workflow()
        draft, record, created = submit_search_draft(repo, workflow, "bob", {
            "base_request_id":"four-eyes-base", "base_candidate_hash":"a" * 64,
            "search":"index=windows | `four_eyes_authentication_filter`", "reason":"Neue Eingrenzung",
        }, now=NOW)
        actor, payload = workflow.calls[0]
        old = json.loads(base["candidate_model"]); new = payload["model"]
        changed = {key for key in new if new.get(key) != old.get(key)}
        self.assertEqual(changed, {"search", "version", "author", "modification_date"})
        self.assertEqual((actor, payload["change_type"], new["version"]), ("bob", "update", 5))
        self.assertTrue(created); self.assertEqual(record["_key"], "four-eyes-update")
        self.assertEqual(draft["last_request_id"], "four-eyes-update")

    def test_submit_requires_activated_base(self):
        repo = Repo([base_record(status="pending", release_status="staged_inactive")])
        with self.assertRaisesRegex(TransitionError, "activated Four Eyes version"):
            submit_search_draft(repo, Workflow(), "alice", {"base_request_id":"four-eyes-base", "search":"index=windows"}, now=NOW)

    def test_context_prefers_activated_base_and_filters_foreign_pending_and_drafts(self):
        active = base_record()
        own = base_record(status="rejected", release_status="staged_inactive", key="four-eyes-own", proposer="alice")
        own["proposed_at"] = "2026-09-08T00:00:00Z"
        foreign = base_record(status="pending", release_status="staged_inactive", key="four-eyes-foreign", proposer="mallory")
        foreign["detection_id"] = "bbbbbbbb-1234-4234-8234-123456789abc"
        foreign_model = json.loads(foreign["candidate_model"]); foreign_model["id"] = foreign["detection_id"]
        foreign["candidate_model"] = json.dumps(foreign_model)
        repo = Repo([active, own, foreign]); repo.drafts["mine"]={"_key":"mine","owner":"ALICE"};repo.drafts["other"]={"_key":"other","owner":"mallory"}
        context = builder_context(repo, "alice")
        self.assertEqual([row["base_request_id"] for row in context["detections"]], ["four-eyes-base"])
        self.assertEqual(context["detections"][0]["eligible_for_submit"], "true")
        self.assertEqual([row["base_request_id"] for row in context["versions"]], ["four-eyes-base", "four-eyes-own"])
        self.assertEqual(context["versions"][0]["candidate_model"], active["candidate_model"])
        self.assertEqual([row["_key"] for row in context["drafts"]], ["mine"])

    def test_context_uses_live_active_verification_and_marks_history_fail_closed(self):
        active = base_record(key="four-eyes-active")
        historical = base_record(key="four-eyes-history")
        historical_model = json.loads(historical["candidate_model"])
        historical_model["version"] = 3
        historical["candidate_model"] = json.dumps(historical_model)
        context = builder_context(
            Repo([historical, active]),
            "bob",
            active_verifier=lambda record, _model: record["_key"] == "four-eyes-active",
        )
        self.assertEqual(context["detections"][0]["base_request_id"], "four-eyes-active")
        by_id = {row["base_request_id"]: row for row in context["versions"]}
        self.assertEqual(by_id["four-eyes-active"]["version_state"], "active")
        self.assertEqual(by_id["four-eyes-active"]["eligible_for_submit"], "true")
        self.assertEqual(by_id["four-eyes-history"]["version_state"], "historical")
        self.assertEqual(by_id["four-eyes-history"]["eligible_for_submit"], "false")

    def test_visualization_starts_empty_but_supports_user_selected_macro_and_lookup_spl(self):
        source = pathlib.Path(__file__).parents[1] / "app/four_eyes_for_splunk_es/appserver/static/visualizations/search_builder_v0103/visualization.js"
        script = "const m=require(%s);console.log(JSON.stringify({example:m.WINDOWS_EXAMPLE,macro:m.macroFragment('four_eyes_authentication_filter'),lookup:m.lookupFragment('identity_lookup_expanded','identity','user','identity_tag priority watchlist bunit')}));" % json.dumps(str(source))
        result=json.loads(subprocess.run(["node","-e",script],check=True,text=True,capture_output=True).stdout)
        self.assertEqual(result["example"], "")
        self.assertIn('Clear search', source.read_text())
        self.assertEqual(result["macro"],"| `four_eyes_authentication_filter`")
        self.assertEqual(result["lookup"],"| lookup identity_lookup_expanded identity AS user OUTPUT identity_tag priority watchlist bunit")

    def test_visualization_derives_locale_and_requires_write_readback(self):
        source = pathlib.Path(__file__).parents[1] / "app/four_eyes_for_splunk_es/appserver/static/visualizations/search_builder_v0103/visualization.js"
        script = "const m=require(%s);let missing='';try{m.requireReadBack({},'Draft')}catch(e){missing=e.message};console.log(JSON.stringify({de:m.endpoint('/draft/save','/de-DE/app/x'),en:m.endpoint('/submit','/en-US/app/x'),missing}));" % json.dumps(str(source))
        result=json.loads(subprocess.run(["node","-e",script],check=True,text=True,capture_output=True).stdout)
        self.assertTrue(result["de"].startswith("/de-DE/splunkd/"));self.assertTrue(result["en"].startswith("/en-US/splunkd/"))
        self.assertIn("status unknown",result["missing"])

    def test_visualization_requires_queue_visibility_and_labels_duplicate_submission(self):
        source = pathlib.Path(__file__).parents[1] / "app/four_eyes_for_splunk_es/appserver/static/visualizations/search_builder_v0103/visualization.js"
        script = "const m=require(%s);let missing='';try{m.requireReadBack({verification:{read_back:true}},'Review request')}catch(e){missing=e.message};const duplicate=m.requestMessage({created:false,request:{_key:'four-eyes-existing',status:'approved',release_status:'activated'}},'x');console.log(JSON.stringify({missing,duplicate}));" % json.dumps(str(source))
        result=json.loads(subprocess.run(["node","-e",script],check=True,text=True,capture_output=True).stdout)
        self.assertIn("approval queue",result["missing"])
        self.assertIn("No new review request",result["duplicate"])
        self.assertIn("four-eyes-existing",result["duplicate"])

    def test_creator_and_workshop_use_the_same_shared_spl_editor(self):
        root=pathlib.Path(__file__).parents[1]
        shared=(root/"scripts/spl_editor.js").read_text().strip()
        for name in ("search_builder_v0103","creator_spl_editor_v0103"):
            source=(root/"app/four_eyes_for_splunk_es/appserver/static/visualizations"/name/"visualization.js").read_text()
            self.assertIn(shared,source)

    def test_line_diff_preserves_insertions_deletions_and_untrusted_text(self):
        source = pathlib.Path(__file__).parents[1] / "app/four_eyes_for_splunk_es/appserver/static/visualizations/search_builder_v0103/visualization.js"
        script = "const m=require(%s);console.log(JSON.stringify([m.lineDiff('a\\nb','a\\nx\\nb'),m.lineDiff('a\\nx\\nb','a\\nb'),m.lineDiff('<img onerror=x>','<script>')]));" % json.dumps(str(source))
        rows=json.loads(subprocess.run(["node","-e",script],check=True,text=True,capture_output=True).stdout)
        self.assertEqual(rows[0][1],{"kind":"changed","before":None,"after":"x"})
        self.assertEqual(rows[1][1],{"kind":"changed","before":"x","after":None})
        self.assertEqual(rows[2][0]["before"],"<img onerror=x>")

    def test_visualization_enforces_inline_important_full_width_editor_contract(self):
        source = pathlib.Path(__file__).parents[1] / "app/four_eyes_for_splunk_es/appserver/static/visualizations/search_builder_v0103/visualization.js"
        program = "const m=require(%s),v={},e=n=>({style:{setProperty:(k,x,p)=>v[n+':'+k]=[x,p]},setAttribute:(k,x)=>v[n+':'+k]=x});global.document={documentElement:e('html'),body:e('body')};const r=e('root'),s=e('shell'),t=e('textarea');m.fitEditorWidth(r,s,t);console.log(JSON.stringify(v));" % json.dumps(str(source))
        values=json.loads(subprocess.run(["node","-e",program],check=True,text=True,capture_output=True).stdout)
        self.assertEqual(values["root:width"],["100%","important"])
        self.assertEqual(values["shell:max-width"],["none","important"])
        self.assertEqual(values["textarea:width"],["100%","important"])
        self.assertEqual(values["textarea:min-width"],["0","important"])
        self.assertEqual(values["textarea:max-width"],["100%","important"])
        self.assertEqual(values["textarea:cols"],"1")


if __name__ == "__main__": unittest.main()
