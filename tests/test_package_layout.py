import configparser
import gzip
import hashlib
import io
import pathlib
import subprocess
import tarfile
import tempfile
import unittest

ROOT=pathlib.Path(__file__).parents[1]; APP=ROOT/"app"/"four_eyes_for_splunk_es"
# Content digest of the unmodified vendored splunklib 2.1.1 tree; see docs/PROVENANCE.md.
VENDORED_SPLUNKLIB_SHA256="48a9d1b298f939afa5baa47d81d3df19b9d77fd9b6f34e5f1a8bbf815c75905f"

class PackageLayoutTests(unittest.TestCase):
    def test_required_dac_runtime_files_exist_and_obsolete_es_files_do_not(self):
        required=["bin/four_eyes_dac.py","bin/four_eyes_es_delivery.py","bin/four_eyes_workflow.py","bin/four_eyes_runtime.py","bin/four_eyes_release_gate.py","bin/four_eyes_carrier.py","bin/four_eyes_builder.py","bin/four_eyes_search_builder.py","bin/four_eyes_claims.py","bin/four_eyes_rbac.py","bin/four_eyes_observability.py","default/authorize.conf","default/restmap.conf","default/transforms.conf","default/macros.conf","default/data/ui/views/system_status.xml"]
        self.assertEqual([x for x in required if not (APP/x).is_file()],[])
        obsolete=["bin/dap_es.py","bin/dap_sync.py","bin/dap_gate.py","default/detection_approval.conf","default/server.conf","appserver/static/visualizations/operator_controls/visualization.js"]
        self.assertEqual([x for x in obsolete if (APP/x).exists()],[])
    def test_every_conf_is_strictly_parseable_and_matches_runtime_inventory(self):
        for path in (APP/"default").glob("*.conf"):
            parser=configparser.RawConfigParser(strict=True); parser.optionxform=str
            with path.open(encoding="utf-8") as handle: parser.read_file(handle)
        commands=configparser.RawConfigParser(strict=True);commands.read(APP/"default/commands.conf")
        self.assertEqual(set(commands.sections()),{"foureyesnonce","foureyescarrier","foureyesbuilder","foureyesaction"})
        for command in commands.sections():
            self.assertEqual(commands[command]["python.version"],"python3")
            self.assertEqual(commands[command]["python.required"],"3.13")
        self.assertEqual((APP/"default/savedsearches.conf").read_text(),"# No scheduled searches: Four Eyes stages versioned ES detections through its authenticated backend.\n")
    def test_release_version_is_consistent_across_app_runtime_and_builder(self):
        parser=configparser.RawConfigParser(strict=True);parser.read(APP/"default/app.conf")
        version=parser["id"]["version"]
        self.assertEqual(version,"0.10.3")
        self.assertEqual(parser["package"]["id"],"four_eyes_for_splunk_es")
        self.assertEqual(parser["id"]["name"],"four_eyes_for_splunk_es")
        self.assertEqual(parser["ui"]["label"],"Four Eyes for Splunk ES")
        self.assertIn('VERSION = "%s"'%version,(APP/"bin/four_eyes_rest.py").read_text())
        self.assertIn('APP_VERSION = "%s"'%version,(APP/"bin/four_eyes_runtime.py").read_text())
        self.assertIn('four_eyes_for_splunk_es-%s.spl'%version,(ROOT/"scripts/build_spl.py").read_text())
    def test_api_first_es_delivery_contract_replaces_legacy_sync(self):
        text="\n".join(p.read_text(errors="ignore") for root in (APP,ROOT/"docs",ROOT/"README.md") for p in ([root] if root.is_file() else root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts and p.suffix not in {".pyc", ".pyo"})
        for required in ("/detection/versioned","/detection/activation","SA-ContentVersioning","SA-Detections"):
            self.assertIn(required,text,required)
        for forbidden in ("can_sync","sync_token","dapsync"):
            self.assertNotIn(forbidden,text,forbidden)
        self.assertNotIn("dap_candidate_", (APP/"bin/four_eyes_dac.py").read_text())
    def test_deterministic_builder_rejects_caches_and_preserves_source_package_parity(self):
        builder=ROOT/"scripts/build_spl.py"
        with tempfile.TemporaryDirectory() as directory:
            first=pathlib.Path(directory)/"one.spl"; second=pathlib.Path(directory)/"two.spl"
            command=["python3",str(builder),"--output"]
            subprocess.run(command+[str(first)],check=True,cwd=ROOT,text=True,capture_output=True)
            subprocess.run(command+[str(second)],check=True,cwd=ROOT,text=True,capture_output=True)
            self.assertEqual(first.read_bytes(),second.read_bytes())
            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(first.read_bytes())),mode="r:") as archive:
                packaged=sorted(member.name.removeprefix("four_eyes_for_splunk_es/") for member in archive.getmembers() if member.isfile())
        source=sorted(path.relative_to(APP).as_posix() for path in APP.rglob("*") if path.is_file())
        self.assertEqual(packaged,source)
        self.assertIn("lib/splunklib/searchcommands/search_command.py",packaged)
        cache=APP/"bin/__pycache__/forbidden.pyc";cache.parent.mkdir(exist_ok=True);cache.write_bytes(b"cache")
        try:
            result=subprocess.run(["python3",str(builder),"--output",str(ROOT/"dist/ignored.spl")],cwd=ROOT,text=True,capture_output=True)
            self.assertNotEqual(result.returncode,0);self.assertIn("not packageable",result.stderr)
        finally:
            cache.unlink();cache.parent.rmdir()

    def test_vendored_splunk_sdk_is_isolated_in_lib_and_declares_its_origin(self):
        # Protocol v2 needs splunklib and the platform does not ship it; bin/ stays first-party.
        self.assertEqual(sorted(p.name for p in (APP/"lib").iterdir()),["LICENSE-splunk-sdk-python.txt","splunklib"])
        self.assertIn("Apache License",(APP/"lib/LICENSE-splunk-sdk-python.txt").read_text())
        self.assertIn("__version_info__ = (2, 1, 1)",(APP/"lib/splunklib/__init__.py").read_text())
        self.assertEqual([p.name for p in (APP/"bin").iterdir() if not p.name.startswith("four_eyes_")],[])
        self.assertEqual({path.relative_to(APP/"lib").parts[0] for path in (APP/"lib").rglob("*.py")},{"splunklib"})
        digest=hashlib.sha256()
        for path in sorted((APP/"lib/splunklib").rglob("*")):
            if path.is_file():
                digest.update(path.relative_to(APP).as_posix().encode());digest.update(b"\0");digest.update(path.read_bytes())
        self.assertEqual(digest.hexdigest(),VENDORED_SPLUNKLIB_SHA256)
        self.assertIn(VENDORED_SPLUNKLIB_SHA256,(ROOT/"docs/PROVENANCE.md").read_text())

    def test_content_app_bootstrap_is_minimal_and_deterministic(self):
        builder=ROOT/"scripts/build_content_app_bootstrap.py"
        with tempfile.TemporaryDirectory() as directory:
            first=pathlib.Path(directory)/"one.spl";second=pathlib.Path(directory)/"two.spl"
            command=["python3",str(builder),"--output"]
            subprocess.run(command+[str(first)],check=True,cwd=ROOT,text=True,capture_output=True)
            subprocess.run(command+[str(second)],check=True,cwd=ROOT,text=True,capture_output=True)
            self.assertEqual(first.read_bytes(),second.read_bytes())
            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(first.read_bytes())),mode="r:") as archive:
                names=sorted(member.name for member in archive.getmembers() if member.isfile())
                app_conf=archive.extractfile("DA-four_eyes_for_splunk_es/default/app.conf").read().decode()
                saved=archive.extractfile("DA-four_eyes_for_splunk_es/default/savedsearches.conf").read().decode()
                metadata=archive.extractfile("DA-four_eyes_for_splunk_es/metadata/default.meta").read().decode()
        self.assertEqual(names,[
            "DA-four_eyes_for_splunk_es/default/app.conf",
            "DA-four_eyes_for_splunk_es/default/data/ui/nav/default.xml",
            "DA-four_eyes_for_splunk_es/default/savedsearches.conf",
            "DA-four_eyes_for_splunk_es/metadata/default.meta",
        ])
        self.assertIn("name = DA-four_eyes_for_splunk_es",app_conf)
        self.assertIn("version = 0.10.3",app_conf)
        self.assertIn("editor API",saved)
        self.assertIn("[savedsearches]\nexport = system",metadata)

    def test_controller_authorizes_session_then_uses_system_auth_only_for_private_kv(self):
        handler=(APP/"bin/four_eyes_rest.py").read_text()
        self.assertIn("permission_context(capabilities)",handler); self.assertIn("SplunkKVRepository(system_token)",handler); self.assertIn("build_release_gate(repository)",handler)
        self.assertIn("build_es_delivery(system_token)",handler); self.assertNotIn("edit_correlationsearches",handler)
    def test_carrier_issues_submit_and_builder_tokens_independently_and_reports_release_gate(self):
        source=(APP/"bin/four_eyes_rest.py").read_text()
        self.assertIn('if context["can_submit"]:',source); self.assertIn('"release_gate_enabled"',source); self.assertIn('"can_manage_release_gate"',source)
        self.assertIn('"builder_submit_token"',source);self.assertIn('"draft_token"',source)
        self.assertNotIn("eligible_apps",source)
        for command in ("four_eyes_carrier.py","four_eyes_builder.py","four_eyes_nonce.py"):
            projection=(APP/"bin"/command).read_text()
            self.assertIn("raiseAllErrors=False",projection)
    def test_rbac_roles_keep_least_privilege_and_protocol_kv_private(self):
        parser=configparser.RawConfigParser(strict=True);parser.optionxform=str;parser.read(APP/"default/authorize.conf")
        for capability in ("four_eyes_view","four_eyes_submit","four_eyes_decide","four_eyes_operate"): self.assertIn("capability::"+capability,parser)
        self.assertEqual(parser["role_four_eyes_creator"]["importRoles"],"four_eyes_viewer");self.assertEqual(parser["role_four_eyes_reviewer"]["importRoles"],"four_eyes_viewer")
        self.assertNotIn("edit_correlationsearches",(APP/"default/authorize.conf").read_text())
        metadata=(APP/"metadata/default.meta").read_text()
        for collection in ("four_eyes_requests","four_eyes_events"): self.assertIn("[collections/%s]"%collection,metadata)
        for collection in ("four_eyes_nonces","four_eyes_claims","four_eyes_control","four_eyes_search_drafts"):
            stanza=metadata.split("[collections/%s]"%collection,1)[1].split("\n\n",1)[0]
            self.assertIn("splunk-system-role",stanza)
            self.assertIn("write : [ splunk-system-role, admin, sc_admin ]",stanza)
        transforms=(APP/"default/transforms.conf").read_text()
        self.assertIn("[four_eyes_search_drafts]",transforms)
        for lookup in ("four_eyes_requests","four_eyes_events","four_eyes_nonces","four_eyes_claims","four_eyes_control","four_eyes_search_drafts"):
            self.assertIn("[transforms-lookup/%s]"%lookup,metadata)
    def test_views_and_custom_visualizations_are_split_by_role(self):
        metadata=(APP/"metadata/default.meta").read_text()
        demo=metadata.split("[views/overview]",1)[1].split("\n\n",1)[0];creator=metadata.split("[views/creator]",1)[1].split("\n\n",1)[0];builder=metadata.split("[views/spl_workshop]",1)[1].split("\n\n",1)[0];operator=metadata.split("[views/system_status]",1)[1].split("\n\n",1)[0]
        for role in ("four_eyes_viewer","four_eyes_creator","four_eyes_reviewer","four_eyes_operator","admin","sc_admin"): self.assertIn(role,demo)
        self.assertIn("four_eyes_creator",creator);self.assertNotIn("four_eyes_operator",creator);self.assertIn("four_eyes_operator",operator);self.assertNotIn("four_eyes_creator",operator)
        self.assertIn("four_eyes_creator",builder);self.assertNotIn("four_eyes_operator",builder)
        self.assertNotIn("operator_controls",metadata);self.assertNotIn("creator_controls",metadata)
    def test_builder_macros_are_non_eval_search_fragments(self):
        parser=configparser.RawConfigParser(strict=True);parser.optionxform=str;parser.read(APP/"default/macros.conf")
        self.assertEqual(set(parser.sections()),{"four_eyes_authentication_filter","four_eyes_admin_accounts_filter"})
        self.assertEqual(parser["four_eyes_authentication_filter"]["iseval"],"0")
        self.assertIn("tag=authentication",parser["four_eyes_authentication_filter"]["definition"])
        self.assertIn("identity_tag",parser["four_eyes_admin_accounts_filter"]["definition"])
        self.assertIn("admin_privileges",parser["four_eyes_admin_accounts_filter"]["definition"])
        visualizations=configparser.RawConfigParser(strict=True);visualizations.read(APP/"default/visualizations.conf")
        self.assertIn("search_builder_v0103",visualizations.sections())
    def test_claims_and_nonce_are_persistent_and_json_transport_is_ascii_safe(self):
        workflow=(APP/"bin/four_eyes_workflow.py").read_text();runtime=(APP/"bin/four_eyes_runtime.py").read_text();action=(APP/"bin/four_eyes_action_rest.py").read_text()
        self.assertIn("create_claim_once",workflow);self.assertNotIn("threading.RLock",action)
        self.assertIn("json.dumps(record, ensure_ascii=True)",runtime);self.assertIn("json.dumps(payload, ensure_ascii=True)",runtime)
    def test_approval_activates_only_through_bound_delivery_after_final_gate_check(self):
        workflow=(APP/"bin/four_eyes_workflow.py").read_text(); tail=workflow.split('self._require_gate("activate", approved_gate)',1)[1].split('def decide',1)[0]
        self.assertIn("self._require_delivery().activate(current, candidate)",tail)
        self.assertIn('"release_status": "activated"',tail)
        self.assertNotIn("splunk_rest",tail)

if __name__=="__main__": unittest.main()
