import json
import pathlib
import subprocess
import textwrap
import unittest

ROOT=pathlib.Path(__file__).parents[1]
VIS=ROOT/"app"/"four_eyes_for_splunk_es"/"appserver"/"static"/"visualizations"
SUBMIT=VIS/"creator_submit_v0103"/"visualization.js"; SPL_EDITOR=VIS/"creator_spl_editor_v0103"/"visualization.js"; KV_EDITOR=VIS/"creator_kv_editor_v0103"/"visualization.js"; BASE_LOADER=VIS/"creator_base_loader_studio1_v0103"/"visualization.js"

def run(script):
    return json.loads(subprocess.run(["node","-e",'const m=require(%s);%s' % (json.dumps(str(SUBMIT)),script)],check=True,text=True,capture_output=True,cwd=ROOT).stdout)

def valid_js(extra=""):
    return '''const d=m.blankDraft(); Object.assign(d,{change_type:"create",detection_id:"12345678-1234-4234-8234-123456789abc",reason:"new",name:"Credential Access",description:"Detects access",security_domain:"Threat",search:"index=main | stats count by user, dest",output:"findings",finding_name:"Access by $user$",finding_entity:"user",entity_rows:[{entity:"user",score:"70",type:"user"}],threat_rows:[{entity:"dest",score:"",type:"system"}],mitre_ids:"T1003",additional_rows:[{key:"how_to_implement",value:"Enable source"},{key:"known_false_positives",value:"Admins"},{key:"data_source",value:"[\\"Endpoint.Processes\\"]"},{key:"analytic_story",value:"[\\"Credential Access\\"]"},{key:"asset_type",value:"Endpoint"},{key:"category",value:"Adversary Tactics"}]});%s''' % extra

class CreatorSubmitTests(unittest.TestCase):
    def test_create_builds_public_dac_model_and_exact_output_objects(self):
        result=run(valid_js('console.log(JSON.stringify(m.buildDefinition(d,"alice")));'))
        self.assertEqual(result["author"],"alice"); self.assertEqual(result["version"],1)
        self.assertEqual(result["finding"],{"title":"Access by $user$","entity":{"field":"user","type":"user","score":70}})
        self.assertEqual(result["threat_objects"],[{"field":"dest","type":"system"}])
        self.assertIsNone(result["intermediate_findings"]); self.assertNotIn("disabled",result)
    def test_intermediate_findings_include_every_entity_and_message(self):
        result=run(valid_js('d.output="intermediate_findings";d.finding_name="";d.finding_entity="";d.risk_message="Risk for $user$";d.entity_rows.push({entity:"dest",score:"35",type:"system"});console.log(JSON.stringify(m.buildDefinition(d,"alice")));'))
        self.assertIsNone(result["finding"]); self.assertEqual(result["type"],"TTP")
        self.assertEqual(result["intermediate_findings"]["entities"],[{"field":"user","type":"user","score":70,"message":"Risk for $user$"},{"field":"dest","type":"system","score":35,"message":"Risk for $user$"}])
    def test_update_preserves_imported_canonical_base_semantics(self):
        create=run(valid_js('console.log(JSON.stringify(m.buildDefinition(d,"alice")));'))
        program=valid_js('''const base=m.buildDefinition(d,"alice"); d.change_type="update";d.reason="change";d.search="index=new";d.imported_definition=JSON.stringify(base);d.imported_snapshot=d.imported_definition;d.bound_base_request_id="four-eyes-base";d.base_candidate_hash="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";d.base_eligible="true";d.base_status="active";console.log(JSON.stringify(m.buildDefinition(d,"bob")));''')
        updated=run(program)
        self.assertEqual(updated["id"],create["id"]); self.assertEqual(updated["version"],2); self.assertEqual(updated["creation_date"],create["creation_date"]); self.assertEqual(updated["author"],"bob")
    def test_update_requires_applied_snapshot_and_matching_uuid(self):
        result=run(valid_js('d.change_type="update";console.log(JSON.stringify(m.validateDraft(d)));'))
        self.assertIn("Select a detection",result["errors"][0])
    def test_browser_activation_identity_acl_and_arbitrary_keys_are_blocked(self):
        for key in ("enabled","active","owner","capabilities","eai:acl"):
            result=run(valid_js('d.additional_rows.push({key:%s,value:"true"});console.log(JSON.stringify(m.validateDraft(d)));' % json.dumps(key)))
            self.assertIn("blocked",result["errors"][0],key)
    def test_submit_payload_is_canonical_model_and_never_deploys(self):
        source=SUBMIT.read_text()
        self.assertIn("model: result.definition",source); self.assertIn("base_model:",source)
        self.assertIn("base_request_id:",source); self.assertIn("base_candidate_hash:",source)
        self.assertNotIn("app_name",source); self.assertNotIn("activation",source.lower()); self.assertNotIn("/detection/",source)
    def test_submit_derives_locale_and_requires_server_readback(self):
        result=run('let missing="";try{m.requireReadBack({})}catch(e){missing=e.message};console.log(JSON.stringify({de:m.endpoint("/submit","/de-DE/app/x"),missing}));')
        self.assertTrue(result["de"].startswith("/de-DE/splunkd/"))
        self.assertIn("status unknown",result["missing"])

class LifecycleTests(unittest.TestCase):
    def test_immediate_unmount_remount_restores_pending_spl_and_kv_state(self):
        program=textwrap.dedent('''
          const p=%s,data={},storage={setItem:(k,v)=>data[k]=v,getItem:k=>Object.prototype.hasOwnProperty.call(data,k)?data[k]:null};
          let s=require(p.s);s.persistDraft('index=main\\n| stats count by user',true,storage);delete require.cache[require.resolve(p.s)];s=require(p.s);const sr=s.restoreDraft(storage);
          let k=require(p.k);const rows=[{entity:'user',score:'70',type:'user'}];k.persistDraft('entity',rows,true,storage);delete require.cache[require.resolve(p.k)];k=require(p.k);const kr=k.restoreDraft('entity',storage);
          console.log(JSON.stringify({sr,kr}));
        ''') % json.dumps({"s":str(SPL_EDITOR),"k":str(KV_EDITOR)})
        result=json.loads(subprocess.run(["node","-e",program],check=True,text=True,capture_output=True,cwd=ROOT).stdout)
        self.assertTrue(result["sr"]["pending"]); self.assertIn("stats",result["sr"]["value"])
        self.assertTrue(result["kr"]["pending"]); self.assertEqual(result["kr"]["rows"],[{"entity":"user","score":"70","type":"user"}])
    def test_editor_storage_does_not_read_or_migrate_legacy_drafts(self):
        # These old keys are historical isolation oracles, not runtime aliases.
        program = textwrap.dedent('''          const p=%s, data={
            'dap.creator.0.6.0.spl': JSON.stringify({value:'old search',pending:true}),
            'dap.creator.0.6.0.rows.entity': JSON.stringify({rows:[{entity:'old'}],pending:true})
          }, before=JSON.stringify(data), reads=[], writes=[];
          const storage={getItem:k=>{reads.push(k);return data[k]||null;},setItem:(k,v)=>{writes.push(k);data[k]=v;}};
          const s=require(p.s),k=require(p.k);
          const oldSpl=s.restoreDraft(storage),oldRows=k.restoreDraft('entity',storage);
          const untouched=JSON.stringify(data)===before;
          s.persistDraft('new search',true,storage);
          k.persistDraft('entity',[{entity:'user'}],true,storage);
          console.log(JSON.stringify({oldSpl,oldRows,untouched,reads,writes,spl:s.restoreDraft(storage),rows:k.restoreDraft('entity',storage),data}));
        ''') % json.dumps({'s':str(SPL_EDITOR),'k':str(KV_EDITOR)})
        result=json.loads(subprocess.run(['node','-e',program],check=True,text=True,capture_output=True,cwd=ROOT).stdout)
        self.assertIsNone(result['oldSpl']); self.assertIsNone(result['oldRows'])
        self.assertTrue(result['untouched'])
        self.assertEqual(set(result['reads']), {'four_eyes.creator.0.10.3.spl','four_eyes.creator.0.10.3.rows.entity'})
        self.assertEqual(result['writes'], ['four_eyes.creator.0.10.3.spl','four_eyes.creator.0.10.3.rows.entity'])
        self.assertEqual(result['spl']['value'],'new search')
        self.assertEqual(result['rows']['rows'],[{'entity':'user'}])
        self.assertEqual(json.loads(result['data']['dap.creator.0.6.0.spl'])['value'],'old search')

    def test_editors_have_real_lifecycle_flushes(self):
        for path in (SPL_EDITOR,KV_EDITOR):
            source=path.read_text(); self.assertIn("pagehide",source); self.assertIn("beforeunload",source); self.assertIn('addEventListener("blur"',source); self.assertIn("synchronous survival boundary",source)
    def test_spl_editor_enforces_inline_important_full_width_contract(self):
        program=textwrap.dedent('''
          const m=require(%s),values={},element=name=>({style:{setProperty:(key,value,priority)=>values[name+":"+key]=[value,priority]},setAttribute:(key,value)=>values[name+":"+key]=value});
          global.document={documentElement:element("html"),body:element("body")};
          const root=element("root"),shell=element("shell"),textarea=element("textarea");
          m.fitEditorWidth(root,shell,textarea);
          console.log(JSON.stringify(values));
        ''') % json.dumps(str(SPL_EDITOR))
        values=json.loads(subprocess.run(["node","-e",program],check=True,text=True,capture_output=True,cwd=ROOT).stdout)
        for name in ("html","body","root","shell"):
            self.assertEqual(values[name+":width"],["100%","important"])
            self.assertEqual(values[name+":max-width"],["none","important"])
        self.assertEqual(values["textarea:width"],["100%","important"])
        self.assertEqual(values["textarea:min-width"],["0","important"])
        self.assertEqual(values["textarea:max-width"],["100%","important"])
        self.assertEqual(values["textarea:cols"],"1")

class MarkupTests(unittest.TestCase):
    def test_only_submit_component_calls_submit_endpoint(self):
        for path in (SPL_EDITOR,KV_EDITOR,BASE_LOADER,SUBMIT):
            source=path.read_text(); self.assertIn("DashboardExtensionAPI",source); self.assertIn("aria-",source)
            if path != SUBMIT: self.assertNotIn('endpoint("/submit")',source)
        self.assertIn('actionTransport.send("submit", payload)',SUBMIT.read_text())
    def test_creator_controls_use_english_guidance_and_a_summary_first_preview(self):
        self.assertIn("SPL is transferred to the dashboard",SPL_EDITOR.read_text())
        self.assertIn("Add row",KV_EDITOR.read_text())
        loader=BASE_LOADER.read_text()
        self.assertIn("The active base version is fully loaded",loader)
        self.assertNotIn("Apply base version",loader)
        self.assertNotIn("textarea",loader.lower())
        self.assertNotIn("<button",loader.lower())
        source=SUBMIT.read_text()
        self.assertIn("summary-grid",source)
        self.assertIn("Show technical model",source)
        self.assertIn("Submit inactive ES version",source)
        self.assertIn("creates a review request",source)
        self.assertIn("does not activate a detection",source)
        self.assertIn("A reason for the change is required.",source)
        self.assertNotIn("only affects approval",source)
        self.assertIn("width:100%",SPL_EDITOR.read_text())
        self.assertIn('row.change_type !== "update"',loader)

if __name__=="__main__": unittest.main()
