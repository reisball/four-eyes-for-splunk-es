"""Cross-component tests: Studio token events -> JS model -> Python artifact."""
import copy
import json
import pathlib
import subprocess
import unittest
import xml.etree.ElementTree as ET

from four_eyes_dac import build_candidate, validate_model, DacValidationError
from test_dac import model

ROOT = pathlib.Path(__file__).parents[1]
VIS = ROOT / 'app/four_eyes_for_splunk_es/appserver/static/visualizations'
DASH = ROOT / 'app/four_eyes_for_splunk_es/default/data/ui/views/creator.xml'


def node(program, payload=None):
    script = 'const fs=require("fs"), data=JSON.parse(fs.readFileSync(0,"utf8")); const m=require(%s), i=require(%s);\n' % (json.dumps(str(VIS/'creator_submit_v0103/visualization.js')), json.dumps(str(VIS/'creator_base_loader_studio1_v0103/visualization.js')))
    result = subprocess.run(['node','-e',script+program], input=json.dumps(payload), text=True, capture_output=True, check=True)
    return json.loads(result.stdout)


class CreatorIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.dashboard = json.loads(ET.parse(DASH).findtext('definition'))
        self.defaults = {k.removeprefix('tok_'):v['value'] for k,v in self.dashboard['defaults']['tokens']['default'].items()}

    def create(self, **changes):
        draft = dict(self.defaults)
        draft.update(reason='new detection',name='Detection via visible inputs',description='A new detection',search='index=test | stats count by user',finding_name='Access by $user$',finding_entity='user',finding_entity_type='user',finding_score='0',how_to_implement='Enable logs',known_false_positives='Administrators',data_source='Endpoint.Processes',analytic_story='Credential Access',asset_type='Endpoint',category='Adversary Tactics')
        draft.update(changes)
        return node('const d=m.draftFromRow(data);const a=m.buildDefinition(d,"alice"),b=m.buildDefinition(m.draftFromRow(data),"alice");console.log(JSON.stringify({a,b}));',draft)

    def update(self, base, **changes):
        # The shipped update path: importPayload -> draftFromRow -> buildDefinition.
        return node('''const event=i.importPayload(JSON.stringify(data.base));
            Object.assign(event,{bound_base_request_id:"four-eyes-base",base_candidate_hash:"a".repeat(64),base_eligible:"true",base_status:"active",reason:"review change"},data.changes);
            console.log(JSON.stringify(m.buildDefinition(m.draftFromRow(event),"bob")));''',{'base':base,'changes':changes})

    def test_visible_create_defaults_build_valid_inactive_artifact_and_stable_uuid(self):
        result=self.create();self.assertEqual(result['a']['id'],result['b']['id'])
        candidate=build_candidate(result['a'])
        self.assertEqual(candidate['model']['custom_schedule']['latest_time'],'now')
        self.assertEqual(candidate['model']['finding']['entity']['score'],0)
        self.assertIn('disabled = 1',candidate['conf'])

    def test_generated_uuid_survives_unsubmitted_edits_retry_and_remount(self):
        draft=dict(self.defaults,reason='new detection',name='Detection A',description='Detection A',search='index=a',finding_name='A')
        result=node('''const stored={"dap.creator.create-id":"aaaaaaaa-1234-4234-8234-123456789abc", "dap.creator.create-draft":JSON.stringify({id:"aaaaaaaa-1234-4234-8234-123456789abc"})}; const reads=[],writes=[];
            global.sessionStorage={getItem:k=>{reads.push(k);return stored[k]||null;},setItem:(k,v)=>{writes.push(k);stored[k]=v;}};
            const d=m.draftFromRow(data),a=m.buildDefinition(d,"alice");
            const retryA=m.buildDefinition(m.draftFromRow(data),"alice");
            const next={...data,name:"Detection B",search:"index=b"};
            const b=m.buildDefinition(m.draftFromRow(next),"alice");
            const path=require.resolve(%s);delete require.cache[path];
            const remounted=require(path),retryB=remounted.buildDefinition(remounted.draftFromRow({...next,submit_token:"rotated-carrier-token"}),"alice");
            const explicit=remounted.buildDefinition({...d,detection_id:a.id},"alice");
            console.log(JSON.stringify({a:a.id,retryA:retryA.id,b:b.id,retryB:retryB.id,explicit:explicit.id,reads,writes,stored}));''' % json.dumps(str(VIS/'creator_submit_v0103/visualization.js')),draft)
        self.assertEqual(result['a'],result['retryA'])
        self.assertEqual(result['a'],result['b'])
        self.assertEqual(result['b'],result['retryB'])
        self.assertEqual(result['explicit'],result['a'])
        self.assertNotEqual(result['a'],'aaaaaaaa-1234-4234-8234-123456789abc')
        self.assertEqual(set(result['reads']), {'four_eyes.creator.create-draft'})
        self.assertEqual(set(result['writes']), {'four_eyes.creator.create-draft'})
        self.assertEqual(json.loads(result['stored']['dap.creator.create-draft'])['id'], 'aaaaaaaa-1234-4234-8234-123456789abc')

    def test_maximum_unicode_search_passes_actual_creator_and_python_validation(self):
        prefix='index=test | eval example="'
        search=prefix + '😀' * (262144-len(prefix)-1) + '"'
        self.assertEqual(len(search),262144)
        result=self.create(search=search)['a']
        self.assertEqual(validate_model(result)['search'],search)
        with self.assertRaises(subprocess.CalledProcessError):self.create(search=search+'x')
        with self.assertRaises(DacValidationError):validate_model(dict(result,search=search+'x'))
    def test_creator_text_fields_count_codepoints_like_python(self):
        result=self.create(name='😀'*80,description='😀'*10000,finding_name='😀'*1000,
                           how_to_implement='😀'*20000,known_false_positives='😀'*20000,
                           data_source='😀'*2083,analytic_story='😀'*2083,asset_type='😀'*128,category='😀'*64)['a']
        self.assertEqual(validate_model(result)['name'],'😀'*80)
        self.assertEqual(len(build_candidate(result)['manifest']['stanza']), 99)
        with self.assertRaises(DacValidationError):build_candidate(dict(result,name='😀'*81))
        with self.assertRaises(subprocess.CalledProcessError):self.create(name='😀'*81)

    def test_minimal_editor_form_has_no_content_authoring_requirements(self):
        result=self.create(name='test',finding_name='test',finding_entity='',finding_score='',how_to_implement='',known_false_positives='',data_source='',analytic_story='',asset_type='',category='')['a']
        candidate=build_candidate(result)
        self.assertEqual(candidate['model']['name'],'test')
        self.assertIsNone(candidate['model']['finding']['entity'])
        self.assertEqual(candidate['model']['author'],'alice')
        self.assertEqual(candidate['model']['analytic_story'],[])
        imported=node('console.log(JSON.stringify(i.importPayload(JSON.stringify(data))));',candidate['model'])
        self.assertEqual(imported['finding_entity'],'')

    def test_required_and_optional_fields_are_explicitly_labeled(self):
        for key in ('name','description','finding_name','cron','earliest','latest'):
            self.assertIn('required',self.dashboard['inputs']['input_'+key]['title'])
        for key in ('how_to_implement','known_false_positives','data_source','analytic_story','asset_type','category','finding_entity','finding_score'):
            self.assertIn('optional',self.dashboard['inputs']['input_'+key]['title'])
        self.assertIn('required',self.dashboard['visualizations']['viz_spl_editor']['title'])

    def test_score_is_not_artificially_capped_by_security_content(self):
        result=self.create(finding_score='125.5')['a']
        self.assertEqual(validate_model(result)['finding']['entity']['score'],125.5)

    def test_required_description_and_invalid_schedule_fail_in_browser(self):
        for changes in (dict(description=''),dict(cron='invalid'),dict(schedule_window='bad'),dict(finding_name='')):
            with self.subTest(changes=changes),self.assertRaises(subprocess.CalledProcessError):self.create(**changes)

    def test_optional_metadata_can_be_cleared_in_update(self):
        base=model()
        result=node('const d=Object.assign(m.blankDraft(),i.importPayload(JSON.stringify(data)),{reason:"clear",bound_base_request_id:"base",base_candidate_hash:"a".repeat(64),base_eligible:"true",asset_type:"",analytic_story:""});console.log(JSON.stringify(m.buildDefinition(d,"alice")));',base)
        self.assertEqual(validate_model(result)['asset_type'],'')
        self.assertEqual(result['analytic_story'],[])

    def test_severity_threshold_throttle_change_bound_conf_and_hash(self):
        first=build_candidate(self.create()['a'])
        changed=build_candidate(self.create(severity='Critical',threshold='7',comparator='equal to',throttle='1',throttle_period='5m',throttle_fields='user, dest',schedule_priority='higher')['a'])
        for line in ['action.notable.param.severity = critical','alert_threshold = 7','alert_comparator = equal to','alert.suppress = 1','alert.suppress.period = 5m','alert.suppress.fields = user,dest','schedule_priority = higher']:
            self.assertIn(line,changed['conf'])
        self.assertNotEqual(first['artifact_sha256'],changed['artifact_sha256'])
        for path in ('/execution/threshold','/execution/severity'):
            self.assertIn(path,{x['path'] for x in changed['semantic_diff']})

    def test_canonical_import_event_mapping_roundtrip_for_all_types(self):
        mappings=self.dashboard['visualizations']['viz_base_loader']['eventHandlers'][0]['options']['tokens']
        for kind in ['TTP','Anomaly','Correlation','Hunting','both']:
            with self.subTest(kind=kind):
                base=model('TTP' if kind=='both' else kind)
                if kind=='both':base['intermediate_findings']=model('Anomaly')['intermediate_findings']
                base['status']='experimental'
                payload={'base':base,'defaults':self.defaults,'mappings':mappings}
                result=node('''const event=i.importPayload(JSON.stringify(data.base));Object.assign(event,{bound_base_request_id:"four-eyes-base",base_candidate_hash:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",base_eligible:"true",base_status:"active",import_epoch:"1"});const row={...data.defaults};
                    data.mappings.forEach(x=>{const key=x.key.slice(6);if(!(key in event))throw Error("Missing event "+key);row[x.token.slice(4)]=event[key];});
                    row.reason="review change";console.log(JSON.stringify(m.buildDefinition(m.draftFromRow(row),"alice")));''',payload)
                expected=validate_model(base);expected['version']+=1;expected['modification_date']=result['modification_date']
                self.assertEqual(validate_model(result),expected)
                build_candidate(result,base)

    def optional_entity_base(self, **changes):
        base=dict(model('TTP'),finding={'title':'Synthetic finding','entity':None},intermediate_findings=model('Anomaly')['intermediate_findings'])
        base.update(changes)
        return validate_model(base)

    def test_update_keeps_a_null_finding_entity_beside_intermediate_entities(self):
        base=self.optional_entity_base()
        result=self.update(base)
        self.assertEqual(result['finding'],{'title':'Synthetic finding','entity':None})
        self.assertEqual(result['intermediate_findings'],base['intermediate_findings'])
        self.assertIsNone(validate_model(result)['finding']['entity'])
        build_candidate(result,base)

    def test_update_keeps_a_dedicated_finding_entity_independent_of_the_first_intermediate(self):
        base=validate_model(dict(model('TTP'),intermediate_findings=model('Anomaly')['intermediate_findings']))
        self.assertNotEqual(base['finding']['entity']['score'],base['intermediate_findings']['entities'][0]['score'])
        self.assertEqual(self.update(base)['finding'],base['finding'])

    def test_update_preserves_single_custom_and_empty_base_product_lists(self):
        for products in (['Splunk Enterprise Security'],['Splunk Enterprise Security','Contoso Detection Platform'],[]):
            with self.subTest(product=products):
                base=self.optional_entity_base(product=products)
                result=self.update(base)
                self.assertEqual(result['product'],products)
                self.assertEqual(validate_model(result)['product'],products)
                build_candidate(result,base)

    def test_create_keeps_the_default_product_list(self):
        self.assertEqual(self.create()['a']['product'],['Splunk Enterprise','Splunk Enterprise Security','Splunk Cloud'])

    def test_spl_only_update_changes_nothing_but_version_author_and_date(self):
        base=self.optional_entity_base(product=['Splunk Enterprise Security'])
        result=self.update(base,search='index=main | stats count by user, dest, src')
        self.assertEqual({change['path'] for change in build_candidate(result,base)['semantic_diff']},
                         {'/search','/version','/author','/modification_date'})

    def test_nonempty_partial_entity_and_threat_rows_are_errors(self):
        for changes in [dict(threat_rows='[{"key":"src_ip","value":""}]'),dict(output='intermediate_findings',entity_rows='[{"entity":"user","score":"","type":"user"}]')]:
            with self.subTest(changes=changes),self.assertRaises(subprocess.CalledProcessError):self.create(**changes)

    def test_real_threat_editor_key_value_rows_survive(self):
        candidate=build_candidate(self.create(threat_rows='[{"key":"src_ip","value":"ip_address"}]')['a'])
        self.assertEqual(candidate['model']['threat_objects'],[{'field':'src_ip','type':'ip_address'}])
        self.assertIn('threat_object_field',candidate['conf'])

    def test_unknown_additional_and_unsupported_fields_are_not_silently_discarded(self):
        for changes in [dict(additional_rows='[{"key":"oops","value":"x"}]'),dict(default_owner='bob'),dict(mode='Guided')]:
            with self.subTest(changes=changes),self.assertRaises(subprocess.CalledProcessError):self.create(**changes)

    def test_inactive_selected_version_blocks_submission(self):
        result=node('''const d=Object.assign(m.blankDraft(),i.importPayload(JSON.stringify(data)),{reason:"change",bound_base_request_id:"four-eyes-base",base_candidate_hash:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",base_eligible:"false",base_status:"inactive"});
            console.log(JSON.stringify(m.validateDraft(d)));''',model())
        self.assertIn('currently active ES version',result['errors'][0])

    def test_server_rejects_forged_execution_controls(self):
        valid=self.create()['a']
        for k,v in [('threshold',True),('throttle','true'),('severity','high\n[attack]'),('schedule_priority','unsupported')]:
            altered=copy.deepcopy(valid);altered['execution'][k]=v
            with self.subTest(k=k),self.assertRaises(DacValidationError):validate_model(altered)

    def test_every_native_input_reaches_the_draft_source(self):
        query='\n'.join(source['options']['query'] for source in self.dashboard['dataSources'].values())
        for data in self.dashboard['inputs'].values():
            self.assertIn('$'+data['options']['token']+'|s$',query)

if __name__=='__main__':unittest.main()
