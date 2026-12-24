"""Real handler/nonce/workflow chain with only Splunk transport replaced."""
import copy
import json
import sys
import types
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
from pathlib import Path

for name in ['splunk','splunk.rest','splunk.Intersplunk','splunk.persistconn','splunk.persistconn.application']:
    sys.modules.setdefault(name,types.ModuleType(name))
sys.modules['splunk.persistconn.application'].PersistentServerConnectionApplication=object
sys.modules['splunk'].rest=sys.modules['splunk.rest']
sys.modules['splunk'].Intersplunk=sys.modules['splunk.Intersplunk']
import four_eyes_rest as rest
import four_eyes_action_rest as action
import four_eyes_carrier
import four_eyes_nonce
from four_eyes_workflow import DetectionWorkflow
from four_eyes_logic import TransitionError
from test_workflow import FakeDelivery, FakeRepository
from test_dac import model

class Repository(FakeRepository):
    def __init__(self):super().__init__();self.nonces={};self.drafts={};self.pruned=[];self.hide_request_readback=False;self.hide_request_queue=False
    def ensure_collections(self):return {'ok':True,'ready':[],'created':[]}
    def prune_nonces(self,cutoff):
        self.pruned.append(cutoff)
        for key,value in list(self.nonces.items()):
            if 'expires_at' in value and value['expires_at']<cutoff:del self.nonces[key]
    def put_nonce(self,value):self.nonces[value['_key']]=copy.deepcopy(value)
    def update_nonce(self,value):self.nonces[value['_key']]=copy.deepcopy(value)
    def get(self,key,collection=None):
        if collection:return copy.deepcopy(self.nonces[key])
        if self.hide_request_readback:raise KeyError(key)
        return super().get(key)
    def get_draft_optional(self,key):return copy.deepcopy(self.drafts.get(key))
    def put_draft(self,value):self.drafts[value['_key']]=copy.deepcopy(value)
    def list_requests(self,key=None):return [] if self.hide_request_queue else super().list_requests(key)
    def list_collection(self,collection,query=None):
        if collection!='four_eyes_search_drafts':raise AssertionError(collection)
        return [copy.deepcopy(value) for value in self.drafts.values()]

class Gate:
    enabled=False
    def status(self):return {'enabled':self.enabled,'reason':'enabled' if self.enabled else 'not_enabled','fingerprint':'test-contract'}
    def require(self,operation,expected=''):
        if not self.enabled:raise TransitionError('closed')
        if expected and expected!='test-contract':raise TransitionError('changed')
        return 'test-contract'

class ControllerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.repo=Repository();self.gate=Gate();self.delivery=None;self.w=DetectionWorkflow(self.repo,mutation_guard=self.gate.require)
        self.record=self.w.submit('alice',{'change_type':'create','model':dict(model(),version=1),'reason':'review'})[0]
        self.handler=rest.FourEyesRestHandler(None,None)
        self.actor='bob'
    def issue(self):
        return self.handler._issue_decision_token(self.repo,self.w,self.gate,self.actor,{'request_id':self.record['_key'],'candidate_hash':self.record['candidate_hash']})['payload']
    def decide(self,token,decision):
        payload={'decision_token':token,'request_id':self.record['_key'],'candidate_hash':self.record['candidate_hash'],'action':decision,'comment':'reviewed'}
        with patch.object(action,'SplunkKVRepository',return_value=self.repo),patch.object(action,'build_release_gate',return_value=self.gate),patch.object(action,'build_es_delivery',return_value=self.delivery):
            return action.FourEyesActionRestHandler(None,None)._run('test-system', 'decide',payload,self.actor)
    def test_runtime_identity_probe_never_constructs_repository(self):
        context={'actor':'alice','can_view':True,'can_submit':True,'can_decide':False,'can_operate':False,'can_administer_gate':False}
        request={'method':'GET','path_info':'/','session':{'user':'alice','authtoken':'test-user'}}
        with patch.object(rest.FourEyesRestHandler,'_current_context',return_value=context),patch.object(rest,'SplunkKVRepository',side_effect=AssertionError('runtime probe touched KV')):
            result=self.handler.handle(json.dumps(request))
        self.assertEqual(result['status'],200)
        self.assertEqual(result['payload']['content_app_id'],'DA-four_eyes_for_splunk_es')
        self.assertEqual(result['payload']['content_app_version'],'0.10.3')
        self.assertEqual(set(result['payload']['collections']),set(rest.REQUIRED_COLLECTIONS))

    def test_action_handler_requires_authenticated_splunk_session(self):
        request={'method':'POST','path_info':'/decide','system_authtoken':'test-system','payload':{}}
        result=action.FourEyesActionRestHandler(None,None).handle(json.dumps(request))
        self.assertEqual(result['status'],401)
    def test_controller_projects_kv_preflight_failure_as_service_unavailable(self):
        request={'method':'POST','path_info':'/carrier','system_authtoken':'test-system','session':{'user':'alice','authtoken':'test-user'},'payload':{}}
        broken=types.SimpleNamespace(ensure_collections=lambda: (_ for _ in ()).throw(rest.KVStorePreflightError('four_eyes_nonces','nicht verfügbar',404)))
        context={'actor':'alice','can_view':True,'can_submit':True,'can_decide':False,'can_operate':False,'can_administer_gate':False}
        with patch.object(rest.FourEyesRestHandler,'_current_context',return_value=context),patch.object(rest,'SplunkKVRepository',return_value=broken):
            result=self.handler.handle(json.dumps(request))
        self.assertEqual(result['status'],503)
        self.assertEqual(result['payload']['error_code'],'kv_store_preflight_failed')
        self.assertEqual(result['payload']['collection'],'four_eyes_nonces')
    def test_action_token_is_bound_to_authenticated_splunk_identity(self):
        issued=self.issue()
        payload={'decision_token':issued['decision_token'],'request_id':self.record['_key'],'candidate_hash':self.record['candidate_hash'],'action':'reject','comment':'reviewed'}
        request={'method':'POST','path_info':'/decide','system_authtoken':'test-system','session':{'user':'mallory','authtoken':'test-user'},'payload':payload}
        with patch.object(action,'SplunkKVRepository',return_value=self.repo):
            result=action.FourEyesActionRestHandler(None,None).handle(json.dumps(request))
        self.assertEqual(result['status'],403)
        self.assertEqual(self.repo.records[self.record['_key']]['status'],'pending')
    def test_closed_gate_issues_reject_token_and_rejection_succeeds(self):
        issued=self.issue();self.assertTrue(issued['can_reject']);self.assertFalse(issued['can_approve']);self.assertTrue(issued['decision_token'])
        result=self.decide(issued['decision_token'],'reject')
        self.assertEqual(result['payload']['request']['status'],'rejected')
        self.assertEqual(self.decide(issued['decision_token'],'reject')['status'],409)
    def test_reject_only_token_cannot_approve_after_gate_opens(self):
        issued=self.issue();self.gate.enabled=True
        self.assertEqual(self.decide(issued['decision_token'],'approve')['status'],409)
        self.assertEqual(self.repo.records[self.record['_key']]['status'],'pending')
    def test_open_gate_token_allows_foreign_approval(self):
        self.gate.enabled=True;issued=self.issue();self.assertTrue(issued['can_approve'])
        self.assertEqual(self.decide(issued['decision_token'],'approve')['payload']['request']['release_status'],'ready')
    def test_self_review_has_no_decision_token(self):
        self.actor='ALICE';issued=self.issue();self.assertFalse(issued['can_decide']);self.assertFalse(issued['decision_token'])
    def test_carrier_and_studio_projection_preserve_action_availability(self):
        response=self.issue();results=[copy.deepcopy(self.record)];output=[]
        with patch.object(four_eyes_nonce.intersplunk,'getOrganizedResults',return_value=(results,None,{'sessionKey':'test-session'}),create=True),patch.object(four_eyes_nonce.intersplunk,'outputResults',side_effect=lambda x:output.extend(x),create=True),patch.object(four_eyes_nonce.splunk_rest,'simpleRequest',return_value=({},json.dumps(response)),create=True):four_eyes_nonce.main()
        self.assertEqual((output[0]['can_approve'],output[0]['can_reject']),('false','true'))
        self.assertEqual((output[0]['release_gate_enabled'],output[0]['gate_reason']),('false','not_enabled'))
        path=Path(__file__).parents[1]/'app/four_eyes_for_splunk_es/default/data/ui/views/approval_queue.xml'
        d=json.loads(ET.parse(path).findtext('definition'));projection=d['dataSources']['ds_selected']['options']['query'].rsplit('| table',1)[1].split()
        for key in ['can_approve','can_reject','decision_token','release_gate_enabled','gate_reason']:self.assertIn(key,projection)
    def test_submit_author_is_bound_to_authenticated_identity(self):
        forged=dict(model(),version=1,author='forged',id='aaaaaaaa-1234-4234-8234-123456789abc',name='Another')
        record=self.w.submit('bob',{'model':forged,'reason':'new','change_type':'create'})[0]
        self.assertEqual(json.loads(record['candidate_model'])['author'],'bob')

    def test_carrier_issues_distinct_one_time_tokens_for_creator_and_builder(self):
        context={'actor':'alice','can_submit':True,'can_operate':False}
        response=self.handler._issue_carrier_tokens(self.repo,self.gate,context)['payload']
        values=[response['submit_token'],response['builder_submit_token'],response['draft_token']]
        self.assertEqual(len(set(values)),3)
        import hashlib
        operations={self.repo.nonces[hashlib.sha256(value.encode()).hexdigest()]['operation'] for value in values}
        self.assertEqual(operations,{'submit','builder_submit','draft'})

    def test_search_command_projects_structured_kv_health_error(self):
        output=[]
        response={'ok':False,'error':'KV-Store-Collection four_eyes_nonces ist nicht verfügbar.','error_code':'kv_store_preflight_failed','collection':'four_eyes_nonces'}
        with patch.object(four_eyes_carrier.intersplunk,'getOrganizedResults',return_value=([],None,{'sessionKey':'test-session'}),create=True),patch.object(four_eyes_carrier.intersplunk,'outputResults',side_effect=lambda rows:output.extend(rows),create=True),patch.object(four_eyes_carrier.splunk_rest,'simpleRequest',return_value=({},json.dumps(response)),create=True) as request:
            four_eyes_carrier.main()
        self.assertEqual(output[0]['workflow_error'],response['error'])
        self.assertFalse(request.call_args.kwargs['raiseAllErrors'])

    def test_draft_action_is_actor_bound_and_consumes_its_token(self):
        response=self.handler._issue_carrier_tokens(self.repo,self.gate,{'actor':'alice','can_submit':True,'can_operate':False})['payload']
        payload={'action_token':response['draft_token'],'base_request_id':self.record['_key'],'base_candidate_hash':self.record['candidate_hash'],'search':'index=windows','reason':'Entwurf'}
        with patch.object(action,'SplunkKVRepository',return_value=self.repo),patch.object(action,'build_release_gate',return_value=self.gate),patch.object(action,'build_es_delivery',return_value=None):
            result=action.FourEyesActionRestHandler(None,None)._run('test-system','draft',payload,'alice')
        self.assertEqual(result['status'],200);self.assertEqual(result['payload']['draft']['owner'],'alice')
        self.assertTrue(result['payload']['verification']['read_back'])
        self.assertTrue(result['payload']['operation_id'].startswith('op-'))
        self.assertEqual(len(self.repo.drafts),1)

    def test_submit_never_reports_success_without_request_readback(self):
        response=self.handler._issue_carrier_tokens(self.repo,self.gate,{'actor':'alice','can_submit':True,'can_operate':False})['payload']
        payload={'operation_id':'op-client123','action_token':response['submit_token'],'change_type':'create','reason':'review','model':dict(model(),version=1)}
        self.repo.hide_request_readback=True
        request={'method':'POST','path_info':'/submit','system_authtoken':'test-system','session':{'user':'alice','authtoken':'test-user'},'payload':payload}
        with patch.object(action,'SplunkKVRepository',return_value=self.repo),patch.object(action,'build_release_gate',return_value=self.gate),patch.object(action,'build_es_delivery',return_value=None):
            result=action.FourEyesActionRestHandler(None,None).handle(json.dumps(request))
        self.assertEqual(result['status'],503)
        self.assertEqual(result['payload']['error_code'],'persistence_readback_failed')
        self.assertEqual(result['payload']['outcome'],'unknown')
        self.assertEqual(result['payload']['operation_id'],'op-client123')

    def test_submit_never_reports_success_without_queue_membership(self):
        response=self.handler._issue_carrier_tokens(self.repo,self.gate,{'actor':'alice','can_submit':True,'can_operate':False})['payload']
        payload={'operation_id':'op-client456','action_token':response['submit_token'],'change_type':'create','reason':'review','model':dict(model(),version=1)}
        self.repo.hide_request_queue=True
        request={'method':'POST','path_info':'/submit','system_authtoken':'test-system','session':{'user':'alice','authtoken':'test-user'},'payload':payload}
        with patch.object(action,'SplunkKVRepository',return_value=self.repo),patch.object(action,'build_release_gate',return_value=self.gate),patch.object(action,'build_es_delivery',return_value=None):
            result=action.FourEyesActionRestHandler(None,None).handle(json.dumps(request))
        self.assertEqual(result['status'],503)
        self.assertEqual(result['payload']['error_code'],'persistence_readback_failed')
        self.assertEqual(result['payload']['outcome'],'unknown')

    def test_duplicate_submit_reports_existing_request_without_claiming_creation(self):
        response=self.handler._issue_carrier_tokens(self.repo,self.gate,{'actor':'alice','can_submit':True,'can_operate':False})['payload']
        payload={'operation_id':'op-client789','action_token':response['submit_token'],'change_type':'create','reason':'review','model':dict(model(),version=1)}
        request={'method':'POST','path_info':'/submit','system_authtoken':'test-system','session':{'user':'alice','authtoken':'test-user'},'payload':payload}
        with patch.object(action,'SplunkKVRepository',return_value=self.repo),patch.object(action,'build_release_gate',return_value=self.gate),patch.object(action,'build_es_delivery',return_value=None):
            result=action.FourEyesActionRestHandler(None,None).handle(json.dumps(request))
        self.assertEqual(result['status'],200)
        self.assertFalse(result['payload']['created'])
        self.assertTrue(result['payload']['verification']['queue_visible'])
        self.assertIn('No new review request',result['payload']['message'])

    def test_completion_log_distinguishes_reused_request_from_new_submission(self):
        handler=action.FourEyesActionRestHandler(None,None)
        response={'status':200,'payload':{'ok':True,'created':False,'request':{'_key':'four-eyes-existing','detection_id':'det-1','status':'pending','release_status':'staged_inactive','es_version':'1.2'}}}
        with patch.object(action,'log_event') as emitted:
            handler._finish(response,'op-client-log','builder_submit','alice',0)
        self.assertEqual(emitted.call_args.args[2],'request.reused')
        self.assertEqual(emitted.call_args.kwargs['result_code'],'request_already_present')
        self.assertEqual(emitted.call_args.kwargs['outcome'],'unchanged')
        self.assertEqual(emitted.call_args.kwargs['request_id'],'four-eyes-existing')
        self.assertEqual(emitted.call_args.kwargs['es_version'],'1.2')

    def test_api_first_handler_activates_exact_staged_version(self):
        self.repo=Repository()
        self.delivery=FakeDelivery()
        self.w=DetectionWorkflow(self.repo,mutation_guard=self.gate.require,delivery=self.delivery)
        self.record=self.w.submit('alice',{'change_type':'create','model':dict(model(),version=1),'reason':'review'})[0]
        self.gate.enabled=True
        issued=self.issue()
        result=self.decide(issued['decision_token'],'approve')
        request=result['payload']['request']
        self.assertEqual((request['status'],request['release_status']),('approved','activated'))
        self.assertEqual(request['es_active_version'],request['es_version'])
        self.assertEqual(self.delivery.activation_calls,1)

    def test_activation_unverified_never_gets_a_second_decision_token(self):
        self.repo=Repository();self.delivery=FakeDelivery()
        self.w=DetectionWorkflow(self.repo,mutation_guard=self.gate.require,delivery=self.delivery)
        self.record=self.w.submit('alice',{'change_type':'create','model':dict(model(),version=1),'reason':'review'})[0]
        blocked=dict(self.record,release_status='activation_unverified')
        self.repo.update(blocked);self.record=blocked;self.gate.enabled=True
        issued=self.issue()
        self.assertFalse(issued['can_decide']);self.assertFalse(issued['decision_token'])
        self.assertIn('operator reconciliation',issued['review']['decision_error'])

    def test_active_content_incident_is_never_presented_as_a_refusal(self):
        self.repo=Repository();self.delivery=FakeDelivery()
        self.w=DetectionWorkflow(self.repo,mutation_guard=self.gate.require,delivery=self.delivery)
        self.record=self.w.submit('alice',{'change_type':'create','model':dict(model(),version=1),'reason':'review'})[0]
        incident=dict(self.record,status='stale',release_status='active_content_unverified')
        self.repo.update(incident);self.record=incident;self.gate.enabled=True
        self.delivery.active=True
        issued=self.issue()
        self.assertFalse(issued['can_decide']);self.assertFalse(issued['decision_token'])
        self.assertIn('could not be verified',issued['review']['decision_error'])
        self.assertIn('operator investigation',issued['review']['decision_error'])


    def test_studio_command_preserves_actor_binding_expiry_and_at_most_once(self):
        import base64, hashlib
        import four_eyes_action
        self.repo=Repository(); self.delivery=FakeDelivery()
        issued=self.handler._issue_carrier_tokens(self.repo,self.gate,{'actor':'alice','can_submit':True,'can_operate':False})['payload']
        payload={'operation_id':'op-command123','action_token':issued['submit_token'],'change_type':'create','reason':'review','model':dict(model(),version=1)}
        encoded=base64.b64encode(json.dumps({'operation':'submit','payload':payload}).encode()).decode()
        rows=[{'four_eyes_action_payload':encoded}]
        def transport(path,sessionKey,**kwargs):
            req={'method':'POST','path_info':path.removeprefix(four_eyes_action.BASE),'system_authtoken':'test-system','session':{'user':sessionKey,'authtoken':'test-user'},'payload':json.loads(kwargs['jsonargs'])}
            result=action.FourEyesActionRestHandler(None,None).handle(json.dumps(req))
            return {'status':result['status']},json.dumps(result['payload'])
        def invoke(actor):
            return json.loads(four_eyes_action.execute(rows,{'sessionKey':actor},transport)[0]['four_eyes_action_result'])
        with patch.object(action,'SplunkKVRepository',return_value=self.repo),patch.object(action,'build_release_gate',return_value=self.gate),patch.object(action,'build_es_delivery',return_value=self.delivery):
            self.assertFalse(invoke('mallory')['ok']);self.assertEqual(len(self.repo.records),0)
            key=hashlib.sha256(issued['submit_token'].encode()).hexdigest()
            expires=self.repo.nonces[key]['expires_at'];self.repo.nonces[key]['expires_at']='2000-01-01T00:00:00Z'
            self.assertFalse(invoke('alice')['ok']);self.assertEqual(len(self.repo.records),0)
            self.repo.nonces[key]['expires_at']=expires
            first=invoke('alice');self.assertTrue(first['ok']);self.assertTrue(first['verification']['queue_visible'])
            self.assertFalse(invoke('alice')['ok']);self.assertEqual(len(self.repo.records),1)
            self.assertEqual(self.delivery.activation_calls,0)

if __name__=='__main__':unittest.main()
