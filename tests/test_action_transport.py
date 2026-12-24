"""Studio dispatch -> user-session command -> existing authenticated REST contract."""
import base64
import configparser
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET

ROOT = Path(__file__).parents[1]
BIN = ROOT / 'app/four_eyes_for_splunk_es/bin'
sys.path.insert(0, str(BIN))
for name in ['splunk', 'splunk.rest']:
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules['splunk'].rest = sys.modules['splunk.rest']
import four_eyes_action
from splunklib.searchcommands import EventingCommand

def command_metadata(session_key='only-user-session', preview=False, finished=True):
    """Stand in for the protocol v2 getinfo metadata splunkd sends."""
    return types.SimpleNamespace(searchinfo=types.SimpleNamespace(session_key=session_key), preview=preview, finished=finished)

ID = 'op-transport123'
def row(operation='submit', **payload):
    return {'four_eyes_action_payload': base64.b64encode(json.dumps({'operation':operation, 'payload':dict(operation_id=ID, action_token='test-nonce', **payload)}, ensure_ascii=False).encode()).decode()}

def success():
    return dict(ok=True, operation_id=ID, created=True, request={'_key':'four-eyes-test'}, verification={'read_back':True, 'queue_visible':True, 'request_id':'four-eyes-test'})

def body(result):
    return json.loads(result[0]['four_eyes_action_result'])

class CommandTests(unittest.TestCase):
    def test_idle_blank_unset_and_preview_never_call_backend(self):
        request=Mock()
        for rows in [[], [{}], [{'four_eyes_action_payload':''}], [{'four_eyes_action_payload':'$four_eyes_action:payload$'}]]:
            self.assertEqual(four_eyes_action.execute(rows, {}, request), [])
        for key in ['preview','is_preview','isPreview']:
            self.assertEqual(four_eyes_action.execute([row()], {key:'true', 'sessionKey':'user-key'}, request), [])
        request.assert_not_called()
    def test_exact_user_session_fixed_route_and_unicode_payload(self):
        request=Mock(return_value=({'status':200}, json.dumps(success())))
        result=body(four_eyes_action.execute([row(reason='Größe | eval a="b" $token$')], {'sessionKey':'only-user-session'}, request))
        self.assertTrue(result['ok'])
        args,kwargs=request.call_args
        self.assertEqual(args,(four_eyes_action.BASE+'/submit',))
        self.assertEqual(kwargs['sessionKey'],'only-user-session')
        self.assertEqual(json.loads(kwargs['jsonargs'])['reason'],'Größe | eval a="b" $token$')
        self.assertNotIn('test-nonce',json.dumps(result))
    def test_malformed_multiple_unsupported_oversized_and_no_session_are_not_sent(self):
        request=Mock()
        for rows,settings in [([row(),row()],{}),([row('https://bad')],{}),([{'four_eyes_action_payload':'!notbase64'}],{}),([{'four_eyes_action_payload':'A'*(four_eyes_action.MAX_ENCODED+1)}],{}),([row()],{})]:
            result=body(four_eyes_action.execute(rows,settings,request))
            self.assertFalse(result['ok']);self.assertEqual(result['outcome'],'not_sent')
        request.assert_not_called()
    def test_maximum_unicode_search_with_update_base_reaches_backend(self):
        search = "😀" * 262144
        request = Mock(return_value=({'status':200}, json.dumps(success())))
        result = body(four_eyes_action.execute([row(candidate_model={'search':search}, base_model={'search':search})], {'sessionKey':'user'}, request))
        self.assertTrue(result['ok'])
        payload = json.loads(request.call_args.kwargs['jsonargs'])
        self.assertEqual(payload['candidate_model']['search'], search)
        self.assertEqual(payload['base_model']['search'], search)
    def test_complete_envelope_byte_boundary_and_base64_padding(self):
        prefix = json.dumps({'operation':'submit','payload':{'operation_id':ID,'action_token':'nonce','reason':''}}, separators=(',',':')).encode()
        request = Mock(return_value=({'status':200}, json.dumps(success())))
        for extra in [0, 1]:
            raw = prefix.replace(b'"reason":""', b'"reason":"' + b'a' * (four_eyes_action.MAX_ENVELOPE_BYTES - len(prefix) + extra) + b'"')
            self.assertEqual(len(raw), four_eyes_action.MAX_ENVELOPE_BYTES + extra)
            result = body(four_eyes_action.execute([{'four_eyes_action_payload':base64.b64encode(raw).decode()}], {'sessionKey':'user'}, request))
            self.assertEqual(result['ok'], not bool(extra))
        request.assert_called_once()
    def test_html_empty_invalid_http_stale_and_missing_proof_are_not_success(self):
        bad=[({'status':200},'<html>Login</html>'),({'status':200},''),({'status':200},'{}'),({'status':500},json.dumps(success())),({'status':200},json.dumps(dict(success(),operation_id='op-old12345'))),({'status':200},json.dumps(dict(success(),verification={'read_back':True})))]
        for response in bad:
            result=body(four_eyes_action.execute([row()],{'sessionKey':'user'},Mock(return_value=response)))
            self.assertFalse(result['ok']);self.assertEqual(result['outcome'],'unknown');self.assertEqual(result['operation_id'],ID)
    def test_transport_exception_does_not_retry_or_leak_credentials(self):
        request=Mock(side_effect=OSError('secret-token response-body'))
        result=body(four_eyes_action.execute([row()],{'sessionKey':'user'},request))
        request.assert_called_once();self.assertEqual(result['outcome'],'unknown');self.assertNotIn('secret-token',str(result))
    def test_unauthorized_and_expired_failures_retain_correlation(self):
        for status in [401,403,409]:
            response={'ok':False,'operation_id':ID,'error':'forbidden or expired'}
            self.assertEqual(body(four_eyes_action.execute([row()],{'sessionKey':'user'},Mock(return_value=({'status':status},json.dumps(response))))),response)
    def test_command_registers_on_search_head_without_preview(self):
        conf=configparser.ConfigParser();conf.read(ROOT/'app/four_eyes_for_splunk_es/default/commands.conf')
        stanza=conf['foureyesaction']
        self.assertEqual(stanza['chunked'],'true');self.assertEqual(stanza['run_in_preview'],'false')
        # Protocol v2 ignores these; the command class carries the guarantees instead.
        for ignored in ['local','passauth','enableheader','retainsevents','streaming','supports_rawargs']:
            self.assertNotIn(ignored,stanza)
        # The events pipeline runs on the search head; it is never distributed.
        self.assertTrue(issubclass(four_eyes_action.FourEyesAction,EventingCommand))
    def test_session_key_comes_from_searchinfo_and_preview_never_reaches_the_backend(self):
        backend=Mock(return_value=({'status':200},json.dumps(success())))
        with patch.object(four_eyes_action.splunk_rest,'simpleRequest',backend,create=True):
            preview=four_eyes_action.FourEyesAction();preview._metadata=command_metadata(preview=True)
            self.assertEqual(list(preview.transform(iter([row()]))),[])
            backend.assert_not_called()
            command=four_eyes_action.FourEyesAction();command._metadata=command_metadata()
            result=body(list(command.transform(iter([row()]))))
        self.assertTrue(result['ok']);self.assertEqual(backend.call_args.kwargs['sessionKey'],'only-user-session')
    def test_chunked_input_reaches_the_backend_exactly_once(self):
        backend=Mock(return_value=({'status':200},json.dumps(success())))
        command=four_eyes_action.FourEyesAction();command._metadata=command_metadata(finished=False)
        with patch.object(four_eyes_action.splunk_rest,'simpleRequest',backend,create=True):
            self.assertEqual(list(command.transform(iter([row()]))),[])
            backend.assert_not_called()
            command._metadata.finished=True
            result=body(list(command.transform(iter([]))))
        backend.assert_called_once();self.assertTrue(result['ok'])

class StudioBridgeTests(unittest.TestCase):
    def test_native_namespaced_dispatch_has_no_refresh_dependency_or_url_token(self):
        for name,viz in [('creator','viz_submit'),('spl_workshop','viz_builder'),('approval_queue','viz_decision_actions')]:
            d=json.loads(ET.parse(ROOT/'app/four_eyes_for_splunk_es/default/data/ui/views'/(name+'.xml')).findtext('definition'))
            self.assertEqual(d['defaults']['tokens']['four_eyes_action']['payload']['value'],'')
            self.assertNotIn('payload',d['defaults']['tokens']['default'])
            self.assertIn('$four_eyes_action:payload|s$',d['dataSources']['ds_action']['options']['query'])
            self.assertNotIn('tok_refresh',d['dataSources']['ds_action']['options']['query'])
            handlers=d['visualizations'][viz]['eventHandlers']
            self.assertTrue(any(h['options'].get('tokenNamespace')=='four_eyes_action' for h in handlers))
    def test_bridge_identical_in_every_isolated_component_and_no_fetch(self):
        helper=(ROOT/'scripts/studio_action_transport.js').read_text()
        for name in ['creator_submit_v0103','search_builder_v0103','approval_decision_actions_studio1_v0103']:
            source=(ROOT/'app/four_eyes_for_splunk_es/appserver/static/visualizations'/name/'visualization.js').read_text()
            self.assertIn(helper,source);self.assertNotIn('fetch(',source)
    def test_browser_and_server_share_complete_utf8_envelope_budget(self):
        helper=(ROOT/'scripts/studio_action_transport.js').read_text()
        script=helper+r'''
const assert=require('assert');
(async()=>{
 let sent=[];
 global.setTimeout=()=>1;global.clearTimeout=()=>{};
 const t=createActionTransport(()=>({triggerDrilldown:e=>sent.push(e)}));
 const search='😀'.repeat(262144);
 const p=t.send('submit',{operation_id:'op-current123',action_token:'nonce',candidate_model:{search},base_model:{search}});
 const encoded=sent[0].payload['click.action_payload'];
 const envelope=JSON.parse(Buffer.from(encoded,'base64').toString('utf8'));
 assert.equal(envelope.payload.base_model.search,search);
 t.receive({action:{data:{fields:['four_eyes_operation_id','four_eyes_action_result'],columns:[['op-current123'],[JSON.stringify({ok:true,operation_id:'op-current123'})]]}}});
 await p;
 const before=sent.length;
 await assert.rejects(t.send('submit',{operation_id:'op-current456',reason:'a'.repeat(8*1024*1024)}),/8 MiB/);
 assert.equal(sent.length,before);
 console.log('ok');
})().catch(e=>{console.error(e);process.exitCode=1});
'''
        self.assertEqual(subprocess.run(['node','-e',script],capture_output=True,text=True,check=True).stdout.strip(),'ok')
    def test_correlated_result_stale_html_error_and_timeout(self):
        helper=(ROOT/'scripts/studio_action_transport.js').read_text()
        script=helper+r'''
const assert=require('assert');
(async()=>{
 let sent=[],timeout;
 global.setTimeout=fn=>{timeout=fn;return 1};global.clearTimeout=()=>{};
 const t=createActionTransport(()=>({triggerDrilldown:e=>sent.push(e)}));
 const receive=(id,result)=>t.receive({action:{data:{fields:['four_eyes_operation_id','four_eyes_action_result'],columns:[[id],[result]]}}});
 assert.equal(sent.length,0);
 let p=t.send('submit',{operation_id:'op-current123',action_token:'nonce',reason:'Größe $foo$ | stats count'});
 assert.equal(sent.length,1);
 const envelope=JSON.parse(Buffer.from(sent[0].payload['click.action_payload'],'base64').toString());
 assert.equal(envelope.payload.reason,'Größe $foo$ | stats count');
 receive('op-old12345',JSON.stringify({ok:true,operation_id:'op-old12345'}));
 assert.equal(sent.length,1);
 receive('op-current123',JSON.stringify({ok:true,operation_id:'op-current123'}));
 assert.equal((await p).operation_id,'op-current123');assert.equal(sent[1].payload['click.action_payload'],'');
 p=t.send('submit',{operation_id:'op-current456'});receive('op-current456','<html>Login</html>');
 await assert.rejects(p,/status unknown.*op-current456/);
 p=t.send('submit',{operation_id:'op-current789'});receive('op-current789',JSON.stringify({ok:false,operation_id:'op-current789',error:'Token abgelaufen'}));
 await assert.rejects(p,/Token abgelaufen.*op-current789/);
 p=t.send('submit',{operation_id:'op-current999'});timeout();await assert.rejects(p,/status unknown.*op-current999/);
 console.log('ok');
})().catch(e=>{console.error(e);process.exitCode=1});
'''
        self.assertEqual(subprocess.run(['node','-e',script],capture_output=True,text=True,check=True).stdout.strip(),'ok')
