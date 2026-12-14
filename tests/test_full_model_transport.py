"""Release-review regressions for full Unicode models over the Studio bridge."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'app/four_eyes_for_splunk_es/bin'))
for name in ('splunk', 'splunk.rest', 'splunk.Intersplunk'):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules['splunk'].rest = sys.modules['splunk.rest']
sys.modules['splunk'].Intersplunk = sys.modules['splunk.Intersplunk']
import four_eyes_action
from four_eyes_dac import validate_model, DacValidationError
from test_dac import model


class ReviewTransportTests(unittest.TestCase):
    def transport(self, payload):
        helper = (ROOT / 'scripts/studio_action_transport.js').read_text()
        script = helper + r'''
const payload=JSON.parse(require('fs').readFileSync(0,'utf8'));
let sent; global.setTimeout=()=>1;global.clearTimeout=()=>{};
const bridge=createActionTransport(()=>({triggerDrilldown:event=>{if(event.payload['click.action_payload'])sent=event.payload['click.action_payload'];}}));
(async()=>{let pending=bridge.send('submit',payload);if(sent){bridge.receive({action:{data:{fields:['four_eyes_operation_id','four_eyes_action_result'],columns:[[payload.operation_id],[JSON.stringify({ok:true,operation_id:payload.operation_id})]]}}});}await pending;process.stdout.write(sent);})().catch(e=>{console.error(e.message);process.exitCode=1;});
'''
        return subprocess.run(['node', '-e', script], input=json.dumps(payload, ensure_ascii=False), capture_output=True, text=True, check=True).stdout

    def test_maximum_search_create_and_update_cross_both_transport_layers(self):
        for char in ('a', '\U0001f600', '\\', '"', '\n'):
            value = model()
            # No leading/trailing whitespace, including the newline escaping case.
            value['search'] = 'x' + char * 262142 + 'x'
            value = validate_model(value)
            for update in (False, True):
                payload = dict(operation_id='op-size-contract123', action_token='nonce', model=value, reason='Größe')
                if update:
                    payload['base_model'] = dict(value, version=1)
                with self.subTest(char=repr(char), update=update):
                    encoded = self.transport(payload)
                    backend = Mock(return_value=({'status': 409}, json.dumps({'ok': False, 'operation_id': payload['operation_id'], 'error': 'fixture stop before write'})))
                    result = four_eyes_action.execute([{'four_eyes_action_payload': encoded}], {'sessionKey': 'fixture-user'}, backend)
                    backend.assert_called_once()
                    received = json.loads(backend.call_args.kwargs['jsonargs'])
                    self.assertEqual(received, payload)
                    self.assertEqual(json.loads(result[0]['four_eyes_action_result'])['error'], 'fixture stop before write')

