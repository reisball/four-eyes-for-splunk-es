"""Evaluate the packaged display expressions on synthetic ledger edge cases.

This deliberately limited SPL-eval subset uses SQLite scalar evaluation. It is
not a Splunk search/dispatch substitute: it tests the *actual* predicates and
labels from the shipped views, including nulls, case ordering and concatenation.
"""
import json
import pathlib
import re
import sqlite3
import subprocess
import unittest
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).parents[1]
VIEWS = ROOT / 'app/four_eyes_for_splunk_es/default/data/ui/views'
TOKEN = re.compile(r'\s+|"(?:\\.|[^"\\])*"|[A-Za-z_]\w*|\d+|!=|>=|<=|[=<>(),.]')


def split_arguments(text):
    result, start, depth, quoted, escaped = [], 0, 0, False, False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
        elif char == '\\' and quoted:
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted:
            if char == '(':
                depth += 1
            elif char == ')':
                depth -= 1
            elif char == ',' and depth == 0:
                result.append(text[start:index].strip())
                start = index + 1
    result.append(text[start:].strip())
    return result


def evaluate(expression, row):
    """Fail closed on unsupported syntax instead of guessing SPL behavior."""
    functions = {
        'case': lambda *pairs: next((pairs[i+1] for i in range(0, len(pairs), 2) if pairs[i]), None),
        'if': lambda condition, yes, no: yes if condition else no,
        'in': lambda value, *choices: value in choices if value is not None else None,
        'isnotnull': lambda value: value is not None,
        'isnull': lambda value: value is None,
        'true': lambda: True,
        'coalesce': None, 'nullif': None,
    }
    tokens = list(TOKEN.finditer(expression))
    if ''.join(match.group() for match in tokens) != expression:
        raise ValueError('Unsupported SPL-eval syntax: ' + expression)
    connection = sqlite3.connect(':memory:')
    try:
        for name, function in functions.items():
            if function:
                connection.create_function('spl_' + name, -1, function)
        sql, params = [], {}
        for index, match in enumerate(tokens):
            token = match.group()
            if token.isspace():
                continue
            if token.startswith('"'):
                key = 'literal_' + str(index)
                params[key] = json.loads(token)
                sql.append(':' + key)
            elif token in functions:
                sql.append('spl_' + token if functions[token] else token)
            elif token.upper() in ('AND', 'OR', 'NOT'):
                sql.append(token)
            elif re.fullmatch(r'[A-Za-z_]\w*', token):
                params['field_' + token] = row.get(token)
                sql.append(':field_' + token)
            else:
                sql.append('||' if token == '.' else token)
        return connection.execute('SELECT ' + ' '.join(sql), params).fetchone()[0]
    finally:
        connection.close()


def assignments(query):
    clause = next(line.removeprefix('| eval ') for line in query.splitlines() if line.startswith('| eval '))
    return dict(item.split('=', 1) for item in split_arguments(clause))


class DashboardStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.views = {name: json.loads(ET.parse(VIEWS / (name + '.xml')).findtext('definition')) for name in ('overview', 'approval_queue')}
        cls.fixture = json.loads((ROOT / 'tests/fixtures/request_display_states.json').read_text())

    def query(self, view, source):
        return self.views[view]['dataSources'][source]['options']['query']

    def test_demo_and_overview_count_the_same_confirmed_activations(self):
        counts = []
        for view, source in (('overview', 'ds_counts'), ('approval_queue', 'ds_activated')):
            query = self.query(view, source)
            predicate = re.search(r'count\(eval\(([^()]*)\)\)\s+(?:AS|as) Activated', query)[1]
            counts.append(sum(bool(evaluate(predicate, row)) for row in self.fixture['rows']))
        self.assertEqual(counts, [self.fixture['activated_count']] * 2)

    def test_all_status_surfaces_agree_for_real_lifecycle_and_legacy_edges(self):
        for view, source in (('overview', 'ds_distribution'), ('overview', 'ds_queue'), ('approval_queue', 'ds_queue'), ('approval_queue', 'ds_request_summary')):
            expression = assignments(self.query(view, source))['Status']
            for row in self.fixture['rows']:
                with self.subTest(view=view, source=source, status=row['status'], release_status=row['release_status']):
                    self.assertEqual(evaluate(expression, row), row['expected_status'])

    def test_detail_never_hardcodes_an_activated_or_uncertain_version_as_inactive(self):
        expression = assignments(self.query('approval_queue', 'ds_request_summary'))['ES_Version']
        for row in self.fixture['rows']:
            with self.subTest(row=row):
                self.assertEqual(evaluate(expression, row), row['expected_es'])

    def test_activated_filter_excludes_legacy_ready_and_conflicting_records(self):
        view = self.views['approval_queue']
        selected = next(item['value'] for item in view['inputs']['input_status']['options']['items'] if item['label'] == 'Activated')
        query = self.query('approval_queue', 'ds_queue')
        where = next(line.removeprefix('| where ') for line in query.splitlines() if line.startswith('| where '))
        filtered = [row for row in self.fixture['rows'] if evaluate(where.replace('$tok_status|s$', json.dumps(selected)), row)]
        self.assertEqual(len(filtered), self.fixture['activated_count'])
        self.assertTrue(all(row['expected_status'] == 'Activated' for row in filtered))
        self.assertEqual(sum(bool(evaluate(where.replace('$tok_status|s$', '"*"'), row)) for row in self.fixture['rows']), len(self.fixture['rows']))


class DecisionSelectionStateTests(unittest.TestCase):
    def exercise(self, scenario):
        source=ROOT/'app/four_eyes_for_splunk_es/appserver/static/visualizations/approval_decision_actions_studio1_v0103/visualization.js'
        program=r"""
const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
class Element {
 constructor(tag){this.tag=tag;this.children=[];this.listeners={};this.value='';this.className='';}
 set textContent(value){this.text=value;this.children=[];} get textContent(){return this.text||'';}
 appendChild(child){this.children.push(child);return child;}
 addEventListener(name,callback){this.listeners[name]=callback;}
}
const root=new Element('root'),head=new Element('head'),events=[];
let listener,selected;
const request=key=>({_key:key,candidate_hash:key+'-hash',decision_token:key+'-token',status:'pending',can_decide:'true',can_approve:'true',can_reject:'true',review_actor:'bob',proposer:'alice'});
const table=row=>({data:{fields:Object.keys(row),columns:Object.values(row).map(value=>[value])}});
const sources=(row,action)=>({primary:row?table(row):{data:{fields:[],columns:[]}},...(action?{action:table(action)}:{})});
selected=request('A');
const context={document:{head,createElement:tag=>new Element(tag),getElementById:id=>id==='root'?root:null},
 DashboardExtensionAPI:{getDataSources:()=>sources(selected),addDataSourcesListener:fn=>{listener=fn;},triggerDrilldown:event=>events.push(event)},
 TextEncoder,btoa,crypto:require('node:crypto').webcrypto,setTimeout:()=>1,clearTimeout:()=>{}};
vm.runInNewContext(fs.readFileSync(SOURCE,'utf8'),context);
const find=(className,node=root)=>node.className.split(' ').includes(className)?node:node.children.map(child=>find(className,child)).find(Boolean);
const type=text=>{const input=find('four-eyes-comment');input.value=text;input.listeners.input();};
const choose=row=>{selected=row;listener(sources(row));};
const click=()=>{const button=find('four-eyes-reject');assert.equal(button.disabled,false);button.listeners.click();return JSON.parse(Buffer.from(events.filter(e=>e.payload['click.action_payload']).at(-1).payload['click.action_payload'],'base64').toString());};
const finish=async (sent,ok,key=sent.payload.request_id)=>{
 const body={ok,operation_id:sent.payload.operation_id,...(ok?{message:'Saved A',verification:{read_back:true},request:{_key:key,status:'rejected'}}:{error:'Failed A'})};
 listener(sources(selected,{four_eyes_operation_id:sent.payload.operation_id,four_eyes_action_result:JSON.stringify(body)}));
 await new Promise(setImmediate);
};
(async()=>{SCENARIO;console.log('ok');})().catch(error=>{console.error(error);process.exitCode=1;});
""".replace('SOURCE',json.dumps(str(source))).replace('SCENARIO',scenario)
        result=subprocess.run(['node','-e',program],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),'ok')

    def test_failed_a_comment_and_operation_message_are_not_reused_for_b(self):
        self.exercise(r"""
 type('Only A');const sentA=click();await finish(sentA,false);
 assert.match(find('four-eyes-message').textContent,/Failed A.*Operation:/);
 choose(request('B'));
 assert.equal(find('four-eyes-comment').value,'');assert.equal(find('four-eyes-message').textContent,'');
 const sentB=click();assert.equal(sentB.payload.request_id,'B');assert.equal(sentB.payload.comment,'');
 await finish(sentB,false);
""")

    def test_selection_change_during_inflight_action_does_not_leak_completion(self):
        for ok in (False,True):
            with self.subTest(ok=ok):
                self.exercise(r"""
 type('Only A');const sentA=click();choose(request('B'));type('Only B');
 await finish(sentA,OK);
 assert.equal(find('four-eyes-comment').value,'Only B');assert.equal(find('four-eyes-message').textContent,'');
 const sentB=click();assert.equal(sentB.payload.request_id,'B');assert.equal(sentB.payload.comment,'Only B');
 await finish(sentB,false);
""".replace('OK',json.dumps(ok)))

    def test_success_readback_for_another_request_is_not_accepted(self):
        self.exercise(r"""
 type('Only A');const sentA=click();await finish(sentA,true,'B');
 assert.equal(find('four-eyes-comment').value,'Only A');
 assert.match(find('four-eyes-message').textContent,/write verification.*status unknown/);
 assert.ok(find('four-eyes-message').className.includes('four-eyes-error'));
""")

    def test_same_request_refresh_preserves_comment_and_selection_clear_resets_it(self):
        self.exercise(r"""
 type('Keep A');choose(request('A'));assert.equal(find('four-eyes-comment').value,'Keep A');
 const sentA=click();await finish(sentA,true);assert.match(find('four-eyes-message').textContent,/Saved A/);
 choose(null);assert.equal(find('four-eyes-empty').textContent,'No approval request selected.');
 choose(request('B'));assert.equal(find('four-eyes-comment').value,'');assert.equal(find('four-eyes-message').textContent,'');
""")

if __name__ == '__main__':
    unittest.main()
