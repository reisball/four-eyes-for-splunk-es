/* Local regression harness: real visualization JS, synthetic Studio events, no live service. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {webcrypto} = require('node:crypto');
const vis = path.resolve(__dirname, '../app/four_eyes_for_splunk_es/appserver/static/visualizations');
const creatorPath = path.join(vis, 'creator_submit_v0103/visualization.js');
const creator = require(creatorPath);

class Element {
    constructor(tag) { this.tagName = tag; this.children = []; this.listeners = {}; this.attrs = {}; this.value = ''; }
    set textContent(value) { this.text = String(value); this.children = []; }
    get textContent() { return (this.text || '') + this.children.map(child => child.textContent).join(''); }
    setAttribute(name, value) { this.attrs[name] = value; if (name === 'class') this.className = value; }
    appendChild(child) { this.children.push(child); return child; }
    addEventListener(name, listener) { this.listeners[name] = listener; }
    fire(name) { if (name === 'click') assert.ok(!this.disabled, 'button must be enabled'); this.listeners[name](); }
}
function elements(root) { return [root, ...root.children.flatMap(elements)]; }
function source(row) {
    const fields = Object.keys(row || {});
    return {data: {fields, columns: fields.map(key => [typeof row[key] === 'object' ? JSON.stringify(row[key]) : row[key]])}};
}
function storage() {
    const data = new Map();
    return {getItem: key => data.get(key) || null, setItem: (key, value) => data.set(key, String(value)), removeItem: key => data.delete(key)};
}
function fixture(kind, row, saved = storage()) {
    const root = new Element('div'), head = new Element('head'), events = [];
    let listener, current = row;
    const api = {
        addDataSourcesListener: fn => { listener = fn; },
        getDataSources: () => ({primary: source(current)}),
        triggerDrilldown: event => { events.push(event); }
    };
    const context = {document: {head, getElementById: id => id === 'root' ? root : elements(head).find(el => el.id === id), createElement: tag => new Element(tag)}, DashboardExtensionAPI: api, crypto: webcrypto, sessionStorage: saved, TextEncoder, btoa: value => Buffer.from(value, 'binary').toString('base64'), setTimeout: () => 1, clearTimeout: () => {}};
    vm.runInNewContext(fs.readFileSync(path.join(vis, kind + '/visualization.js'), 'utf8'), context);
    return {
        root, saved, events,
        update(next) { current = next; listener({primary: source(current)}); },
        respond(body, next = current) { current = next; listener({primary: source(current), action: source({four_eyes_operation_id: body.operation_id, four_eyes_action_result: JSON.stringify(body)})}); },
        button(text) { const button = elements(root).find(el => el.tagName === 'button' && el.textContent === text); assert.ok(button, 'button exists: ' + text); return button; },
        comment() { return elements(root).find(el => el.tagName === 'textarea'); },
        message() { const el = elements(root).find(el => /^(?:four-eyes-message|message)(?: |$)/.test(el.className || el.attrs.class || '')); return el ? el.textContent : root.textContent; },
        preview() { const pre = elements(root).find(el => el.tagName === 'pre'); assert.ok(pre, root.textContent); return JSON.parse(pre.textContent); },
        lastPayload() { const encoded = events.filter(event => event.payload['click.action_payload']).at(-1)?.payload['click.action_payload']; assert.ok(encoded, 'action sent'); return JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')).payload; }
    };
}
const flush = async () => { for (let n = 0; n < 8; n++) await Promise.resolve(); };
const submitLabel = 'Submit inactive ES version';
const newLabel = 'Start new detection';
function draft(extra = {}) { return Object.assign(creator.blankDraft(), {reason: 'New detection', name: 'Detection A', description: 'A description', search: 'index=main | stats count', output: 'none', can_submit: 'true', submit_token: 'nonce', workflow_actor: 'alice'}, extra); }
function request(key, extra = {}) { return Object.assign({_key: key, candidate_hash: key + '-hash', decision_token: key + '-nonce', status: 'pending', can_decide: 'true', can_approve: 'true', can_reject: 'true', review_actor: 'reviewer', proposer: 'alice'}, extra); }
function success(payload, key) { return {ok: true, operation_id: payload.operation_id, created: true, request: {_key: key}, verification: {read_back: true, queue_visible: true, request_id: key}}; }
async function submit(f, key = 'four-eyes-created') { f.button(submitLabel).fire('click'); const payload = f.lastPayload(); f.respond(success(payload, key)); await flush(); return payload; }
async function failed(f, action = 'Reject') { f.button(action).fire('click'); const payload = f.lastPayload(); f.respond({ok: false, operation_id: payload.operation_id, error: 'Token abgelaufen'}); await flush(); return payload; }

const cases = {
    async creator_new_name() {
        const row = draft(), f = fixture('creator_submit_v0103', row), id = f.preview().id;
        await submit(f);
        f.update(draft({name: 'Detection B'}));
        assert.notEqual(f.preview().id, id, 'a new named detection after success must not reuse A UUID');
    },
    async creator_retry_reload() {
        const row = draft(), f = fixture('creator_submit_v0103', row), id = f.preview().id;
        f.button(submitLabel).fire('click');
        let payload = f.lastPayload();
        f.respond({ok: false, operation_id: payload.operation_id, error: 'status unknown'}); await flush();
        assert.equal(f.preview().id, id);
        let reload = fixture('creator_submit_v0103', row, f.saved);
        assert.equal(reload.preview().id, id, 'failed/unknown result retries survive reload');
        await submit(reload);
        reload = fixture('creator_submit_v0103', row, f.saved);
        assert.equal(reload.preview().id, id, 'verified successful same-draft retries survive reload');
        assert.equal((await submit(reload)).model.id, id);
        const next = fixture('creator_submit_v0103', draft({name: 'Detection B'}), f.saved);
        assert.notEqual(next.preview().id, id, 'submitted identity survives reload');
    },
    async creator_edits_and_explicit_new() {
        const row = draft(), f = fixture('creator_submit_v0103', row), id = f.preview().id;
        f.update(draft({name: 'Revised draft', reason: 'Correction', search: 'index=other', description: 'Revised', severity: 'High', cron: '0 * * * *'}));
        assert.equal(f.preview().id, id, 'unsubmitted form edits are the same draft');
        await submit(f);
        f.update(draft({name: 'Revised draft', search: 'index=again', submit_token: 'new-token', workflow_error: ''}));
        assert.equal(f.preview().id, id, 'content/token changes alone do not mean new identity');
        f.button(newLabel).fire('click');
        const next = f.preview().id;
        assert.notEqual(next, id, 'explicit new also works with the same name');
        assert.equal(fixture('creator_submit_v0103', draft({name: 'Revised draft'}), f.saved).preview().id, next);
        assert.equal(f.message().includes('Operation:'), false, 'new draft does not retain old success');
    },
    async creator_unsubmitted_restart_and_reload() {
        const f = fixture('creator_submit_v0103', draft()), first = f.preview().id;
        f.update(draft({name: 'Edited before submit', search: 'index=edited'}));
        assert.equal(f.preview().id, first);
        const reload = fixture('creator_submit_v0103', draft({name: 'Further edits'}), f.saved);
        assert.equal(reload.preview().id, first, 'unsubmitted edits survive remount');
        reload.button(newLabel).fire('click');
        const second = reload.preview().id;
        assert.notEqual(second, first, 'explicit start also rotates an unsubmitted draft');
        reload.update(draft({name: 'Another edit'}));
        assert.equal(reload.preview().id, second);
    },
    async creator_explicit_identity() {
        const id = '12345678-1234-4234-8234-123456789abc';
        const f = fixture('creator_submit_v0103', draft());
        const original = f.preview().id;
        f.update(draft({detection_id: id}));
        assert.equal(f.preview().id, id);
        await submit(f);
        f.update(draft());
        assert.notEqual(f.preview().id, id);
        assert.notEqual(f.preview().id, original, 'leaving an explicitly supplied identity starts a distinct auto draft');
    },
    async creator_submit_race() {
        const f = fixture('creator_submit_v0103', draft()), id = f.preview().id;
        f.button(submitLabel).fire('click'); const payload = f.lastPayload();
        assert.equal(f.button(newLabel).disabled, true);
        f.update(draft({name: 'Detection B'}));
        f.respond(success(payload, 'four-eyes-A')); await flush();
        assert.notEqual(f.preview().id, id, 'A acknowledgement must bind to A name, not concurrent B inputs');
    },
    async decision_failure_switch() {
        const a = request('four-eyes-A'), b = request('four-eyes-B'), f = fixture('approval_decision_actions_studio1_v0103', a);
        f.comment().value = 'A private comment'; f.comment().fire('input');
        await failed(f);
        assert.match(f.message(), /Token abgelaufen/);
        f.update(a);
        assert.equal(f.comment().value, 'A private comment', 'same request refresh keeps retry comment');
        assert.match(f.message(), /Token abgelaufen/);
        f.update(b);
        assert.equal(f.comment().value, '', 'failed A comment must not leak to B');
        assert.equal(f.message(), '', 'failed A result must not leak to B');
        f.comment().value = 'B comment'; f.comment().fire('input');
        f.button('Reject').fire('click');
        assert.equal(f.lastPayload().request_id, b._key);
        assert.equal(f.lastPayload().comment, 'B comment');
    },
    async decision_busy_error() {
        const f = fixture('approval_decision_actions_studio1_v0103', request('four-eyes-A'));
        const detached = f.comment(); detached.value = 'A comment'; detached.fire('input');
        f.button('Reject').fire('click'); const payload = f.lastPayload();
        assert.equal(f.comment().disabled, true, 'in-flight textarea is disabled');
        f.update(request('four-eyes-B', {decision_error: 'B permission issue'}));
        assert.equal(f.comment().disabled, true, 'busy selection cannot edit in the browser');
        assert.equal(f.comment().value, '');
        assert.equal(f.message(), 'B permission issue');
        f.comment().value = 'B in-flight comment'; f.comment().fire('input');
        detached.value = 'Late A input'; detached.fire('input');
        f.respond({ok: false, operation_id: payload.operation_id, error: 'A failure'}, request('four-eyes-B', {decision_error: 'B permission issue'})); await flush();
        assert.equal(f.comment().value, 'B in-flight comment');
        assert.equal(f.message(), 'B permission issue', 'A late error must not replace B status');
    },
    async decision_busy_success() {
        const f = fixture('approval_decision_actions_studio1_v0103', request('four-eyes-A'));
        f.button('Approve & activate ES version').fire('click'); const payload = f.lastPayload();
        f.update(request('four-eyes-B'));
        f.comment().value = 'B comment'; f.comment().fire('input');
        const result = success(payload, 'four-eyes-A'); result.request.status = 'approved';
        f.respond(result); await flush();
        assert.equal(f.comment().value, 'B comment');
        assert.equal(f.message(), '', 'A success must not appear under B');
        assert.equal(f.button('Reject').disabled, false);
        assert.ok(f.events.some(event => event.payload['click.value']), 'a confirmed A decision still refreshes the dashboard');
    },
    async decision_away_back_and_deselect() {
        const f = fixture('approval_decision_actions_studio1_v0103', request('four-eyes-A'));
        f.button('Reject').fire('click'); const payload = f.lastPayload();
        f.update(null);
        assert.match(f.root.textContent, /No approval request/);
        f.update(request('four-eyes-A'));
        f.comment().value = 'New selection comment'; f.comment().fire('input');
        f.respond({ok: false, operation_id: payload.operation_id, error: 'Old selection error'}); await flush();
        assert.equal(f.comment().value, 'New selection comment');
        assert.equal(f.message(), '', 'an old selection epoch cannot overwrite a fresh A selection');
    },
    async decision_detached_input_after_reselect() {
        const a = request('four-eyes-A'), f = fixture('approval_decision_actions_studio1_v0103', a);
        const detached = f.comment();
        f.update(request('four-eyes-B'));
        f.update(a);
        f.comment().value = 'Fresh A comment'; f.comment().fire('input');
        detached.value = 'Obsolete A input'; detached.fire('input');
        f.button('Reject').fire('click');
        assert.equal(f.lastPayload().comment, 'Fresh A comment', 'old A input cannot mutate a new A selection');
    },
    async decision_wrong_request() {
        const f = fixture('approval_decision_actions_studio1_v0103', request('four-eyes-A'));
        f.comment().value = 'A comment'; f.comment().fire('input');
        f.button('Reject').fire('click');
        f.respond(success(f.lastPayload(), 'four-eyes-B')); await flush();
        assert.match(f.message(), /status unknown/);
        assert.equal(f.comment().value, 'A comment');
        assert.equal(f.events.some(event => event.payload['click.value']), false);
    }
};
(async () => {
    const name = process.argv[2];
    assert.ok(cases[name], 'known regression case');
    await cases[name]();
    console.log(name + ': ok');
})().catch(error => { console.error(error); process.exitCode = 1; });
