/* Independent-mount regression harness: real base-loader JS, synthetic Studio data, no live service. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const loader = path.resolve(__dirname, '../app/four_eyes_for_splunk_es/appserver/static/visualizations/creator_base_loader_studio1_v0103/visualization.js');
const code = fs.readFileSync(loader, 'utf8');
const base = JSON.parse(fs.readFileSync(0, 'utf8')).base;
const firstHash = 'a'.repeat(64), secondHash = 'b'.repeat(64);

function row(extra) {
    return Object.assign({
        selected: '1', change_type: 'update', bound_base_request_id: '',
        base_request_id: 'four-eyes-base-1', base_candidate_hash: firstHash,
        detection_id: base.id, detection_name: base.name, base_version: String(base.version),
        status: 'approved', release_status: 'released', active_check: 'active',
        version_state: 'active', eligible_for_submit: 'true', candidate_model: JSON.stringify(base)
    }, extra || {});
}
function source(data) {
    const fields = Object.keys(data);
    return {data: {fields, columns: fields.map(key => [data[key]])}};
}
function tokens(event) {
    const result = {};
    Object.keys(event.payload).forEach(key => { result[key.replace(/^click\./, '')] = event.payload[key]; });
    return result;
}
/* Every mount runs the visualization in its own realm, so no in-memory state
   carries over: this is a remounted panel, not another event in one instance. */
function mount(current, dashboard) {
    const root = {state: {textContent: ''}, querySelector: () => root.state};
    Object.defineProperty(root, 'innerHTML', {set(value) { root.html = String(value); }});
    const events = [];
    let listener = null;
    const api = {
        addDataSourcesListener: handler => { listener = handler; },
        getDataSources: () => ({primary: current ? source(current) : {}}),
        triggerDrilldown: event => {
            events.push(event);
            // The dashboard applies emitted tokens exactly as the Studio event handler does.
            if (dashboard) Object.assign(dashboard, tokens(event));
        }
    };
    vm.runInNewContext(code, {
        document: {getElementById: id => (id === 'root' ? root : null)},
        DashboardExtensionAPI: api, setTimeout: () => 1
    });
    return {
        status: () => root.state.textContent,
        emitted: () => events.map(tokens),
        imports: () => events.map(tokens).filter(event => 'import_epoch' in event),
        deliver(next) { current = next; listener({primary: source(next)}); }
    };
}

const cases = {
    /* The reported defect: a remount of an unchanged, already bound base. */
    remount_of_bound_base_preserves_edits() {
        const edited = {name: 'Edited name', search: 'index=edited | stats count by user', import_epoch: '1700000000000'};
        const dashboard = Object.assign({bound_base_request_id: 'four-eyes-base-1'}, edited);
        const bound = row({bound_base_request_id: 'four-eyes-base-1'});
        ['first mount', 'second mount'].forEach(attempt => {
            const panel = mount(bound, dashboard);
            panel.deliver(bound);
            assert.deepEqual(panel.emitted(), [], attempt + ' must not write tokens for an already bound base');
            assert.match(panel.status(), /fully loaded and bound/, attempt + ' reports the bound base');
        });
        assert.equal(dashboard.name, edited.name);
        assert.equal(dashboard.search, edited.search);
        assert.equal(dashboard.import_epoch, edited.import_epoch);
    },
    /* A mount whose selection search has not returned yet must not decide anything. */
    mount_before_results_preserves_binding() {
        const dashboard = {bound_base_request_id: 'four-eyes-base-1', search: 'index=edited'};
        const panel = mount(null, dashboard);
        panel.deliver(row({bound_base_request_id: 'four-eyes-base-1'}));
        assert.deepEqual(panel.emitted(), []);
        assert.equal(dashboard.search, 'index=edited');
    },
    unbound_selection_imports_exactly_once() {
        const dashboard = {};
        const panel = mount(row(), dashboard);
        const imported = panel.imports();
        assert.equal(imported.length, 1);
        assert.equal(imported[0].name, base.name);
        assert.equal(imported[0].search, base.search);
        assert.equal(imported[0].bound_base_request_id, 'four-eyes-base-1');
        assert.equal(imported[0].base_candidate_hash, firstHash);
        assert.ok(imported[0].import_epoch);
        panel.deliver(row({bound_base_request_id: 'four-eyes-base-1'}));
        panel.deliver(row({bound_base_request_id: 'four-eyes-base-1'}));
        assert.equal(panel.imports().length, 1, 'the applied binding must not import again');
    },
    different_selection_imports_exactly_once() {
        const dashboard = {bound_base_request_id: 'four-eyes-base-1'};
        const panel = mount(row({bound_base_request_id: 'four-eyes-base-1'}), dashboard);
        assert.deepEqual(panel.emitted(), []);
        const selected = {base_request_id: 'four-eyes-base-2', base_candidate_hash: secondHash};
        panel.deliver(row(Object.assign({bound_base_request_id: 'four-eyes-base-1'}, selected)));
        const imported = panel.imports();
        assert.equal(imported.length, 1);
        assert.equal(imported[0].bound_base_request_id, 'four-eyes-base-2');
        assert.equal(imported[0].base_candidate_hash, secondHash);
        panel.deliver(row(Object.assign({bound_base_request_id: 'four-eyes-base-2'}, selected)));
        assert.equal(panel.imports().length, 1);
    },
    changed_base_content_imports_exactly_once() {
        const panel = mount(row({bound_base_request_id: 'four-eyes-base-1'}), {});
        panel.deliver(row({bound_base_request_id: 'four-eyes-base-1', base_candidate_hash: secondHash}));
        const imported = panel.imports();
        assert.equal(imported.length, 1);
        assert.equal(imported[0].base_candidate_hash, secondHash);
        panel.deliver(row({bound_base_request_id: 'four-eyes-base-1', base_candidate_hash: secondHash}));
        assert.equal(panel.imports().length, 1);
    },
    cleared_binding_is_imported_again() {
        [{change_type: 'create'}, {candidate_model: ''}].forEach(change => {
            const panel = mount(row({bound_base_request_id: 'four-eyes-base-1'}), {});
            panel.deliver(row(Object.assign({bound_base_request_id: 'four-eyes-base-1'}, change)));
            const cleared = panel.emitted();
            assert.equal(cleared.length, 1);
            assert.equal(cleared[0].bound_base_request_id, '');
            assert.equal(cleared[0].imported_definition, '');
            // The cleared token has not reached the chain search yet; the base must return.
            panel.deliver(row({bound_base_request_id: 'four-eyes-base-1'}));
            assert.equal(panel.imports().length, 1);
        });
    }
};

const name = process.argv[2];
if (!Object.prototype.hasOwnProperty.call(cases, name)) {
    console.error('Unknown case: ' + name);
    process.exit(2);
}
cases[name]();
console.log(name + ': ok');
