/* Narrow Dashboard Studio editor for one JSON-encoded key/value token. */
(function (factory) {
    "use strict";
    var api = factory();
    if (typeof module === "object" && module.exports) module.exports = api;
    else api.boot();
}(function () {
    "use strict";

    var state = {importEpoch: 0, api: null, kind: "additional", rows: [{key: "", value: ""}], dirty: false, timer: null};
    var STORAGE_PREFIX = "four_eyes.creator.0.10.3.rows.";

    function storage(candidate) { if (candidate) return candidate; try { return globalThis.sessionStorage; } catch (ignore) { return null; } }
    function persistDraft(kind, rows, pending, candidate) {
        var target = storage(candidate);
        try { if (target) target.setItem(STORAGE_PREFIX + kind, JSON.stringify({rows:rows, pending:pending === true, importEpoch:state.importEpoch})); } catch (ignore) {}
    }
    function restoreDraft(kind, candidate) {
        var target = storage(candidate), parsed;
        try { parsed = target && target.getItem(STORAGE_PREFIX + kind); parsed = parsed ? JSON.parse(parsed) : null; } catch (ignore) { return null; }
        return parsed && Array.isArray(parsed.rows) && typeof parsed.pending === "boolean" ? parsed : null;
    }

    function firstRow(sourceState) {
        var sources = sourceState && (sourceState.dataSources || sourceState);
        if (sources && sources.dataSources) sources = sources.dataSources;
        var primary = sources && sources.primary && sources.primary.data;
        if (!primary || !primary.fields) return null;
        var row = {}, fields = primary.fields || [], columns = primary.columns || [];
        fields.forEach(function (field, index) {
            var name = field && field.name ? field.name : field;
            row[name] = String((columns[index] || [""])[0] == null ? "" : (columns[index] || [""])[0]);
        });
        return row;
    }

    function parseRows(text) {
        var rows;
        try { rows = JSON.parse(text || "[]"); }
        catch (error) { throw new Error("The saved rows are invalid: " + error.message); }
        if (!Array.isArray(rows)) throw new Error("Rows must be a list.");
        rows = rows.map(function (row) {
            if (!row || typeof row !== "object" || Array.isArray(row)) throw new Error("Each row must be an object.");
            if (Object.prototype.hasOwnProperty.call(row, "entity") || Object.prototype.hasOwnProperty.call(row, "score") || Object.prototype.hasOwnProperty.call(row, "type")) return {entity: String(row.entity == null ? "" : row.entity), score: String(row.score == null ? "" : row.score), type: String(row.type == null ? "" : row.type), message: String(row.message == null ? "" : row.message)};
            return {key: String(row.key == null ? "" : row.key), value: String(row.value == null ? "" : row.value)};
        });
        return rows.length ? rows : [{key: "", value: ""}];
    }

    function emit() {
        if (!state.api || typeof state.api.triggerDrilldown !== "function") return;
        state.api.triggerDrilldown({
            action: "custom.click",
            payload: {"click.value": JSON.stringify(state.rows)},
            originalEvent: {type: "click"}
        });
    }

    function flushDraft() {
        if (state.timer) { clearTimeout(state.timer); state.timer = null; }
        persistDraft(state.kind, state.rows, false);
        state.dirty = false;
        emit();
    }
    function queueEmit() {
        persistDraft(state.kind, state.rows, true); // synchronous survival boundary
        if (state.timer) clearTimeout(state.timer);
        state.timer = setTimeout(flushDraft, 250);
    }

    function node(tag, attrs, text) {
        var element = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (name) { element.setAttribute(name, attrs[name]); });
        if (text !== undefined) element.textContent = text;
        return element;
    }

    function render(message, error) {
        var root = document.getElementById("root");
        if (!root) return;
        root.textContent = "";
        var style = node("style");
        style.textContent = 'html,body,#root{margin:0;width:100%!important;min-width:0!important;max-width:100%;height:100%;font-family:"Splunk Platform Sans",Arial,sans-serif;color:#171d21}*{box-sizing:border-box}' +
            '.editor{width:100%;min-width:0;height:100%;display:flex;flex-direction:column;padding:9px 14px}.hint{margin:0 0 7px;color:#59636d;font-size:12px;line-height:1.35}.rows{flex:1;min-width:0;min-height:0;overflow:auto;padding:2px}' +
            '.editor .row{display:grid;width:100%;min-width:0;max-width:100%;grid-template-columns:minmax(0,1fr) minmax(0,2fr) 34px;gap:7px;margin:0 0 7px}' +
            '.editor .row::before,.editor .row::after{content:none;display:none}' +
            '.editor .row>input,.editor .row>button{width:100%;min-width:0;max-width:100%;margin:0}' +
            '.editor .row.entity{grid-template-columns:minmax(0,2fr) minmax(0,1fr) minmax(0,1fr) minmax(0,2fr) 38px}' +
            'input{min-width:0;width:100%;padding:7px 9px;border:1px solid #8f989f;border-radius:6px;background:#fbfcfd}input:focus,button:focus{outline:2px solid #0b6a88;outline-offset:2px}' +
            'button{border:1px solid #7a858e;border-radius:5px;background:#fff;padding:7px 11px;cursor:pointer}.remove{font-size:17px;padding:2px}' +
            '.actions{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-top:6px}.right{display:flex;align-items:center;gap:10px}.state{font-size:12px;color:#59636d}.state.error{color:#a3211f}.primary{border:0;background:#006d9c;color:#fff;font-weight:700}' +
            '@media(max-width:700px){.editor .row{grid-template-columns:minmax(0,1fr) minmax(0,1fr) 38px}.editor .row.entity{grid-template-columns:minmax(0,1fr) minmax(0,1fr) 38px}.editor .row.entity .remove{grid-column:3;grid-row:1 / span 2}.actions{align-items:stretch;flex-direction:column}.right{justify-content:space-between}}';
        root.appendChild(style);
        var editor = node("div", {"class": "editor"});
        var hints = {annotation: "Additional framework annotations; values may contain JSON.", entity: "Intermediate entities: field, numeric score, and type are required. Provide a message per row or use the default risk message.", threat: "Threat objects are optional. Each populated row requires a field and type, for example dest / system.", additional: "Optional legacy metadata. Prefer the labeled detection fields; unknown or duplicate keys are rejected."};
        editor.appendChild(node("p", {"class": "hint"}, hints[state.kind] || hints.additional));
        var rows = node("div", {"class": "rows", "aria-label": "Repeatable fields"});
        state.rows.forEach(function (row, index) {
            var line = node("div", {"class": "row" + (state.kind === "entity" ? " entity" : "")});
            var controls = [];
            if (state.kind === "entity") {
                [["Field (required)", "entity"], ["Score (required)", "score"], ["Type (required)", "type"], ["Message (or default)", "message"]].forEach(function (spec) {
                    var input = node("input", {"aria-label": spec[0] + " " + (index + 1), "placeholder": spec[0]});
                    input.value = row[spec[1]] || "";
                    input.addEventListener("input", function () { row[spec[1]] = input.value; state.dirty = true; queueEmit(); });
                    input.addEventListener("blur", function () { if (state.dirty) flushDraft(); });
                    controls.push(input);
                });
            } else {
                var keyLabel = state.kind === "threat" ? "Threat object field" : "Key";
                var valueLabel = state.kind === "threat" ? "Threat object type" : "Value";
                [[keyLabel, "key"], [valueLabel, "value"]].forEach(function (spec) {
                    var input = node("input", {"aria-label": spec[0] + " " + (index + 1), "placeholder": spec[0]});
                    input.value = row[spec[1]] || "";
                    input.addEventListener("input", function () { row[spec[1]] = input.value; state.dirty = true; queueEmit(); });
                    input.addEventListener("blur", function () { if (state.dirty) flushDraft(); });
                    controls.push(input);
                });
            }
            var remove = node("button", {"type": "button", "class": "remove", "aria-label": "Remove row"}, "−");
            remove.addEventListener("click", function () { state.rows.splice(index, 1); if (!state.rows.length) state.rows.push(state.kind === "entity" ? {entity:"",score:"",type:""} : {key: "", value: ""}); state.dirty = true; queueEmit(); render(); });
            controls.forEach(function (control) { line.appendChild(control); }); line.appendChild(remove); rows.appendChild(line);
        });
        editor.appendChild(rows);
        var actions = node("div", {"class": "actions"});
        var add = node("button", {"type": "button"}, "+ Add row");
        add.addEventListener("click", function () { state.rows.push(state.kind === "entity" ? {entity:"",score:"",type:""} : {key: "", value: ""}); state.dirty = true; queueEmit(); render(); });
        var right = node("div", {"class": "right"});
        var status = node("span", {"class": "state" + (error ? " error" : ""), "role": "status", "aria-live": "polite"}, message || (state.dirty ? "Saving draft …" : "Draft saved"));
        right.appendChild(status); actions.appendChild(add); actions.appendChild(right); editor.appendChild(actions); root.appendChild(editor);
    }

    function receive(next) {
        var row = firstRow(next);
        if (!row) return;
        var epoch=Number(row.import_epoch || 0);
        if(epoch < state.importEpoch) return;
        var imported=epoch > state.importEpoch;
        if(imported){if(state.timer)clearTimeout(state.timer);state.timer=null;state.dirty=false;state.importEpoch=epoch;}
        var nextKind = ["annotation", "entity", "threat"].indexOf(row.editor_kind) >= 0 ? row.editor_kind : "additional";
        if (state.dirty && state.kind === nextKind) return;
        state.kind = nextKind;
        var restored = restoreDraft(state.kind), source = row.editor_value || "[]";
        try {
            if (!imported && restored && Number(restored.importEpoch || 0) === epoch && restored.pending && JSON.stringify(restored.rows) !== source) {
                state.rows = parseRows(JSON.stringify(restored.rows)); state.dirty = true; render(); flushDraft();
            } else {
                state.rows = parseRows(source); state.dirty = false; persistDraft(state.kind, state.rows, false); render();
            }
        } catch (error) { render(error.message, true); }
    }

    function boot() {
        var api = globalThis.DashboardExtensionAPI;
        if (!api || !document.getElementById("root")) { setTimeout(boot, 25); return; }
        state.api = api;
        if (typeof globalThis.addEventListener === "function") {
            globalThis.addEventListener("pagehide", function () { if (state.dirty) flushDraft(); });
            globalThis.addEventListener("beforeunload", function () { if (state.dirty) flushDraft(); });
        }
        if (typeof api.addDataSourcesListener === "function") api.addDataSourcesListener(receive);
        try { if (typeof api.getDataSources === "function") receive(api.getDataSources()); } catch (ignore) {}
        if (!document.getElementById("root").children.length) render();
    }

    return {parseRows: parseRows, firstRow: firstRow, persistDraft: persistDraft, restoreDraft: restoreDraft, flushDraft: flushDraft, queueEmit: queueEmit, boot: boot};
}));
