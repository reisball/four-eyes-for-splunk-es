/* Full-width Dashboard Studio editor for one multiline SPL token. */
(function (factory) {
    "use strict";
    var api = factory();
    if (typeof module === "object" && module.exports) module.exports = api;
    else api.boot();
}(function () {
    "use strict";

/* BEGIN shared SPL editor — scripts/spl_editor.js is the source of truth. */
function createSplEditor(parent, options) {
    "use strict";
    function el(tag, cls, text) {
        var n = document.createElement(tag); if (cls) n.className = cls;
        if (text !== undefined) n.textContent = text; return n;
    }
    var style = el("style");
    style.textContent = ".spl-editor{position:relative;width:100%;min-width:0;background:#fcfdfe;border:1px solid #ccd6df;border-radius:4px;overflow:hidden}.spl-editor .spl-code{position:relative;height:260px;min-height:200px;overflow:hidden}.spl-editor.expanded .spl-code{height:480px}.spl-editor pre,.spl-editor textarea{font:14px/24px Consolas,'DejaVu Sans Mono',monospace!important;tab-size:4;letter-spacing:0!important;border:0!important;border-radius:0!important;margin:0!important;white-space:pre!important;overflow-wrap:normal!important;word-break:normal!important;box-sizing:border-box!important;padding:14px 16px 14px 56px!important}.spl-editor pre{position:absolute;inset:0;pointer-events:none;overflow:hidden;color:#273849}.spl-editor textarea{position:relative;display:block;width:100%!important;min-width:0!important;max-width:100%!important;height:100%!important;min-height:0!important;background:transparent!important;color:transparent!important;caret-color:#18384f;resize:none!important;-webkit-text-fill-color:transparent}.spl-editor textarea::selection{background:#b4d5ef88}.spl-editor textarea:focus{outline:2px solid #0b74bd;outline-offset:-2px}.spl-lines{position:absolute;top:0;left:0;width:45px;height:100%;overflow:hidden;background:#f1f5f8;border-right:1px solid #e1e7ed;pointer-events:none}.spl-lines div{padding:14px 8px;font:11px/24px Consolas,monospace;color:#84939e;white-space:pre;text-align:right}.spl-command{color:#006e98;font-weight:bold}.spl-string{color:#926112}.spl-macro{color:#7545a3}.spl-number{color:#b45129}.spl-foot{display:flex;justify-content:space-between;gap:12px;padding:7px 12px;border-top:1px solid #dde5eb;font:11px/1.5 Arial,sans-serif;color:#647785}.spl-foot button{font:11px Arial,sans-serif;padding:2px 8px;border:0;color:#146ba6;background:transparent;cursor:pointer}@media(forced-colors:active){.spl-editor textarea{color:CanvasText!important;-webkit-text-fill-color:CanvasText}.spl-editor pre{visibility:hidden}}";
    parent.appendChild(style);
    var shell = el("div","spl-editor"), code = el("div","spl-code"), highlight = el("pre"),
        textarea = el("textarea"), gutter = el("div","spl-lines"), numbers = el("div"),
        foot = el("div","spl-foot"), position = el("span"), expand = el("button","","Expand editor");
    textarea.setAttribute("aria-label", options.label || "SPL search");
    textarea.setAttribute("spellcheck","false"); textarea.setAttribute("wrap","off"); textarea.setAttribute("cols","1");
    textarea.setAttribute("autocapitalize","off"); textarea.setAttribute("autocomplete","off");
    highlight.setAttribute("aria-hidden","true"); gutter.setAttribute("aria-hidden","true");
    expand.type = "button"; expand.setAttribute("aria-expanded","false");
    textarea.value = options.value || "";
    code.appendChild(highlight); code.appendChild(textarea); gutter.appendChild(numbers); code.appendChild(gutter);
    foot.appendChild(position); foot.appendChild(expand); shell.appendChild(code); shell.appendChild(foot); parent.appendChild(shell);
    function paint() {
        highlight.textContent = "";
        var value = textarea.value, re = /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60[^\x60]*\x60|\b(?:index|sourcetype|search|stats|tstats|where|eval|lookup|inputlookup|table|fields|sort|head|bin|rex|spath|dedup|rename|timechart|eventstats|streamstats|join|append|AS|BY|OUTPUT|OUTPUTNEW)\b|\b\d+(?:\.\d+)?\b)/gi, match, last = 0;
        while ((match = re.exec(value))) {
            highlight.appendChild(document.createTextNode(value.slice(last, match.index)));
            var part = match[0], cls = /^["']/.test(part) ? "spl-string" : part[0] === "\x60" ? "spl-macro" : /^\d/.test(part) ? "spl-number" : "spl-command";
            highlight.appendChild(el("span",cls,part)); last = re.lastIndex;
        }
        highlight.appendChild(document.createTextNode(value.slice(last) + "\n"));
        numbers.textContent = value.split("\n").map(function (_, i) { return i + 1; }).join("\n");
        sync(); cursor();
    }
    function sync() { highlight.scrollTop = textarea.scrollTop; highlight.scrollLeft = textarea.scrollLeft; gutter.scrollTop = textarea.scrollTop; }
    function cursor() {
        var start = textarea.value.slice(0,textarea.selectionStart).split("\n");
        position.textContent = "Line " + start.length + ", column " + (start[start.length - 1].length + 1) + (options.onRun ? " · Ctrl+Enter: Test search" : "");
    }
    function changed() { paint(); if (options.onChange) options.onChange(textarea.value); }
    textarea.addEventListener("input",changed);
    textarea.addEventListener("scroll",sync);
    ["click","keyup","select"].forEach(function (name) { textarea.addEventListener(name,cursor); });
    textarea.addEventListener("keydown",function (e) {
        if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && options.onRun) { e.preventDefault(); options.onRun(); }
        // Tab and Shift+Tab retain native focus navigation; never edit SPL.
    });
    expand.addEventListener("click",function () {
        var on = shell.classList.toggle("expanded");
        expand.textContent = on ? "Collapse editor" : "Expand editor";
        expand.setAttribute("aria-expanded",String(on));
        if(options.onExpand)options.onExpand(on);
    });
    if(options.expanded){shell.classList.add("expanded");expand.textContent="Collapse editor";expand.setAttribute("aria-expanded","true");}
    paint();
    return {textarea:textarea, setValue:function(value){textarea.value=value;paint();},
        insert:function(fragment){
            var begin=textarea.selectionStart,end=textarea.selectionEnd;
            var prefix=begin && textarea.value[begin-1]!=="\n" ? "\n" : "";
            var suffix=end<textarea.value.length && textarea.value[end]!=="\n" ? "\n" : "";
            textarea.setRangeText(prefix+fragment+suffix,begin,end,"end");
            changed(); textarea.focus();
        }};
}
/* END shared SPL editor */

    var state = {importEpoch: 0, api: null, value: "", dirty: false, mounted: false, editor: null, timer: null, widthObserver: null};
    var STORAGE_KEY = "four_eyes.creator.0.10.3.spl";

    function important(element, property, value) {
        if (element && element.style && typeof element.style.setProperty === "function") {
            element.style.setProperty(property, value, "important");
        }
    }

    function fitEditorWidth(root, shell, textarea) {
        [document.documentElement, document.body, root, shell].forEach(function (element) {
            important(element, "display", "block");
            important(element, "width", "100%");
            important(element, "inline-size", "100%");
            important(element, "min-width", "0");
            important(element, "max-width", "none");
            important(element, "box-sizing", "border-box");
        });
        important(textarea, "display", "block");
        important(textarea, "width", "100%");
        important(textarea, "inline-size", "100%");
        important(textarea, "min-width", "0");
        important(textarea, "max-width", "100%");
        important(textarea, "box-sizing", "border-box");
        if (textarea) textarea.setAttribute("cols", "1");
    }

    function observeEditorWidth(root, shell, textarea) {
        var resize = function () { fitEditorWidth(root, shell, textarea); };
        resize();
        if (state.widthObserver && typeof state.widthObserver.disconnect === "function") {
            state.widthObserver.disconnect();
        }
        state.widthObserver = null;
        if (typeof globalThis.ResizeObserver === "function") {
            state.widthObserver = new globalThis.ResizeObserver(resize);
            state.widthObserver.observe(root);
        }
        if (typeof globalThis.requestAnimationFrame === "function") {
            globalThis.requestAnimationFrame(resize);
        }
    }

    function storage(candidate) {
        if (candidate) return candidate;
        try { return globalThis.sessionStorage; } catch (ignore) { return null; }
    }
    function persistDraft(value, pending, candidate) {
        var target = storage(candidate);
        try { if (target) target.setItem(STORAGE_KEY, JSON.stringify({value:String(value == null ? "" : value), pending:pending === true, importEpoch:state.importEpoch})); } catch (ignore) {}
    }
    function restoreDraft(candidate) {
        var target = storage(candidate), parsed;
        try { parsed = target && target.getItem(STORAGE_KEY); parsed = parsed ? JSON.parse(parsed) : null; } catch (ignore) { return null; }
        return parsed && typeof parsed.value === "string" && typeof parsed.pending === "boolean" ? parsed : null;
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

    function emit(value) {
        if (!state.api || typeof state.api.triggerDrilldown !== "function") return;
        state.api.triggerDrilldown({
            action: "custom.click",
            payload: {"click.value": value},
            originalEvent: {type: "click"}
        });
    }

    function flushDraft(value) {
        if (state.timer) { clearTimeout(state.timer); state.timer = null; }
        state.value = String(value == null ? "" : value);
        persistDraft(state.value, false);
        state.dirty = false;
        emit(state.value);
        var status = document.getElementById("state");
        if (status) status.textContent = "SPL transferred to dashboard – not yet submitted";
    }
    function queueEmit(value) {
        persistDraft(value, true); // synchronous survival boundary before any tab unmount
        if (state.timer) clearTimeout(state.timer);
        state.timer = setTimeout(function () { flushDraft(value); }, 250);
    }

    function render() {
        var root = document.getElementById("root");
        if (!root) return;
        root.textContent = "";
        root.innerHTML = '<style>' +
            'html,body,#root{position:relative;display:block;margin:0;width:100%!important;max-width:none!important;min-width:0;min-height:100%;overflow-x:hidden;font-family:"Splunk Platform Sans",Arial,sans-serif;color:#171d21}*{box-sizing:border-box}' +
            '.editor{width:100%!important;max-width:none!important;min-width:0;min-height:320px;height:auto;display:flex;align-items:stretch;flex-direction:column;padding:10px 14px}.hint{margin:0 0 8px;color:#59636d;font-size:12px}' +
            'textarea{display:block;align-self:stretch;inline-size:100%!important;width:100%!important;min-inline-size:0;min-width:0;max-inline-size:100%;max-width:100%;min-height:240px;height:clamp(240px,36vh,520px);padding:12px;border:1px solid #8f989f;border-radius:6px;background:#fbfcfd;resize:vertical;font:13px/1.5 "Splunk Platform Mono",Consolas,monospace}' +
            'textarea:focus,button:focus{outline:2px solid #0b6a88;outline-offset:2px}.actions{display:flex;justify-content:flex-start;align-items:center;gap:10px;margin-top:7px;min-height:18px}' +
            '.state{color:#59636d;font-size:12px}' +
            '</style><div class="editor"><p class="hint">SPL is transferred to the dashboard after a short pause in typing. This is not a server-side draft; inputs may be lost when leaving the page.</p>' +
            '<textarea id="spl" aria-label="Detection SPL search" placeholder="index=… | …" spellcheck="false"></textarea>' +
            '<div class="actions"><span id="state" class="state" role="status" aria-live="polite"></span></div></div>';
        var shell = root.querySelector(".editor"), textarea = document.getElementById("spl"), status = document.getElementById("state");
        var host=document.createElement("div"); textarea.replaceWith(host);
        state.editor=createSplEditor(host,{value:state.value,label:"Detection SPL search",onChange:function(value){
            state.value=value;state.dirty=true;status.textContent="Transferring SPL to dashboard …";queueEmit(value);
        }});
        textarea=state.editor.textarea;textarea.id="spl";
        observeEditorWidth(root, shell, textarea);
        textarea.value = state.value;
        textarea.addEventListener("blur", function () { if (state.dirty) flushDraft(textarea.value); });
        state.mounted = true;
    }

    function receive(next) {
        var row = firstRow(next);
        if (!row) return;
        var epoch=Number(row.import_epoch || 0);
        if(epoch < state.importEpoch) return;
        var imported=epoch > state.importEpoch;
        if(imported){if(state.timer)clearTimeout(state.timer);state.timer=null;state.dirty=false;state.importEpoch=epoch;}
        if(state.dirty) return;
        var source = row.editor_value || "", restored = restoreDraft();
        if (!imported && restored && Number(restored.importEpoch || 0) === epoch && restored.pending && restored.value !== source) {
            state.value = restored.value; state.dirty = true;
            if (!state.mounted) render();
            flushDraft(state.value);
            return;
        }
        state.value = source;
        persistDraft(state.value, false);
        if (!state.mounted) render();
        else {
            var textarea = document.getElementById("spl");
            if (textarea && (imported || document.activeElement !== textarea)) state.editor.setValue(state.value);
        }
    }

    function boot() {
        var api = globalThis.DashboardExtensionAPI;
        if (!api || !document.getElementById("root")) { setTimeout(boot, 25); return; }
        state.api = api;
        if (typeof globalThis.addEventListener === "function") {
            globalThis.addEventListener("pagehide", function () { if (state.dirty) flushDraft(state.value); });
            globalThis.addEventListener("beforeunload", function () { if (state.dirty) flushDraft(state.value); });
        }
        if (typeof api.addDataSourcesListener === "function") api.addDataSourcesListener(receive);
        try { if (typeof api.getDataSources === "function") receive(api.getDataSources()); } catch (ignore) {}
        if (!state.mounted) render();
    }

    return {firstRow: firstRow, persistDraft: persistDraft, restoreDraft: restoreDraft, flushDraft: flushDraft, queueEmit: queueEmit, fitEditorWidth: fitEditorWidth, boot: boot};
}));
