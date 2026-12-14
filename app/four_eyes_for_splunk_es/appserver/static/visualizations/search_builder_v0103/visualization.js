/* Four Eyes SPL Workshop: editor-first Studio workflow. */
(function (factory) {
    "use strict";

    var api = factory();
    if (typeof module === "object" && module.exports) {
        module.exports = api;
    } else {
        api.boot();
    }
}(function () {
    "use strict";

/* App-owned Studio action bridge. Embedded verbatim in each isolated visualization. */
function createActionTransport(getApi) {
    "use strict";
    // Complete UTF-8 JSON envelope, including candidate and optional update base.
    var maxEnvelopeBytes = 8 * 1024 * 1024;
    var maxEncoded = 4 * Math.ceil(maxEnvelopeBytes / 3);
    var pending = null;
    function emit(encoded) {
        var api = getApi();
        if (!api || typeof api.triggerDrilldown !== "function") throw new Error("Studio action transport is unavailable.");
        api.triggerDrilldown({action: "custom.click", payload: {"click.action_payload": encoded}, originalEvent: {type: "click"}});
    }
    function finish(error, body) {
        if (!pending) return;
        var item = pending; pending = null;
        clearTimeout(item.timer);
        // Only our private namespace changes. The action is never a URL/form token.
        try { emit(""); } catch (ignore) {}
        if (error) item.reject(new Error(error + " · Operation: " + item.id));
        else item.resolve(body);
    }
    function send(operation, payload) {
        return new Promise(function (resolve, reject) {
            if (pending) { reject(new Error("An operation is already in progress.")); return; }
            var id = payload.operation_id;
            try {
                if (!/^op-[A-Za-z0-9_-]{8,96}$/.test(id)) throw new Error("A valid operation ID is required.");
                var bytes = new TextEncoder().encode(JSON.stringify({operation: operation, payload: payload}));
                if (bytes.length > maxEnvelopeBytes) throw new Error("Action payload is too large (maximum 8 MiB of UTF-8 including the base model).");
                var binary = "";
                bytes.forEach(function (b) { binary += String.fromCharCode(b); });
                var encoded = btoa(binary);
                if (encoded.length > maxEncoded) throw new Error("Action payload is too large.");
                pending = {id: id, resolve: resolve, reject: reject, timer: null};
                pending.timer = setTimeout(function () {
                    finish("No confirmed response after 120 seconds; status unknown. Check the operation in the system log; do not resubmit automatically.");
                }, 120000);
                emit(encoded);
            } catch (error) {
                if (pending) finish(error.message);
                else reject(new Error(error.message + " · Operation: " + id));
            }
        });
    }
    function receive(next) {
        if (!pending) return;
        var sources = next && (next.dataSources || next);
        if (sources && sources.dataSources) sources = sources.dataSources;
        var source = sources && sources.action;
        var data = source && source.data;
        if (!data || !Array.isArray(data.fields)) return;
        var names = data.fields.map(function (f) { return f && f.name || f; });
        var oi = names.indexOf("four_eyes_operation_id"), ri = names.indexOf("four_eyes_action_result");
        if (oi < 0 || ri < 0) return;
        var ids = data.columns[oi] || [], results = data.columns[ri] || [];
        for (var i = 0; i < ids.length && pending; i++) {
            if (ids[i] !== pending.id) continue; // Old/cached/unrelated jobs cannot complete this action.
            try {
                var body = JSON.parse(results[i]);
                if (!body || body.operation_id !== pending.id || typeof body.ok !== "boolean") throw new Error("Invalid server response; status unknown.");
                if (!body.ok) { finish(body.error || "Action failed; status unknown."); return; }
                finish(null, body);
            } catch (error) { finish("Invalid server response; status unknown."); }
        }
    }
    return {send: send, receive: receive};
}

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

    var actionTransport = createActionTransport(function () {
        return state.api ? {triggerDrilldown: dispatch} : null;
    });
    var lastTokens={"click.preview_query":'| makeresults | eval Message="Test the search to see results."',"click.earliest":"-24h@h","click.latest":"now","click.refresh":"0"};
    function dispatch(event) {
        Object.keys(lastTokens).forEach(function(key){if(Object.prototype.hasOwnProperty.call(event.payload,key))lastTokens[key]=event.payload[key];else event.payload[key]=lastTokens[key];});
        if(!Object.prototype.hasOwnProperty.call(event.payload,"click.action_payload"))event.payload["click.action_payload"]="";
        state.api.triggerDrilldown(event);
    }

    var state = {
        cursor: null, expanded: false,
        screen: "edit", reason: "", dirty: false, library: true, libraryTab: "Macros", filter: "", lookup: "", period: "-24h@h", previewSearch: "",
        api: null,
        sources: null,
        baseId: "",
        loadedDraft: "",
        pendingDraft: "",
        pendingDetection: "",
        lastDetection: null,
        lastDraft: null,
        search: "",
        selectedMacros: [],
        selectedLookups: [],
        busy: false,
        message: "",
        error: false,
        widthObserver: null
    };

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

    // Retain the exported identifier for compatibility; never prefill lab searches.
    var WINDOWS_EXAMPLE = "";

    function clean(value) {
        return String(value == null ? "" : value).trim();
    }

    function sourceRows(sourceState, name) {
        var sources = sourceState && (sourceState.dataSources || sourceState);
        if (sources && sources.dataSources) {
            sources = sources.dataSources;
        }
        var data = sources && sources[name] && sources[name].data;
        if (!data || !data.fields) {
            return [];
        }
        var fields = (data.fields || []).map(function (field) {
            return field && field.name ? field.name : field;
        });
        var columns = data.columns || [];
        var count = columns.reduce(function (maximum, column) {
            return Math.max(maximum, (column || []).length);
        }, 0);
        var rows = [];
        for (var rowIndex = 0; rowIndex < count; rowIndex += 1) {
            var row = {};
            fields.forEach(function (field, index) {
                var value = (columns[index] || [])[rowIndex];
                row[field] = String(value == null ? "" : value);
            });
            rows.push(row);
        }
        return rows;
    }

    function splitContext(sourceState) {
        var primary = sourceRows(sourceState, "primary");
        return {
            detections: primary.filter(function (row) { return row.row_kind === "detection"; }),
            versions: primary.filter(function (row) { return row.row_kind === "version"; }),
            macros: sourceRows(sourceState, "macros"),
            lookups: sourceRows(sourceState, "lookups"),
            drafts: primary.filter(function (row) { return row.row_kind === "draft"; }),
            contextError: (primary.find(function (row) { return row.row_kind === "error" || row.row_kind === "empty"; }) || {}).builder_error || "",
                carrier: sourceRows(sourceState, "carrier")[0] || {}
        };
    }

    function safeJsonList(value) {
        try {
            var parsed = JSON.parse(value || "[]");
            return Array.isArray(parsed) ? parsed : [];
        } catch (ignore) {
            return [];
        }
    }

    function macroFragment(name) {
        name = clean(name);
        if (!/^[A-Za-z0-9_.:-]{1,160}$/.test(name)) {
            throw new Error("Select a valid macro first.");
        }
        return "| `" + name + "`";
    }

    function lookupFragment(name, lookupField, eventField, outputs) {
        function field(value) {
            value = clean(value);
            if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/.test(value)) {
                throw new Error("Invalid field name.");
            }
            return value;
        }

        name = clean(name);
        if (!/^[A-Za-z0-9_.:-]{1,160}$/.test(name)) {
            throw new Error("Select a valid lookup first.");
        }
        var output = clean(outputs).split(/[\s,]+/).filter(Boolean).map(field);
        if (!output.length) {
            throw new Error("At least one output field is required.");
        }
        return "| lookup " + name + " " + field(lookupField) + " AS " + field(eventField) +
            " OUTPUT " + output.join(" ");
    }

    function appendLine(search, fragment) {
        return clean(search) ? String(search).replace(/\s+$/, "") + "\n" + fragment : fragment;
    }

    function selectedDetection(ctx) {
        return ctx.versions.concat(ctx.detections).find(function (item) {
            return item.base_request_id === state.baseId;
        }) || null;
    }

    function actionPayload(ctx) {
        var base = selectedDetection(ctx);
        return {
            base_request_id: state.baseId,
            base_candidate_hash: base ? base.base_candidate_hash : "",
            search: state.search,
            reason: clean(state.reason),
            selected_macros: state.selectedMacros,
            selected_lookups: state.selectedLookups
        };
    }

    function localePrefix(pathname) {
        var match = String(pathname || "").match(/^\/([A-Za-z]{2,3}(?:-[A-Za-z0-9]+)*)\//);
        return match ? "/" + match[1] : "";
    }

    function endpoint(path, pathname) {
        var locationPath = pathname;
        if (locationPath === undefined && typeof globalThis.location === "object") {
            locationPath = globalThis.location.pathname;
        }
        return localePrefix(locationPath) + "/splunkd/__raw/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval_action" + path;
    }

    function operationId() {
        try {
            if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") {
                return "op-" + globalThis.crypto.randomUUID().replace(/-/g, "");
            }
        } catch (ignore) {}
        return "op-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 18);
    }

    function requireReadBack(response, resource) {
        if (!response || !response.verification || response.verification.read_back !== true) {
            throw new Error("Server-side write verification for " + resource + " is missing; status unknown.");
        }
        if (resource === "Review request" && response.verification.queue_visible !== true) {
            throw new Error("The review request is not yet visible in the server-side approval queue; status unknown.");
        }
        return response;
    }

    function requestMessage(response, fallback) {
        var request = response && response.request || {};
        var identifier = clean(request._key) || "unknown";
        var status = clean(request.status) || "unknown";
        var release = clean(request.release_status) || "unknown";
        var prefix = response && response.created === false ?
            "No new review request; an identical request already exists." :
            (response.message || fallback);
        return prefix + " ID: " + identifier + " · Status: " + status + "/" + release;
    }

    function post(path, body) { return actionTransport.send(path === "/draft/save" ? "draft" : "builder_submit", body); }

    function emit(values) {
        if (!state.api || typeof state.api.triggerDrilldown !== "function") {
            return;
        }
        var payload = {};
        Object.keys(values || {}).forEach(function (key) {
            payload["click." + key] = values[key];
        });
        dispatch({
            action: "custom.click",
            payload: payload,
            originalEvent: {type: "click"}
        });
    }

    function node(tag, attributes, text) {
        var element = document.createElement(tag);
        Object.keys(attributes || {}).forEach(function (name) {
            element.setAttribute(name, attributes[name]);
        });
        if (text !== undefined) {
            element.textContent = text;
        }
        return element;
    }

    function loadBase(ctx, id) {
        var base = ctx.versions.concat(ctx.detections).find(function (item) {
            return item.base_request_id === id;
        });
        if (!base) {
            return false;
        }
        state.baseId = id;
        state.reason = ""; state.dirty = false; state.previewSearch = ""; state.cursor=null;
        state.loadedDraft = "";
        state.search = base.base_search || "";
        state.selectedMacros = [];
        state.selectedLookups = [];
        state.message = "";
        state.error = false;
        return true;
    }

    function loadDraft(ctx, id) {
        var draft = ctx.drafts.find(function (item) {
            return item._key === id;
        });
        if (!draft) {
            return false;
        }
        state.reason = draft.reason || ""; state.dirty = false; state.previewSearch = ""; state.cursor=null;
        state.loadedDraft = id;
        state.baseId = draft.base_request_id;
        state.search = draft.search || "";
        state.selectedMacros = safeJsonList(draft.selected_macros);
        state.selectedLookups = safeJsonList(draft.selected_lookups);
        state.message = "Draft loaded.";
        state.error = false;

        return true;
    }

    function syncSelection(ctx) {
        if (!state.baseId && ctx.detections.length) loadBase(ctx,ctx.detections[0].base_request_id);
    }

    function changedSearch(value) {
        state.search = value; state.dirty = true;
        var save = document.getElementById("save-draft"), review = document.getElementById("review-search");
        var ctx=splitContext(state.sources), base=selectedDetection(ctx);
        if(save) save.disabled=state.busy || !base || !ctx.carrier.draft_token || !clean(value);
        if(review) review.disabled=state.busy || !base || !clean(value);
        var dirty=document.getElementById("dirty-state"); if(dirty) dirty.textContent="Edited · Not yet submitted";
    }
    function runPreview() {
        if(!clean(state.search) || state.busy) return;
        state.previewSearch=state.search;state.previewPeriod=state.period;
        emit({preview_query:state.search,earliest:state.period,latest:String(Date.now()/1000)});
        state.message="Test search started. Results and search messages appear directly below the editor.";
        state.error=false; renderMessage();
    }
    function renderMessage() {
        var n=document.getElementById("workshop-message"); if(!n) return;
        n.textContent=state.message; n.className="message"+(state.error?" error":"");
        n.hidden=!state.message;
    }
    function confirmSwitch() {
        if (!state.dirty) return true;
        state.message = "Save or clear the current search before switching selection.";
        state.error = false;
        renderMessage();
        return false;
    }
    function lineDiff(before,after) {
        var a=String(before).split("\n"), b=String(after).split("\n");
        // Prefix/suffix alignment is linear even for very large SPL.
        var start=0,end=0,rows=[];
        while(start<a.length && start<b.length && a[start]===b[start]) {
            rows.push({kind:"same",before:a[start],after:b[start]});start++;
        }
        while(end<a.length-start && end<b.length-start && a[a.length-1-end]===b[b.length-1-end])end++;
        var count=Math.max(a.length-start-end,b.length-start-end);
        for(var i=0;i<count;i++)rows.push({kind:"changed",before:a[start+i]===undefined||start+i>=a.length-end?null:a[start+i],after:b[start+i]===undefined||start+i>=b.length-end?null:b[start+i]});
        for(var j=end;j>0;j--)rows.push({kind:"same",before:a[a.length-j],after:b[b.length-j]});
        return rows;
    }
    function selectControl(label,items,value,onChange) {
        var wrapper=node("label",{class:"field"}), select=node("select",{"aria-label":label});
        wrapper.appendChild(node("span",{},label));
        items.forEach(function(item){var option=node("option",{value:item.value},item.label);select.appendChild(option);});
        select.value=value; select.disabled=state.busy;
        select.addEventListener("change",function(){if(confirmSwitch())onChange(select.value);else select.value=value;});
        wrapper.appendChild(select);return wrapper;
    }
    function button(label,action,disabled,cls,id) {
        var b=node("button",{type:"button",class:cls||""},label);
        if(id)b.id=id;b.disabled=!!disabled;b.addEventListener("click",action);return b;
    }
    function saveOrSubmit(submit) {
        var ctx=splitContext(state.sources),base=selectedDetection(ctx);
        if(state.busy||!base||!clean(state.search))return;
        if(submit && (state.screen!=="review"||!clean(state.reason)||base.eligible_for_submit!=="true"||!ctx.carrier.builder_submit_token))return;
        if(!submit&&!ctx.carrier.draft_token)return;
        var operation=operationId();
        state.busy=true;state.error=false;
        state.message=submit?"Submitting inactive ES version for approval …":"Saving draft …";
        var payload=Object.assign({action_token:submit?ctx.carrier.builder_submit_token:ctx.carrier.draft_token,operation_id:operation},actionPayload(ctx));
        render();
        post(submit?"/builder/submit":"/draft/save",payload).then(function(response){
            requireReadBack(response,submit?"Review request":"Draft");
            var object=submit?response.request:response.draft;
            if(!object||!object._key)throw new Error("The server did not return an object ID; status unknown.");
            state.dirty=false;
            if(!submit) state.loadedDraft=object._key;
            state.message=(submit?requestMessage(response,"Review request created."): "Draft saved; not yet submitted. ID: "+object._key)+" · Operation: "+operation;
        }).catch(function(error){state.message=error.message+(error.message.indexOf(operation)<0?" · Operation: "+operation:"");state.error=true;})
        .finally(function(){state.busy=false;emit({refresh:String(Date.now())});render();});
    }
    function renderLibrary(parent,editor,ctx) {
        var aside=node("aside",{class:"panel library","aria-label":"Building blocks"});
        var head=node("div",{class:"panelhead"});
        head.appendChild(node("h2",{},"Building blocks"));
        head.appendChild(button("Close",function(){state.library=false;render();},false,"quiet"));
        aside.appendChild(head);
        var body=node("div",{class:"librarybody"}),filter=node("input",{type:"search","aria-label":"Search building blocks",placeholder:"Search building blocks"});
        filter.value=state.filter;body.appendChild(filter);
        var tabs=node("div",{class:"tabs"});
        ["Macros","Lookups"].forEach(function(tab){
            var b=button(tab,function(){state.libraryTab=tab;state.lookup="";render();},false,state.libraryTab===tab?"chosen":"quiet");
            b.setAttribute("aria-pressed",String(state.libraryTab===tab));tabs.appendChild(b);
        });body.appendChild(tabs);
        var list=node("div",{class:"catalog"});body.appendChild(list);
        function fill() {
            list.textContent="";
            var macros=state.libraryTab==="Macros",items=macros?ctx.macros:ctx.lookups;
            var visible=items.filter(function(item){return Object.keys(item).map(function(k){return item[k];}).join(" ").toLowerCase().indexOf(state.filter.toLowerCase())>=0;});
            if(!visible.length)list.appendChild(node("p",{class:"muted"},"No matching building blocks available."));
            visible.slice(0,100).forEach(function(item){
                var name=macros?item.macro_name:item.lookup_name,card=node("section",{class:"macrocard"});
                card.appendChild(node("h3",{},name));
                card.appendChild(node("p",{class:"muted"},macros?(item.description||item.definition||"Macro without parameters"):(item.lookup_fields?"Fields: "+item.lookup_fields:"Configure field mapping after selection")));
                card.appendChild(node("small",{},macros?item.macro_app:item.lookup_app));
                card.appendChild(button(macros?"Insert":"Map fields",function(){
                    if(macros){
                        try{editor.insert(macroFragment(name));if(state.selectedMacros.indexOf(name)<0)state.selectedMacros.push(name);}
                        catch(error){state.error=true;state.message=error.message;renderMessage();}
                    }else{state.lookup=state.lookup===name?"":name;fill();}
                },state.busy));
                if(!macros&&state.lookup===name){
                    var fields={};
                    [["lookup_field","Lookup field",""],["event_field","Event field",""],["output_fields","Output fields",""]].forEach(function(spec){
                        var label=node("label",{class:"lookup-field"}),input=node("input",{type:"text","aria-label":spec[1]});
                        label.appendChild(node("span",{},spec[1]));input.value=spec[2];label.appendChild(input);card.appendChild(label);fields[spec[0]]=input;
                    });
                    card.appendChild(button("Insert lookup",function(){
                        try{
                            editor.insert(lookupFragment(name,fields.lookup_field.value,fields.event_field.value,fields.output_fields.value));
                            if(state.selectedLookups.indexOf(name)<0)state.selectedLookups.push(name);
                            state.error=false;state.message="Lookup inserted at cursor.";renderMessage();
                        }catch(error){state.error=true;state.message=error.message;renderMessage();}
                    },state.busy));
                }
                list.appendChild(card);
            });
            if(visible.length>100)list.appendChild(node("p",{class:"muted"},"100 building blocks shown. Use search to narrow the list."));
        }
        filter.addEventListener("input",function(){state.filter=filter.value;fill();});fill();
        aside.appendChild(body);parent.appendChild(aside);
    }
    function renderReview(shell,ctx,base) {
        var grid=node("div",{class:"review-grid"}),left=node("div"),diff=node("section",{class:"panel"});
        diff.appendChild(node("div",{class:"panelhead"},"SPL comparison"));
        var heads=node("div",{class:"diffrow diffheads"});
        heads.appendChild(node("div",{},"Base · Version "+base.base_version));heads.appendChild(node("div",{},"Your draft"));diff.appendChild(heads);
        var code=node("div",{class:"diffcode"});
        lineDiff(base.base_search||"",state.search).forEach(function(row){
            var n=node("div",{class:"diffrow"});
            n.appendChild(node("pre",{class:row.kind==="changed"&&row.before!==null?"removed":""},row.before===null?"":row.before));
            n.appendChild(node("pre",{class:row.kind==="changed"&&row.after!==null?"added":""},row.after===null?"":row.after));code.appendChild(n);
        });diff.appendChild(code);left.appendChild(diff);
        var reasonPanel=node("section",{class:"panel reason"}),label=node("label",{for:"change-reason"},"Reason for change *"),reason=node("textarea",{id:"change-reason","aria-label":"Reason for change",required:"required"});
        reason.value=state.reason;reason.disabled=state.busy;
        reason.addEventListener("input",function(){state.reason=reason.value;state.dirty=true;var submit=document.getElementById("submit-search");if(submit)submit.disabled=state.busy||!clean(state.reason)||base.eligible_for_submit!=="true"||!ctx.carrier.builder_submit_token;});
        reasonPanel.appendChild(label);reasonPanel.appendChild(reason);left.appendChild(reasonPanel);grid.appendChild(left);
        var summary=node("aside",{class:"panel summary"});
        summary.appendChild(node("h2",{},"Summary"));
        [["Detection",base.detection_name],["Base","Version "+base.base_version],["Submitter",ctx.carrier.workflow_actor||"Unavailable"]].forEach(function(pair){summary.appendChild(node("p",{class:"muted"},pair[0]));summary.appendChild(node("strong",{},pair[1]));});
        summary.appendChild(node("p",{},state.previewSearch===state.search&&state.previewPeriod===state.period?"Test search started for this SPL. Check results and any errors before submitting.":"No test search has been started for this SPL."));
        summary.appendChild(node("p",{},"Schedule and finding settings remain unchanged."));
        summary.appendChild(node("p",{class:"info"},"Submission does not activate the detection. A second person reviews and decides."));
        grid.appendChild(summary);shell.appendChild(grid);
        var actions=node("div",{class:"footer"});
        actions.appendChild(button("Back to editor",function(){state.screen="edit";render();},state.busy));
        actions.appendChild(button("Submit for approval",function(){saveOrSubmit(true);},state.busy||base.eligible_for_submit!=="true"||!ctx.carrier.builder_submit_token||!clean(state.reason),"primary","submit-search"));
        shell.appendChild(actions);
    }
    function render() {
        var root=document.getElementById("root");if(!root)return;
        // Preserve typing focus/cursor through unrelated Studio source refreshes.
        var active=document.activeElement,focusId=active&&active.id,focusedSpl=active&&active.getAttribute("aria-label")==="SPL search";
        var selection=active&&typeof active.selectionStart==="number"?[active.selectionStart,active.selectionEnd,active.scrollTop,active.scrollLeft]:null;
        root.textContent="";
        var ctx=splitContext(state.sources),base=selectedDetection(ctx),style=node("style");
        style.textContent='html,body,#root{display:block;margin:0;width:100%!important;min-width:0;max-width:none!important;font:14px/1.45 Arial,sans-serif;color:#243542;background:#f3f5f7;overflow-x:hidden}*{box-sizing:border-box}button,input,select,textarea{font:inherit}button{cursor:pointer;border:1px solid #c9d4de;border-radius:4px;background:white;color:#265169;font-size:12px;font-weight:600;padding:8px 12px}button:disabled{opacity:.45;cursor:not-allowed}button.primary{background:#096ec4;border-color:#096ec4;color:white}button.quiet{border-color:transparent;background:transparent}button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid #2184c6;outline-offset:2px}h1{font-size:24px;margin:0}h2{font-size:15px;margin:0}h3{font-size:12px;margin:0;overflow-wrap:anywhere}.shell{width:100%;max-width:none;min-width:0;padding:16px}.heading{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px}.muted{color:#667784;font-size:12px}.heading p{margin:3px 0}.context{display:flex;gap:16px;align-items:end;flex-wrap:wrap;background:white;padding:12px;border:1px solid #d7e0e6;border-radius:5px;margin-bottom:14px}.field{display:flex;gap:6px;flex-direction:column;min-width:0;flex:1}.field:first-child{flex:2}.field span{font-size:11px;color:#667784}select,input{max-width:100%;min-width:0;padding:8px;border:1px solid #ccd6df;border-radius:4px;background:white;color:#243542}.workspace,.review-grid{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:16px}.workspace.closed{grid-template-columns:minmax(0,1fr)}.panel{min-width:0;background:white;border:1px solid #d7e0e6;border-radius:5px;overflow:hidden}.panelhead{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:12px 14px;border-bottom:1px solid #e2e8ee;font-weight:600}.tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.editorbody{padding:12px}.footer{display:flex;justify-content:space-between;align-items:center;gap:10px;padding-top:14px}.footer .tools{justify-content:flex-end}.librarybody{padding:12px}.librarybody>input{width:100%}.tabs{display:flex;gap:10px;margin:12px 0}.tabs .chosen{border-color:#096ec4;color:#096ec4}.catalog{max-height:240px;overflow-y:auto}.macrocard{border:1px solid #dce4eb;border-radius:4px;padding:12px;margin:0 0 10px}.macrocard p{margin:8px 0;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}.macrocard small{display:block;font-size:10px;color:#81909c;margin-bottom:8px}.lookup-field{display:flex;flex-direction:column;gap:4px;margin:8px 0;font-size:11px}.status{margin:0 0 12px;padding:9px 12px;border-left:3px solid #146aab;background:#eaf3fb;font-size:12px}.status.blocked,.message.error{border-left-color:#c84637;background:#fff0ed;color:#8b3026}.message{padding:10px 12px;margin-top:12px;background:#edf6f1;border-left:3px solid #21814d;font-size:12px;overflow-wrap:anywhere}.diffheads{font:11px Arial,sans-serif;background:#f4f7f9;color:#647884}.diffrow{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr)}.diffheads div{padding:12px}.diffrow pre{font:12px/22px Consolas,monospace;min-height:22px;white-space:pre-wrap;overflow-wrap:anywhere;margin:0;padding:0 12px;border-right:1px solid #dde5eb}.diffcode{max-height:360px;overflow-y:auto;padding:10px 0}.removed{background:#fbe8e7;color:#932e28}.added{background:#e7f5ec;color:#216438}.reason{padding:14px;margin-top:14px}.reason label{display:block;font-weight:600;font-size:12px;margin-bottom:8px}.reason textarea{width:100%;min-height:90px;border:1px solid #cbd7e0;border-radius:4px;padding:10px;resize:vertical}.summary{padding:16px}.summary p{font-size:12px}.summary strong{font-size:13px}.summary .info{background:#edf4fb;padding:12px;color:#41627d}#dirty-state{font-size:12px;color:#697c88}@media(max-width:850px){.workspace,.review-grid{grid-template-columns:minmax(0,1fr)}.catalog{max-height:220px}.panelhead{flex-wrap:wrap}.shell{padding:10px}.context{gap:8px}.field{flex-basis:25%}.field:first-child{flex-basis:100%}.heading{align-items:flex-start}.heading h1{font-size:21px}.footer{align-items:flex-start}}';
        root.appendChild(style);
        var shell=node("main",{class:"shell"}),heading=node("div",{class:"heading"}),title=node("div");
        title.appendChild(node("h1",{},state.screen==="review"?"Review change":"SPL Workshop"));
        title.appendChild(node("p",{class:"muted"},"Develop the search, check results, submit the change."));
        heading.appendChild(title);heading.appendChild(node("span",{id:"dirty-state"},state.dirty?"Edited · Not yet submitted":state.loadedDraft?"Draft loaded":"Base loaded"));shell.appendChild(heading);
        var context=node("div",{class:"context"});
        context.appendChild(selectControl("Detection",[{value:"",label:"Select detection"}].concat(ctx.detections.map(function(d){return {value:d.base_request_id,label:d.detection_name};})),base?(ctx.detections.find(function(d){return d.detection_id===base.detection_id;})||{}).base_request_id:"",function(id){loadBase(ctx,id);state.screen="edit";render();}));
        var versions=base?ctx.versions.filter(function(v){return v.detection_id===base.detection_id;}):[];
        if(base&&!versions.length)versions=[base];
        context.appendChild(selectControl("Base version",versions.map(function(v){return {value:v.base_request_id,label:"Version "+v.base_version+(v.eligible_for_submit==="true"?" · active":" · inactive")};}),state.baseId,function(id){loadBase(ctx,id);state.screen="edit";render();}));
        context.appendChild(selectControl("Draft",[{value:"",label:"Do not load a draft"}].concat(ctx.drafts.map(function(d){return {value:d._key,label:d.detection_name+" · "+(d.updated_at||"saved")};})),state.loadedDraft,function(id){if(id)loadDraft(ctx,id);else loadBase(ctx,state.baseId);state.screen="edit";render();}));
        shell.appendChild(context);
        var issue=ctx.contextError||ctx.carrier.workflow_error||(!base?"Select a detection to save a draft.":base.eligible_for_submit!=="true"?"This base version is inactive. You can save a draft; submission remains blocked.":"");
        if(issue)shell.appendChild(node("div",{class:"status"+(base?" blocked":""),role:"status"},issue));
        if(state.screen==="review"&&base){renderReview(shell,ctx,base);}
        else{
            var workspace=node("div",{class:"workspace"+(state.library?"":" closed")}),panel=node("section",{class:"panel"}),head=node("div",{class:"panelhead"}),tools=node("div",{class:"tools"});
            head.appendChild(node("h2",{},"Search query"));
            var time=node("select",{"aria-label":"Test time range"});
            [["-15m","Last 15 minutes"],["-60m","Last 60 minutes"],["-24h@h","Last 24 hours"],["-7d@d","Last 7 days"]].forEach(function(p){time.appendChild(node("option",{value:p[0]},p[1]));});
            time.value=state.period;time.disabled=state.busy;time.addEventListener("change",function(){state.period=time.value;});
            tools.appendChild(time);tools.appendChild(button("Test search",runPreview,state.busy,"primary"));
            tools.appendChild(button("Building blocks",function(){state.library=!state.library;render();},state.busy));
            head.appendChild(tools);panel.appendChild(head);
            var body=node("div",{class:"editorbody"});
            var editor=createSplEditor(body,{value:state.search,onChange:changedSearch,onRun:runPreview,expanded:state.expanded,onExpand:function(on){state.expanded=on;}});
            if(state.cursor)editor.textarea.setSelectionRange(state.cursor[0],state.cursor[1]);
            editor.textarea.addEventListener("blur",function(){state.cursor=[editor.textarea.selectionStart,editor.textarea.selectionEnd];});
            editor.textarea.disabled=state.busy;panel.appendChild(body);workspace.appendChild(panel);
            if(state.library)renderLibrary(workspace,editor,ctx);shell.appendChild(workspace);
            var footer=node("div",{class:"footer"}),actions=node("div",{class:"tools"});
            footer.appendChild(button("Clear search",function(){changedSearch("");state.selectedMacros=[];state.selectedLookups=[];state.dirty=false;state.message="Search cleared. Nothing was saved or submitted.";state.error=false;render();var editor=document.querySelector(".spl-editor textarea");if(editor)editor.focus();},state.busy,"quiet"));
            actions.appendChild(button("Save draft",function(){saveOrSubmit(false);},state.busy||!base||!ctx.carrier.draft_token||!clean(state.search),"","save-draft"));
            actions.appendChild(button("Review change",function(){state.screen="review";render();},state.busy||!base||!clean(state.search),"primary","review-search"));
            footer.appendChild(actions);shell.appendChild(footer);
        }
        shell.appendChild(node("div",{id:"workshop-message",role:"status","aria-live":"polite"}));root.appendChild(shell);renderMessage();
        var textarea=state.screen==="edit"?root.querySelector(".spl-editor textarea"):document.getElementById("change-reason");
        observeEditorWidth(root,shell,textarea);
        var restore=focusedSpl?root.querySelector(".spl-editor textarea"):focusId?document.getElementById(focusId):null;
        if(restore&&!restore.disabled){restore.focus();if(selection&&typeof restore.setSelectionRange==="function"){restore.setSelectionRange(selection[0],selection[1]);restore.scrollTop=selection[2];restore.scrollLeft=selection[3];}}
    }

    function receive(next) {
        actionTransport.receive(next);
        var message = state.message, error = state.error;
        state.sources = next;
        syncSelection(splitContext(next));
        if (state.busy || message.indexOf("Operation:") >= 0) { state.message = message; state.error = error; }
        render();
    }

    function boot() {
        var api = globalThis.DashboardExtensionAPI;
        if (!api || !document.getElementById("root")) {
            setTimeout(boot, 25);
            return;
        }
        state.api = api;
        if (typeof api.addDataSourcesListener === "function") {
            api.addDataSourcesListener(receive);
        }
        try {
            if (typeof api.getDataSources === "function") {
                state.sources = api.getDataSources();
            }
        } catch (ignore) {
            state.sources = null;
        }
        if (state.sources) {
            syncSelection(splitContext(state.sources));
        }
        render();
    }

    return {
        lineDiff: lineDiff,
        createSplEditor: createSplEditor,
        WINDOWS_EXAMPLE: WINDOWS_EXAMPLE,
        sourceRows: sourceRows,
        splitContext: splitContext,
        macroFragment: macroFragment,
        lookupFragment: lookupFragment,
        appendLine: appendLine,
        endpoint: endpoint,
        localePrefix: localePrefix,
        fitEditorWidth: fitEditorWidth,
        requireReadBack: requireReadBack,
        requestMessage: requestMessage,
        boot: boot
    };
}));
