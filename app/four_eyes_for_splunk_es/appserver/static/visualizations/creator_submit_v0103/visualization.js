/* Final preview and secure submit for an inactive Detection candidate. */
(function (factory) {
    "use strict";
    var api = factory();
    if (typeof module === "object" && module.exports) module.exports = api;
    else api.boot();
}(function () {
    "use strict";

    var FORBIDDEN_KEYS = {
        active: true, activated: true, enabled: true, enablesched: true,
        is_active: true, is_enabled: true, is_scheduled: true, status: true,
        owner: true, author: true, user: true, username: true, identity: true,
        capability: true, capabilities: true, role: true, roles: true,
        "eai:acl": true, acl: true
    };
    var RESERVED_FORM_KEYS = {
        name: true, search: true, description: true, disabled: true,
        cron_schedule: true, "dispatch.earliest_time": true,
        "dispatch.latest_time": true, schedule_window: true,
        schedule_priority: true, alert_type: true,
        alert_comparator: true, alert_threshold: true,
        "alert.suppress": true, "alert.suppress.period": true,
        "alert.suppress.fields": true, "action.notable": true,
        "action.notable.param.security_domain": true,
        "action.notable.param.severity": true, "action.risk": true,
        "action.correlationsearch.annotations": true, "alert.digest_mode": true
    };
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

    var actionTransport = createActionTransport(function () { return state.api; });

    var state = {api: null, row: null, busy: false, message: "", error: false};

    function blankDraft() {
        return {
            change_type: "create", detection_id: "", reason: "",
            how_to_implement:"", known_false_positives:"", data_source:"", analytic_story:"", asset_type:"", category:"",
            analytic_type:"TTP", model_status:"production", finding_score:"", finding_entity_type:"user",
            name: "", ui_dispatch_context: "", security_domain: "Threat", description: "",
            mode: "Manual", search: "", earliest: "-24h@h", latest: "now",
            output: "findings", risk_message: "", intermediate_score: "", entity_rows: [],
            finding_name: "", finding_description: "", investigation_type: "", severity: "Medium",
            finding_entity: "", default_owner: "", default_status: "", next_steps: "", recommended_actions: "",
            threat_rows: [], mitre_ids: "", annotation_rows: [], cron: "*/5 * * * *",
            schedule_window: "0", schedule_priority: "default", alert_type: "number of results",
            comparator: "greater than", threshold: "0", custom_condition: "", trigger_frequency: "once",
            throttle: "0", throttle_period: "", throttle_fields: "",
            additional_rows: [], imported_definition: "", imported_snapshot: "",
            bound_base_request_id: "", base_candidate_hash: "", base_eligible: "false", base_status: ""
        };
    }
    function clean(value) { return String(value == null ? "" : value).trim(); }
    function enabled(value) { return value === true || value === 1 || clean(value) === "1" || clean(value).toLowerCase() === "true"; }
    function forbiddenKey(key) {
        var normalized = clean(key).toLowerCase();
        return !!FORBIDDEN_KEYS[normalized] || /^(?:eai:|acl\.|permissions?\.|roles?\.)/i.test(normalized);
    }
    function parseObject(text, label) {
        var value;
        try { value = JSON.parse(text); }
        catch (error) { throw new Error(label + " is not valid JSON: " + error.message); }
        if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(label + " must be a JSON object.");
        return value;
    }
    function parseRows(value, label) {
        var rows = value;
        if (typeof rows === "string") {
            try { rows = JSON.parse(rows || "[]"); }
            catch (error) { throw new Error(label + " are not valid JSON: " + error.message); }
        }
        if (!Array.isArray(rows)) throw new Error(label + " must be a list.");
        return rows.map(function (row) {
            if (!row || typeof row !== "object" || Array.isArray(row)) throw new Error(label + " contain an invalid row.");
            if (Object.prototype.hasOwnProperty.call(row, "entity") || Object.prototype.hasOwnProperty.call(row, "score") || Object.prototype.hasOwnProperty.call(row, "type")) return {entity: clean(row.entity), score: clean(row.score), type: clean(row.type), message: clean(row.message)};
            return {key: clean(row.key), value: clean(row.value)};
        });
    }
    function metadataDetectionId(definition) {
        var metadata = definition["action.correlationsearch.metadata"];
        if (typeof metadata === "string") {
            try { metadata = JSON.parse(metadata); } catch (ignore) { return ""; }
        }
        return metadata && typeof metadata === "object" ? clean(metadata.detection_id) : "";
    }
    function setOptional(target, key, value, preserveBlank) {
        value = clean(value);
        if (value) target[key] = value;
        else if (!preserveBlank) delete target[key];
    }
    function rowsToObject(rows, reserved) {
        var output = {};
        parseRows(rows || [], "Key/value rows").forEach(function (row, index) {
            var key = row.key, value = row.value;
            if (!key && !value) return;
            if (!key) throw new Error("Additional row " + (index + 1) + " requires a key.");
            if (forbiddenKey(key) || key.toLowerCase() === "disabled") throw new Error("Additional key “" + key + "” is blocked for security reasons.");
            if (reserved && reserved[key]) throw new Error("“" + key + "” already has a dedicated form field and cannot be set twice.");
            if (Object.prototype.hasOwnProperty.call(output, key)) throw new Error("Additional key “" + key + "” is duplicated.");
            if (!value) return;
            try { output[key] = JSON.parse(value); } catch (ignore) { output[key] = value; }
        });
        return output;
    }
    function buildAnnotations(draft) {
        var annotations = rowsToObject(draft.annotation_rows, null);
        var mitre = clean(draft.mitre_ids).split(/[\s,;]+/).filter(Boolean);
        mitre.forEach(function (id) {
            if (!/^(?:T\d{4}(?:\.\d{3})?|TA\d{4})$/i.test(id)) throw new Error("Invalid MITRE ATT&CK ID: " + id);
        });
        if (mitre.length) annotations.mitre_attack = mitre.map(function (id) { return id.toUpperCase(); });
        return annotations;
    }
    var createDraft = null;
    function loadCreateDraft() {
        if (createDraft) return createDraft;
        try { createDraft = JSON.parse(globalThis.sessionStorage.getItem("four_eyes.creator.create-draft") || "null"); } catch (ignore) {}
        if (!createDraft || typeof createDraft !== "object") createDraft = {};
        return createDraft;
    }
    function saveCreateDraft() {
        try { globalThis.sessionStorage.setItem("four_eyes.creator.create-draft", JSON.stringify(createDraft)); } catch (ignore) {}
    }
    function newCreateDraft() {
        createDraft = {};
        saveCreateDraft();
        state.message = "";
        state.error = false;
    }
    function bindExplicitIdentity(id) {
        loadCreateDraft();
        if (createDraft.explicit === id) return;
        createDraft = {explicit: id};
        saveCreateDraft();
    }
    function createId(draft) {
        loadCreateDraft();
        // Edits and retries share one identity. Only an explicit restart, leaving
        // an explicit identity, or a different name after confirmed submit starts another.
        if (createDraft.explicit || (createDraft.submittedName && createDraft.submittedName !== clean(draft.name))) newCreateDraft();
        if (!createDraft.id) {
            if (!globalThis.crypto || !globalThis.crypto.getRandomValues) throw new Error("Secure UUID generation is unavailable. Enter a detection UUID.");
            var bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
            bytes[6] = (bytes[6] & 15) | 64; bytes[8] = (bytes[8] & 63) | 128;
            var hex = Array.from(bytes).map(function(b){return b.toString(16).padStart(2,"0");}).join("");
            createDraft.id = hex.slice(0,8)+"-"+hex.slice(8,12)+"-"+hex.slice(12,16)+"-"+hex.slice(16,20)+"-"+hex.slice(20);
            saveCreateDraft();
        }
        return createDraft.id;
    }
    function markCreateSubmitted(definition) {
        loadCreateDraft();
        if (createDraft.id !== definition.id) return;
        // Capture the actual submitted name, never newer inputs received in flight.
        createDraft.submittedName = definition.name;
        saveCreateDraft();
    }
    function nonemptyRows(value, label) {
        return parseRows(value, label).filter(function(r){return Object.keys(r).some(function(k){return !!r[k];});});
    }
    function integer(value, label, max) {
        if (!/^\d+$/.test(clean(value)) || Number(value) > max) throw new Error(label + " must be an integer between 0 and " + max + ".");
        return Number(value);
    }
    function buildDefinition(draft, actor) {
        var update = clean(draft.change_type) === "update";
        if (clean(draft.change_type) !== "create" && !update) throw new Error("Unknown Four Eyes operation.");
        if (!clean(draft.reason)) throw new Error("A reason for the change is required.");
        var base = null;
        if (update) {
            if (!clean(draft.bound_base_request_id) || !clean(draft.base_candidate_hash)) throw new Error("Select a detection and its base version.");
            if (clean(draft.base_eligible) !== "true") throw new Error("Only the currently active ES version can be submitted as a base version.");
            if (!clean(draft.imported_definition) || clean(draft.imported_snapshot) !== clean(draft.imported_definition)) throw new Error("The selected base version is not fully bound. Reload it.");
            base = parseObject(draft.imported_definition, "The selected canonical base version");
        }
        var explicitId = clean(draft.detection_id) || (base && clean(base.id));
        if (explicitId) bindExplicitIdentity(explicitId);
        var id = explicitId || createId(draft);
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) throw new Error("A valid detection UUID is required.");
        if (base && clean(base.id) !== id) throw new Error("The selected base version does not belong to this detection UUID.");
        ["ui_dispatch_context","intermediate_score","finding_description","investigation_type","default_owner","default_status","next_steps","recommended_actions","custom_condition"].forEach(function(k){if(clean(draft[k])) throw new Error("Field “" + k + "” is not supported by this DaC contract.");});
        if (draft.mode !== "Manual" || draft.alert_type !== "number of results" || draft.trigger_frequency !== "once") throw new Error("Only manual SPL searches, result-count conditions, and one trigger per search are supported.");
        if (nonemptyRows(draft.annotation_rows,"Annotations").length) throw new Error("Custom annotations are not supported. Use Analytic Stories and MITRE IDs.");
        var additional = rowsToObject(draft.additional_rows, null), metaKeys=["how_to_implement","known_false_positives","data_source","analytic_story","asset_type","category"];
        Object.keys(additional).forEach(function(k){if(metaKeys.indexOf(k)<0) throw new Error("Unknown additional field: " + k);});
        var fieldLabels={how_to_implement:"Implementation guidance",known_false_positives:"Known false positives",data_source:"Data sources",analytic_story:"Analytic Stories",asset_type:"Asset type",category:"Category"};
        function metadata(k, list) {
            if (clean(draft[k]) && additional[k] !== undefined) throw new Error((fieldLabels[k] || k) + " were provided twice.");
            var value = clean(draft[k]) ? draft[k] : (additional[k] !== undefined ? additional[k] : (list ? [] : ""));
            if (list && typeof value === "string") { try { value=JSON.parse(value); } catch(ignore) { value=value.split(/[,;]+/).map(clean).filter(Boolean); } }
            if (list && !Array.isArray(value)) throw new Error((fieldLabels[k] || k) + " must be a list.");
            if (list && (value.some(function(v){return typeof v!=="string" || !clean(v);}) || new Set(value.map(clean)).size!==value.length)) throw new Error((fieldLabels[k] || k) + " contains empty or duplicate values.");
            return list ? value : clean(value);
        }
        var output = clean(draft.output), type = clean(draft.analytic_type) || (base && base.type) || "TTP";
        if (["findings","intermediate_findings","both","none"].indexOf(output)<0) throw new Error("Invalid output type.");
        var name=clean(draft.name), search=clean(draft.search);
        if (!name || Array.from(name).length>80 || !search) throw new Error("Name (maximum 80 characters) and SPL search are required.");
        if (!clean(draft.description)) throw new Error("Description (step 1) is required.");
        if (/[\[\]\r\n\x00]/.test(name)) throw new Error("Name (step 1) contains invalid characters.");
        var today=new Date().toISOString().slice(0,10);
        var model={name:name,id:id,version:base ? Number(base.version)+1 : 1,
            creation_date:base ? base.creation_date : today,modification_date:today,author:clean(actor),
            status:clean(draft.model_status) || (base && base.status) || "production",description:clean(draft.description),search:search,
            security_domain:clean(draft.security_domain).toLowerCase(),product:base && Array.isArray(base.product) ? base.product.slice() : ["Splunk Enterprise","Splunk Enterprise Security","Splunk Cloud"],type:type,
            mitre_attack_id:clean(draft.mitre_ids).split(/[\s,;]+/).filter(Boolean).map(function(x){if(!/^T[1-9]\d{3}(?:\.\d{3})?$/.test(x.toUpperCase())) throw new Error("Invalid MITRE technique ID: "+x);return x.toUpperCase();}),
            schedule:null,custom_schedule:{cron_schedule:clean(draft.cron),schedule_window:clean(draft.schedule_window),earliest_time:clean(draft.earliest),latest_time:clean(draft.latest)},
            finding:null,intermediate_findings:null,threat_objects:[]};
        metaKeys.forEach(function(k){model[k]=metadata(k,k==="data_source"||k==="analytic_story");});
        if (!model.author) throw new Error("The signed-in Splunk identity is missing.");
        var rows=nonemptyRows(draft.entity_rows,"Entities");
        function entity(r) {
            if(!r.entity || !r.type) throw new Error("Each entity requires a field, score, and type (step 3).");
            if (!/^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$/.test(r.entity) && r.entity!=="N/A") throw new Error("Entity field (step 3) is not a valid field name.");
            if (["system","user","other"].indexOf(r.type)<0) throw new Error("Entity type (step 3) must be system, user, or other.");
            if(!clean(r.score) || !Number.isFinite(Number(r.score))) throw new Error("Entity score (step 3) must be a number.");
            return {field:r.entity,type:r.type,score:Number(r.score)};
        }
        if(output==="findings"||output==="both") {
            // Entities become intermediate findings here, a setting separate from the optional finding entity.
            var primary=output==="both" ? {} : (rows[0]||{});
            var findingField=clean(draft.finding_entity)||primary.entity;
            model.finding={title:clean(draft.finding_name),entity:findingField ? entity({entity:findingField,type:clean(draft.finding_entity_type)||primary.type,score:clean(draft.finding_score)||primary.score||"0"}) : null};
            if (!findingField && clean(draft.finding_score)) throw new Error("A finding score requires an entity field (step 3).");
            if(!model.finding.title) throw new Error("Finding title (step 3) is required.");
        }
        if(output==="intermediate_findings"||output==="both") {
            if(!rows.length) throw new Error("At least one intermediate entity is required.");
            model.intermediate_findings={entities:rows.map(function(r){var e=entity(r);if(e.field==="N/A") throw new Error("An intermediate entity requires a result field (step 3).");e.message=clean(r.message)||clean(draft.risk_message);if(!e.message) throw new Error("Each intermediate entity requires a message or the default risk message.");return e;})};
        } else if(rows.length && clean(draft.finding_score)) throw new Error("Intermediate entities require the “Intermediate Findings” output type.");
        model.threat_objects=nonemptyRows(draft.threat_rows,"Threat Objects").map(function(r){var field=r.key||r.entity,type=r.value||r.type;if(!field||!type) throw new Error("Each threat object requires a field and type.");return {field:field,type:type};});
        var execution={severity:clean(draft.severity).toLowerCase(),comparator:clean(draft.comparator),threshold:integer(draft.threshold,"The threshold",2147483647),throttle:enabled(draft.throttle),throttle_period:"",throttle_fields:[],schedule_priority:clean(draft.schedule_priority)};
        if(execution.throttle){execution.throttle_period=clean(draft.throttle_period);execution.throttle_fields=clean(draft.throttle_fields).split(/[,\s]+/).filter(Boolean);if(!/^[1-9][0-9]*[smhd]$/.test(execution.throttle_period)) throw new Error("The throttle period must be positive, for example 5m.");}
        var defaults={severity:"medium",comparator:"greater than",threshold:0,throttle:false,throttle_period:"",throttle_fields:[],schedule_priority:"default"};
        // Preserve exact legacy semantics when no execution extension existed.
        if(!base || base.execution || JSON.stringify(execution)!==JSON.stringify(defaults)) model.execution=execution;
        var schedule=model.custom_schedule;
        if (!schedule.cron_schedule || [5,6].indexOf(schedule.cron_schedule.split(/\s+/).length)<0 || /[\r\n\[\]=]/.test(schedule.cron_schedule)) throw new Error("Cron schedule (step 2) is invalid.");
        if (!/^(auto|\d+)$/.test(schedule.schedule_window)) throw new Error("Schedule window (step 2) must be auto or a number.");
        ["earliest_time","latest_time"].forEach(function(k){var v=schedule[k];if(!(k==="earliest_time" && v==="0") && (!v || /^rt[-.*]?|(?<!@\D)\d+$/i.test(v))) throw new Error("Search time range (step 2) requires valid, non-real-time Splunk time values.");});
        if (["threat","access","audit","network","endpoint","identity"].indexOf(model.security_domain)<0) throw new Error("Security domain (step 1) is invalid.");
        if (["TTP","Anomaly","Correlation","Hunting"].indexOf(model.type)<0 || ["production","experimental","deprecated"].indexOf(model.status)<0) throw new Error("Detection type or maturity (step 1) is invalid.");
        if (["informational","low","medium","high","critical"].indexOf(execution.severity)<0 || ["default","higher","highest"].indexOf(execution.schedule_priority)<0 || ["greater than","less than","equal to","not equal to"].indexOf(execution.comparator)<0) throw new Error("Severity, priority, or comparator is invalid.");
        function textCheck(value, label, maximum) {if (typeof value!=="string" || /[\x00-\x09\x0b-\x1f]/.test(value) || Array.from(value).length>maximum) throw new Error(label+" contains invalid characters or is too long.");}
        textCheck(model.description,"Description (step 1)",10000);textCheck(model.search,"SPL search (step 2)",262144);
        metaKeys.forEach(function(k){if(Array.isArray(model[k])) model[k].forEach(function(v){textCheck(v,fieldLabels[k],2083);});else textCheck(model[k],fieldLabels[k],k==="asset_type"?128:k==="category"?64:20000);});
        if(model.finding) textCheck(model.finding.title,"Finding title (step 3)",1000);
        if(model.intermediate_findings) model.intermediate_findings.entities.forEach(function(e){textCheck(e.message,"Risk message (step 3)",1000);});
        return model;
    }
    function validateDraft(draft) {
        try { return {definition:buildDefinition(draft,state.row && state.row.workflow_actor),errors:[]}; }
        catch(error) { return {definition:null,errors:[error.message]}; }
    }
    function firstRow(sourceState) {
        var sources = sourceState && (sourceState.dataSources || sourceState);
        if (sources && sources.dataSources) sources = sources.dataSources;
        if (!sources) return null;
        var row = {}, found = false;
        Object.keys(sources).forEach(function (sourceName) {
            var data = sources[sourceName] && sources[sourceName].data;
            if (!data || !data.fields) return;
            found = true;
            (data.fields || []).forEach(function (field, index) {
                var name = field && field.name ? field.name : field;
                row[name] = String((data.columns[index] || [""])[0] == null ? "" : (data.columns[index] || [""])[0]);
            });
        });
        return found ? row : null;
    }
    function draftFromRow(row) {
        var draft = blankDraft();
        Object.keys(draft).forEach(function (key) {
            if (key === "annotation_rows" || key === "additional_rows" || key === "entity_rows" || key === "threat_rows") draft[key] = parseRows(row[key] || "[]", key);
            else if (Object.prototype.hasOwnProperty.call(row, key)) draft[key] = row[key];
        });
        return draft;
    }
    function localePrefix(pathname) { var match=String(pathname || "").match(/^\/([A-Za-z]{2,3}(?:-[A-Za-z0-9]+)*)\//); return match ? "/" + match[1] : ""; }
    function endpoint(path, pathname) { var value=pathname; if(value===undefined && typeof globalThis.location==="object") value=globalThis.location.pathname; return localePrefix(value)+"/splunkd/__raw/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval_action"+path; }
    function operationId() { try { if(globalThis.crypto && typeof globalThis.crypto.randomUUID==="function") return "op-"+globalThis.crypto.randomUUID().replace(/-/g,""); } catch(ignore) {} return "op-"+Date.now().toString(36)+Math.random().toString(36).slice(2,18); }
    function requireReadBack(response) { if(!response || !response.verification || response.verification.read_back!==true) throw new Error("Server-side write verification for the review request is missing; status unknown."); if(response.verification.queue_visible!==true) throw new Error("The review request is not yet visible in the server-side approval queue; status unknown."); return response; }
    function requestMessage(response) { var request=response&&response.request||{}, identifier=clean(request._key)||"unknown", status=clean(request.status)||"unknown", release=clean(request.release_status)||"unknown", prefix=response&&response.created===false?"No new review request; an identical request already exists.":(response.message||"Approval request created and confirmed in the approval queue."); return prefix+" ID: "+identifier+" · Status: "+status+"/"+release; }
    function post(payload) { return actionTransport.send("submit", payload); }
    function refresh() {
        if (state.api && typeof state.api.triggerDrilldown === "function") state.api.triggerDrilldown({action: "custom.click", payload: {"click.value": String(Date.now())}, originalEvent: {type: "click"}});
    }
    function node(tag, attrs, text) {
        var element = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (name) { element.setAttribute(name, attrs[name]); });
        if (text !== undefined) element.textContent = text;
        return element;
    }
    function render() {
        var root = document.getElementById("root");
        if (!root) return;
        root.textContent = "";
        var style = node("style");
        style.textContent = 'html,body,#root{margin:0;width:100%;min-width:0;min-height:100%;font-family:"Splunk Platform Sans",Arial,sans-serif;color:#171d21}*{box-sizing:border-box}.submit{width:100%;min-width:0;min-height:100%;height:auto;overflow:visible;padding:10px 14px}' +
            '.gate{border:1px solid #ccd5db;border-left:4px solid #006d9c;border-radius:6px;padding:9px 12px;font-size:12px;margin-bottom:8px;background:#f6fafc}.gate.blocked{border-left-color:#d93f3c;background:#fff6f5}' +
            '.validation{border-radius:6px;padding:9px 12px;font-size:12px;margin-bottom:8px}.valid{background:#edf7e9;color:#28620d}.invalid{background:#fff1f0;color:#a3211f}' +
            '.summary-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-bottom:8px}.summary-card{border:1px solid #d5d9dc;border-radius:6px;background:#fff;padding:8px 10px;min-height:50px}.summary-label{display:block;color:#59636d;font-size:10px;font-weight:700;letter-spacing:.06em;text-transform:uppercase}.summary-value{display:block;margin-top:3px;font-size:13px;font-weight:600;overflow-wrap:anywhere}' +
            'details{border:1px solid #d5d9dc;border-radius:6px;background:#fff}summary{cursor:pointer;font-size:12px;font-weight:700;padding:8px 10px}pre{margin:0;max-height:210px;overflow:auto;background:#20262b;color:#e8eef2;border-radius:0 0 6px 6px;padding:12px;white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.45 "Splunk Platform Mono",Consolas,monospace}' +
            '.actions{display:flex;justify-content:flex-start;align-items:center;gap:12px;margin-top:10px}.message{font-size:12px;color:#28620d}.message.error{color:#a3211f}' +
            'button{border:0;border-radius:5px;background:#006d9c;color:#fff;font-weight:700;padding:10px 16px;cursor:pointer}button:disabled{opacity:.45;cursor:not-allowed}button:focus,pre:focus,summary:focus{outline:2px solid #0b6a88;outline-offset:2px}' +
            '@media(max-width:850px){.summary-grid{grid-template-columns:1fr 1fr}}@media(max-width:700px){.summary-grid{grid-template-columns:1fr}.actions{align-items:stretch;flex-direction:column}button{width:100%}}';
        root.appendChild(style);
        var row = state.row || {}, draft, result;
        try { draft = draftFromRow(row); result = validateDraft(draft); }
        catch (error) { result = {definition: null, errors: [error.message]}; }
        var gateReady = row.can_submit === "true" && !!row.submit_token && !row.workflow_error;
        var shell = node("div", {"class": "submit"});
        var gateText = row.workflow_error || (row.can_submit === "true"
            ? "Signed in as " + (row.workflow_actor || "…") + ". Submission creates a review request and does not activate a detection."
            : "Signed in as " + (row.workflow_actor || "…") + ". The required permission to submit is missing.");
        shell.appendChild(node("div", {"class": "gate" + (gateReady ? "" : " blocked"), "role": "status"}, gateText));
        shell.appendChild(node("div", {"class": "validation " + (result.errors.length ? "invalid" : "valid"), "role": "status", "aria-live": "polite"}, result.errors.length ? result.errors[0] : "Required fields checked. On submission, the server validates the definition and saves an inactive ES version."));
        var summary = node("div", {"class": "summary-grid", "aria-label": "Detection summary"});
        function card(label, value) {
            var item=node("div", {"class":"summary-card"});
            item.appendChild(node("span", {"class":"summary-label"}, label));
            item.appendChild(node("strong", {"class":"summary-value"}, value || "—"));
            summary.appendChild(item);
        }
        var outputLabels={findings:"Finding",intermediate_findings:"Intermediate Findings",both:"Finding + Intermediate Findings",none:"No output object"};
        var definition=result.definition || {};
        var selectedBaseVersion = "";
        if (clean(draft.change_type)==="update" && clean(draft.imported_definition)) {
            try { selectedBaseVersion = String(parseObject(draft.imported_definition, "Base version").version || ""); } catch(ignore) {}
        }
        card("Operation", clean(draft.change_type)==="update" ? "Edit existing detection" : "Create new detection");
        card("Detection", definition.name || clean(draft.name));
        card("Type", definition.type || clean(draft.analytic_type));
        if (clean(draft.change_type)==="update") card("Base version", "Model v" + (selectedBaseVersion || "—") + " · " + (clean(draft.base_status)==="active" ? "active" : "inactive"));
        card("Output", outputLabels[clean(draft.output)] || clean(draft.output));
        card("Schedule", clean(draft.cron) ? clean(draft.cron) + " · " + clean(draft.earliest) + " to " + clean(draft.latest) : "—");
        card("Staging status", "ES version remains inactive (disabled = 1)");
        shell.appendChild(summary);
        if (result.definition) {
            var technical=node("details");
            technical.appendChild(node("summary", {}, "Show technical model"));
            technical.appendChild(node("pre", {"tabindex": "0", "aria-label": "Generated inactive detection definition"}, JSON.stringify(result.definition, null, 2)));
            shell.appendChild(technical);
        }
        var actions = node("div", {"class": "actions"});
        var submit = node("button", {"type": "button"}, "Submit inactive ES version");
        submit.disabled = state.busy || !gateReady || result.errors.length > 0;
        submit.addEventListener("click", function () {
            if (!result.definition || submit.disabled) return;
            var checked=validateDraft(draft); if(checked.errors.length){state.message=checked.errors[0];state.error=true;render();return;}
            var submitOperation=operationId();
            state.busy = true; state.error = false; state.message = "Creating and binding inactive ES version and audit artifact …"; render();
            post({operation_id:submitOperation, action_token: row.submit_token, change_type: clean(draft.change_type), reason: clean(draft.reason), model: result.definition, base_model: clean(draft.change_type) === "update" ? parseObject(draft.imported_definition, "The selected canonical base version") : null, base_request_id: clean(draft.change_type) === "update" ? clean(draft.bound_base_request_id) : "", base_candidate_hash: clean(draft.change_type) === "update" ? clean(draft.base_candidate_hash) : ""})
                .then(function (response) {
                    requireReadBack(response);
                    if (!response.request || !response.request._key) throw new Error("The server did not return a request ID; status unknown.");
                    if (clean(draft.change_type) === "create" && !clean(draft.detection_id)) markCreateSubmitted(result.definition);
                    state.message = requestMessage(response) + " · Operation: " + (response.operation_id || submitOperation);
                })
                .catch(function (error) { state.message = error.message + (error.message.indexOf(submitOperation) < 0 ? " · Operation: " + submitOperation : ""); state.error = true; })
                .finally(function () { state.busy = false; render(); refresh(); });
        });
        actions.appendChild(submit);
        if (clean(draft.change_type) === "create" && !clean(draft.detection_id)) {
            var beginNew = node("button", {"type": "button"}, "Start new detection");
            beginNew.disabled = state.busy;
            beginNew.addEventListener("click", function () {
                if (state.busy) return;
                newCreateDraft();
                render();
            });
            actions.appendChild(beginNew);
        }
        actions.appendChild(node("span", {"class": "message" + (state.error ? " error" : ""), "role": "status", "aria-live": "polite"}, state.message));
        shell.appendChild(actions); root.appendChild(shell);
    }
    function receive(next) { actionTransport.receive(next); state.row = firstRow(next); render(); }
    function boot() {
        var api = globalThis.DashboardExtensionAPI;
        if (!api || !document.getElementById("root")) { setTimeout(boot, 25); return; }
        state.api = api;
        if (typeof api.addDataSourcesListener === "function") api.addDataSourcesListener(receive);
        try { if (typeof api.getDataSources === "function") state.row = firstRow(api.getDataSources()); } catch (ignore) {}
        render();
    }
    return {blankDraft: blankDraft, buildDefinition: buildDefinition, validateDraft: validateDraft, forbiddenKey: forbiddenKey, metadataDetectionId: metadataDetectionId, draftFromRow: draftFromRow, endpoint:endpoint, localePrefix:localePrefix, requireReadBack:requireReadBack, requestMessage:requestMessage, boot: boot};
}));
