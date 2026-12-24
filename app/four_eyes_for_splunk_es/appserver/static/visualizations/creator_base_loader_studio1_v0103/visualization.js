/* Token adapter for one server-projected Four Eyes/ES base version selected by native Studio inputs. */
(function (factory) {
    "use strict";
    var api = factory();
    if (typeof module === "object" && module.exports) module.exports = api;
    else api.boot();
}(function () {
    "use strict";

    var state = {api: null, row: null, lastSignature: ""};
    var MODEL_KEYS = "name id version creation_date modification_date author status description search how_to_implement known_false_positives security_domain data_source product type finding intermediate_findings threat_objects analytic_story mitre_attack_id asset_type category schedule custom_schedule execution".split(" ");

    function clean(value) { return String(value == null ? "" : value).trim(); }
    function parseObject(text) {
        var value;
        try { value = JSON.parse(text); }
        catch (error) { throw new Error("The selected base version is not valid JSON: " + error.message); }
        if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("The selected base version is incomplete.");
        Object.keys(value).forEach(function (key) {
            if (MODEL_KEYS.indexOf(key) < 0) throw new Error("Unknown field in the base version: " + key);
        });
        MODEL_KEYS.filter(function (key) { return ["finding", "intermediate_findings", "threat_objects", "schedule", "execution"].indexOf(key) < 0; }).forEach(function (key) {
            if (!Object.prototype.hasOwnProperty.call(value, key)) throw new Error("The base version is missing the required field " + key + ".");
        });
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value.id) || !Number.isInteger(value.version) || value.version < 1) throw new Error("The base version does not have a valid UUID or model version.");
        if (!value.custom_schedule || value.schedule != null) throw new Error("The base version does not have a supported schedule.");
        return value;
    }
    function importPayload(text) {
        text = clean(text);
        var d = parseObject(text), schedule = d.custom_schedule, finding = d.finding, intermediate = d.intermediate_findings;
        var execution = d.execution || {severity:"medium",comparator:"greater than",threshold:0,throttle:false,throttle_period:"",throttle_fields:[],schedule_priority:"default"};
        var output = finding ? (intermediate ? "both" : "findings") : (intermediate ? "intermediate_findings" : "none");
        var payload = {
            change_type:"update", detection_id:d.id, imported_definition:text, imported_snapshot:text,
            name:d.name, description:d.description, search:d.search,
            earliest:schedule.earliest_time, latest:schedule.latest_time,
            security_domain:d.security_domain.replace(/^./,function(c){return c.toUpperCase();}), mode:"Manual",
            output:output, analytic_type:d.type, model_status:d.status,
            finding_name:finding ? finding.title : "", finding_entity:finding && finding.entity ? finding.entity.field : "",
            finding_score:finding && finding.entity ? String(finding.entity.score) : "", finding_entity_type:finding && finding.entity ? finding.entity.type : "user",
            risk_message:"", entity_rows:JSON.stringify(intermediate ? intermediate.entities.map(function(e){return {entity:e.field,score:String(e.score),type:e.type,message:e.message};}) : []),
            threat_rows:JSON.stringify((d.threat_objects || []).map(function(t){return {key:t.field,value:t.type};})),
            mitre_ids:d.mitre_attack_id.join(", "), cron:schedule.cron_schedule, schedule_window:schedule.schedule_window,
            severity:execution.severity.replace(/^./,function(c){return c.toUpperCase();}),
            comparator:execution.comparator, threshold:String(execution.threshold),
            throttle:execution.throttle ? "1" : "0", throttle_period:execution.throttle_period,
            throttle_fields:execution.throttle_fields.join(", "), schedule_priority:execution.schedule_priority,
            additional_rows:"[]", annotation_rows:"[]", advanced:"0", alert_type:"number of results", trigger_frequency:"once"
        };
        ["how_to_implement","known_false_positives","data_source","analytic_story","asset_type","category"].forEach(function(k){payload[k]=Array.isArray(d[k]) ? JSON.stringify(d[k]) : d[k];});
        ["ui_dispatch_context","intermediate_score","finding_description","investigation_type","default_owner","default_status","next_steps","recommended_actions","custom_condition"].forEach(function(k){payload[k]="";});
        return payload;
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
    function emit(payload) {
        if (!state.api || typeof state.api.triggerDrilldown !== "function") return;
        var eventPayload = {};
        Object.keys(payload).forEach(function (key) { eventPayload["click." + key] = payload[key]; });
        state.api.triggerDrilldown({action:"custom.click",payload:eventPayload,originalEvent:{type:"change"}});
    }
    function clearBinding() {
        emit({bound_base_request_id:"",base_candidate_hash:"",base_eligible:"false",base_status:"",imported_definition:"",imported_snapshot:""});
    }
    function render(message, error) {
        var root = document.getElementById("root"), row = state.row || {};
        if (!root) return;
        var status = message;
        if (!status) {
            if (row.change_type !== "update") status = "A base version is not required for a new detection.";
            else if (!clean(row.candidate_model)) status = "Select a detection, then its base version.";
            else if (row.eligible_for_submit === "true") status = "The active base version is fully loaded and bound on the server.";
            else status = "This historical or inactive version is loaded for viewing only and cannot be submitted as an update base.";
        }
        root.innerHTML = '<style>html,body,#root{margin:0;width:100%;height:100%;font-family:"Splunk Platform Sans",Arial,sans-serif;color:#171d21}*{box-sizing:border-box}.state{height:100%;display:flex;align-items:center;border:1px solid #ccd5db;border-left:4px solid '+(error || (row.change_type === "update" && row.eligible_for_submit !== "true")?'#d93f3c':'#2c7a2c')+';border-radius:6px;background:'+(error?'#fff1f0':'#f7fbf5')+';padding:10px 13px;font-size:12px;line-height:1.45}</style><div class="state" role="status" aria-live="polite"></div>';
        root.querySelector(".state").textContent = status;
    }
    function receive(next) {
        var row = firstRow(next);
        state.row = row || {};
        // Without a selection row a mount knows nothing yet and must decide nothing.
        if (!row) { render(); return; }
        if (row.change_type !== "update") {
            if (clean(row.bound_base_request_id)) clearBinding();
            state.lastSignature = "create";
            render();
            return;
        }
        if (!clean(row.candidate_model)) {
            if (clean(row.bound_base_request_id)) clearBinding();
            state.lastSignature = "update:";
            render();
            return;
        }
        var signature = clean(row.base_request_id) + ":" + clean(row.base_candidate_hash);
        var bound = !!clean(row.bound_base_request_id) && clean(row.bound_base_request_id) === clean(row.base_request_id);
        // The server binding of this selection survived from an earlier mount. Adopt it
        // instead of replacing edited fields and editor state with the original base.
        if (bound && !state.lastSignature) state.lastSignature = signature;
        if (!bound || state.lastSignature !== signature) {
            try {
                var payload = importPayload(row.candidate_model);
                payload.bound_base_request_id = clean(row.base_request_id);
                payload.base_candidate_hash = clean(row.base_candidate_hash);
                payload.base_eligible = clean(row.eligible_for_submit);
                payload.base_status = clean(row.version_state);
                payload.import_epoch = String(Date.now());
                emit(payload);
                state.lastSignature = signature;
            } catch (error) {
                clearBinding();
                render(error.message, true);
                return;
            }
        }
        render();
    }
    function boot() {
        var api = globalThis.DashboardExtensionAPI;
        if (!api || !document.getElementById("root")) { setTimeout(boot, 25); return; }
        state.api = api;
        if (typeof api.addDataSourcesListener === "function") api.addDataSourcesListener(receive);
        try { if (typeof api.getDataSources === "function") receive(api.getDataSources()); } catch (ignore) {}
        if (!state.row) render();
    }
    return {parseObject:parseObject,importPayload:importPayload,firstRow:firstRow,boot:boot};
}));
