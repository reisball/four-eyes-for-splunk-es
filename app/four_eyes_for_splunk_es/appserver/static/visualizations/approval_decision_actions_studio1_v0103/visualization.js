/* Four Eyes Actions — narrow Dashboard Studio action surface. */
(function () {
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

    var actionTransport = createActionTransport(function () { return state.api; });

    var state = {
        api: null,
        request: null,
        requestKey: "",
        selectionEpoch: 0,
        comment: "",
        busy: false,
        message: "",
        error: false
    };

    function installStyles() {
        if (document.getElementById("four-eyes-decision-action-styles-v1")) return;
        var style = document.createElement("style");
        style.id = "four-eyes-decision-action-styles-v1";
        style.textContent = [
            "html,body,#root{height:100%;margin:0}",
            "#root{background:#fff;box-sizing:border-box;color:#171d21;font-family:'Splunk Platform Sans','Proxima Nova',Arial,sans-serif;overflow:auto;padding:10px 12px}",
            "#root *{box-sizing:border-box}",
            ".four-eyes-comment{border:1px solid #818d99;border-radius:4px;color:#171d21;font:12px/1.4 inherit;height:54px;padding:7px;resize:vertical;width:100%}",
            ".four-eyes-actions{align-items:center;display:flex;gap:8px;margin-top:8px}",
            ".four-eyes-button{border:1px solid transparent;border-radius:4px;cursor:pointer;font-size:12px;font-weight:700;padding:8px 13px}",
            ".four-eyes-button:disabled{cursor:not-allowed;opacity:.45}",
            ".four-eyes-approve{background:#1a8929;color:#fff}.four-eyes-reject{background:#c84535;color:#fff}",
            ".four-eyes-message{color:#307b30;font-size:11px;margin-left:auto;text-align:right}.four-eyes-message.four-eyes-error{color:#c84535}",
            ".four-eyes-empty{color:#5c6773;padding:25px;text-align:center}",
            "@media(max-width:850px){.four-eyes-actions{align-items:stretch;flex-wrap:wrap}.four-eyes-message{flex-basis:100%;text-align:left}}"
        ].join("");
        document.head.appendChild(style);
    }

    function firstRow(sourceState) {
        var sources = sourceState && (sourceState.dataSources || sourceState);
        if (sources && sources.dataSources) sources = sources.dataSources;
        var primary = sources && sources.primary && sources.primary.data;
        if (!primary || !primary.fields) return null;
        var row = {};
        var fields = primary.fields || [];
        var columns = primary.columns || [];
        for (var i = 0; i < fields.length; i += 1) {
            var name = fields[i] && fields[i].name ? fields[i].name : fields[i];
            var column = columns[i] || [];
            row[name] = column.length ? String(column[0] == null ? "" : column[0]) : "";
        }
        return row._key ? row : null;
    }

    function isTrue(value) {
        return value === true || String(value).toLowerCase() === "true";
    }

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function endpoint(path) {
        var match = String(globalThis.location && globalThis.location.pathname || "").match(/^\/([A-Za-z]{2,3}(?:-[A-Za-z0-9]+)*)\//);
        return (match ? "/" + match[1] : "") + "/splunkd/__raw/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval_action" + path;
    }

    function operationId() {
        try { if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") return "op-" + globalThis.crypto.randomUUID().replace(/-/g, ""); } catch (ignore) {}
        return "op-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 18);
    }

    function requestApi(path, method, payload) { return actionTransport.send("decide", payload); }

    function refreshDashboardData() {
        if (!state.api || typeof state.api.triggerDrilldown !== "function") return;
        state.api.triggerDrilldown({
            action: "custom.click",
            payload: { "click.value": String(Date.now()) },
            originalEvent: { type: "click" }
        });
    }

    function render() {
        installStyles();
        var root = document.getElementById("root");
        if (!root) return;
        root.textContent = "";
        var req = state.request;
        var requestEpoch = state.selectionEpoch;
        if (!req) {
            root.appendChild(el("div", "four-eyes-empty", state.message || "No approval request selected."));
            return;
        }

        var own = String(req.review_actor || "").toLowerCase() === String(req.proposer || "").toLowerCase();
        var baseEnabled = !state.busy && req.status === "pending" && isTrue(req.can_decide) && !own && !!req.decision_token;

        var comment = el("textarea", "four-eyes-comment");
        comment.placeholder = "Decision comment (required for rejection)";
        comment.value = state.comment;
        comment.disabled = state.busy;
        comment.addEventListener("input", function () {
            if (state.requestKey === req._key && state.selectionEpoch === requestEpoch) state.comment = comment.value;
        });
        root.appendChild(comment);

        var actions = el("div", "four-eyes-actions");
        var approve = el("button", "four-eyes-button four-eyes-approve", "Approve & activate ES version");
        var reject = el("button", "four-eyes-button four-eyes-reject", "Reject");
        approve.disabled = !baseEnabled || !isTrue(req.can_approve);
        reject.disabled = !baseEnabled || !isTrue(req.can_reject);
        actions.appendChild(approve);
        actions.appendChild(reject);
        actions.appendChild(el("div", "four-eyes-message" + (state.error ? " four-eyes-error" : ""), state.message || req.decision_error || ""));
        root.appendChild(actions);

        function decide(action) {
            if (state.busy || state.requestKey !== req._key || state.selectionEpoch !== requestEpoch ||
                    (action === "approve" ? approve.disabled : reject.disabled)) return;
            var decisionSaved = false;
            var decisionOperation = operationId();
            state.busy = true;
            state.error = false;
            state.message = "Validating decision on the server …";
            render();
            requestApi("/decide", "POST", {
                request_id: req._key,
                candidate_hash: req.candidate_hash,
                decision_token: req.decision_token,
                operation_id: decisionOperation,
                action: action,
                comment: state.comment
            }).then(function (response) {
                if (!response.verification || response.verification.read_back !== true || !response.request || response.request._key !== req._key) {
                    throw new Error("Server-side write verification for the decision is missing; status unknown.");
                }
                decisionSaved = true;
                if (state.requestKey !== req._key || state.selectionEpoch !== requestEpoch) return;
                if (state.request && state.request._key === response.request._key) Object.assign(state.request, response.request);
                state.message = (response.message || "Decision saved.") + " Request: " + response.request._key + " · Operation: " + (response.operation_id || decisionOperation) + ". Refreshing dashboard …";
                state.comment = "";
            }).catch(function (error) {
                if (state.requestKey !== req._key || state.selectionEpoch !== requestEpoch) return;
                state.message = error.message + (error.message.indexOf(decisionOperation) < 0 ? " · Operation: " + decisionOperation : "");
                state.error = true;
            }).finally(function () {
                state.busy = false;
                render();
                if (decisionSaved) refreshDashboardData();
            });
        }

        approve.addEventListener("click", function () { decide("approve"); });
        reject.addEventListener("click", function () { decide("reject"); });
    }

    function acceptDataSources(next) {
        actionTransport.receive(next);
        var request = firstRow(next || null);
        var key = request ? request._key : "";
        if (key !== state.requestKey) {
            state.requestKey = key;
            state.selectionEpoch += 1;
            state.comment = "";
            state.message = "";
            state.error = false;
        }
        state.request = request;
        if (!state.message && request && request.decision_error) {
            state.message = request.decision_error;
            state.error = true;
        }
        render();
    }

    function bootWhenReady() {
        var api = globalThis.DashboardExtensionAPI;
        var root = document.getElementById("root");
        if (!api || !root) {
            setTimeout(bootWhenReady, 25);
            return;
        }
        installStyles();
        state.api = api;
        if (typeof api.addDataSourcesListener === "function") api.addDataSourcesListener(acceptDataSources);
        try {
            if (typeof api.getDataSources === "function") acceptDataSources(api.getDataSources() || null);
        } catch (ignore) {}
        render();
    }

    bootWhenReady();
})();
