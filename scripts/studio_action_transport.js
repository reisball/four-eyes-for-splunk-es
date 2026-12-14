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
