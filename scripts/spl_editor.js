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
