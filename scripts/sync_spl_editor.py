#!/usr/bin/env python3
"""Embed the same SPL editor in isolated Studio iframes; no remote dependencies."""
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
START="/* BEGIN shared SPL editor"
END="/* END shared SPL editor */"
shared=(ROOT/"scripts/spl_editor.js").read_text().rstrip()
for name in ("search_builder_v0103","creator_spl_editor_v0103"):
    path=ROOT/"app/four_eyes_for_splunk_es/appserver/static/visualizations"/name/"visualization.js"
    text=path.read_text()
    begin=text.index(START);end=text.index(END,begin)+len(END)
    path.write_text(text[:begin]+shared+text[end:])
