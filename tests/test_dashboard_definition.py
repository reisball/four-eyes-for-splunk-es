import json,pathlib,re,unittest,xml.etree.ElementTree as ET
ROOT=pathlib.Path(__file__).parents[1];APP=ROOT/"app/four_eyes_for_splunk_es";VIEWS=APP/"default/data/ui/views";NAV=APP/"default/data/ui/nav/default.xml";GRID_WIDTH=1200

def interval_is_covered(start,end,intervals):
 cursor=start
 for left,right in sorted(intervals):
  if right<=cursor:continue
  if left>cursor:return False
  cursor=max(cursor,right)
  if cursor>=end:return True
 return cursor>=end

class DashboardDefinitionTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.definitions={n:json.loads(ET.parse(VIEWS/(n+".xml")).getroot().findtext("definition")) for n in ("overview","approval_queue","creator","spl_workshop","system_status","audit")}
 def test_all_views_are_valid_studio_v2_and_layout_references_resolve(self):
  for name,d in self.definitions.items():
   root=ET.parse(VIEWS/(name+".xml")).getroot();self.assertEqual(root.attrib.get("version"),"2")
   known=set(d.get("inputs",{}))|set(d["visualizations"])
   for layout in d["layout"]["layoutDefinitions"].values():
    for item in layout["structure"]: self.assertIn(item["item"],known,name)
 def test_data_source_graph_has_only_resolved_string_dependencies_and_no_cycles(self):
  for view,d in self.definitions.items():
   sources=d["dataSources"]
   def visit(name,ancestors):
    self.assertIn(name,sources,view+":"+name)
    self.assertNotIn(name,ancestors,view+":"+name)
    source=sources[name]
    self.assertNotIn("base",source.get("dataSources",{}))
    if source["type"]=="ds.chain":
     parent=source["options"]["extend"];self.assertIsInstance(parent,str)
     visit(parent,ancestors|{name})
   for name in sources:visit(name,set())
   for viz in d["visualizations"].values():
    for name in viz.get("dataSources",{}).values():self.assertIn(name,sources,view)
 def test_navigation_exposes_six_split_views_with_overview_home(self):
  entries={v.attrib["name"]:v.attrib for v in ET.parse(NAV).getroot().findall("view")};self.assertEqual(set(entries),set(self.definitions));self.assertEqual(entries["overview"].get("default"),"true");self.assertNotIn("default",entries["approval_queue"])
 def test_every_dashboard_uses_responsive_grid_without_fixed_canvas_scaling(self):
  for name,d in self.definitions.items():
   for layout_name,layout in d["layout"]["layoutDefinitions"].items():
    self.assertEqual(layout["type"],"grid",name+":"+layout_name)
    self.assertNotIn("options",layout,name+":"+layout_name)
   self.assertNotIn("auto-scale",json.dumps(d),name)
 def test_every_grid_item_stays_inside_the_native_1200_column_canvas(self):
  for name,d in self.definitions.items():
   for layout_name,layout in d["layout"]["layoutDefinitions"].items():
    for item in layout["structure"]:
     position=item["position"];label=name+":"+layout_name+":"+item["item"]
     self.assertGreaterEqual(position["x"],0,label)
     self.assertGreater(position["w"],0,label)
     self.assertLessEqual(position["x"]+position["w"],GRID_WIDTH,label)
 def test_every_grid_item_has_continuous_neighbors_or_canvas_edges(self):
  for name,d in self.definitions.items():
   for layout_name,layout in d["layout"]["layoutDefinitions"].items():
    items=layout["structure"]
    canvas_height=max(item["position"]["y"]+item["position"]["h"] for item in items)
    for item in items:
     p=item["position"];label=name+":"+layout_name+":"+item["item"]
     top=[(q["position"]["x"],q["position"]["x"]+q["position"]["w"]) for q in items if q is not item and q["position"]["y"]+q["position"]["h"]==p["y"]]
     bottom=[(q["position"]["x"],q["position"]["x"]+q["position"]["w"]) for q in items if q is not item and q["position"]["y"]==p["y"]+p["h"]]
     left=[(q["position"]["y"],q["position"]["y"]+q["position"]["h"]) for q in items if q is not item and q["position"]["x"]+q["position"]["w"]==p["x"]]
     right=[(q["position"]["y"],q["position"]["y"]+q["position"]["h"]) for q in items if q is not item and q["position"]["x"]==p["x"]+p["w"]]
     self.assertTrue(p["y"]==0 or interval_is_covered(p["x"],p["x"]+p["w"],top),label+":top")
     self.assertTrue(p["y"]+p["h"]==canvas_height or interval_is_covered(p["x"],p["x"]+p["w"],bottom),label+":bottom")
     self.assertTrue(p["x"]==0 or interval_is_covered(p["y"],p["y"]+p["h"],left),label+":left")
     self.assertTrue(p["x"]+p["w"]==GRID_WIDTH or interval_is_covered(p["y"],p["y"]+p["h"],right),label+":right")
 def test_home_is_native_role_aware_and_maps_the_process(self):
  d=self.definitions["overview"]
  self.assertEqual({v["type"] for v in d["visualizations"].values() if not v["type"].startswith("splunk.")},set())
  self.assertEqual(d["visualizations"]["viz_distribution"]["type"],"splunk.pie")
  self.assertEqual(d["visualizations"]["viz_context"]["type"],"splunk.table")
  self.assertIn("① Build a detection",d["visualizations"]["viz_flow"]["options"]["markdown"])
  self.assertIn("authorized creator",d["visualizations"]["viz_flow"]["options"]["markdown"])
  self.assertIn("different authorized Splunk identity",d["visualizations"]["viz_flow"]["options"]["markdown"])
  context=d["dataSources"]["ds_context"]["options"]["query"]
  self.assertIn("/services/authentication/current-context",context)
  self.assertIn("| foureyescarrier",context)
  for capability in ("four_eyes_submit","four_eyes_decide","four_eyes_operate","four_eyes_view"):self.assertIn(capability,context)
  for child in ("ds_total","ds_pending","ds_activated","ds_rejected"):
   self.assertEqual(d["dataSources"][child]["options"]["extend"],"ds_counts")
  self.assertIn('status="approved" AND release_status="activated"',d["dataSources"]["ds_counts"]["options"]["query"])
  self.assertIn('status="approved" AND release_status="activated"',d["dataSources"]["ds_distribution"]["options"]["query"])
  layout=d["layout"]["layoutDefinitions"]["default"]
  self.assertEqual(layout["type"],"grid");self.assertNotIn("options",layout)
  for index,left in enumerate(layout["structure"]):
   a=left["position"]
   for right in layout["structure"][index+1:]:
    b=right["position"]
    overlap=a["x"] < b["x"]+b["w"] and b["x"] < a["x"]+a["w"] and a["y"] < b["y"]+b["h"] and b["y"] < a["y"]+a["h"]
    self.assertFalse(overlap,left["item"]+"/"+right["item"])
 def test_overview_exposes_staged_activated_rejected_stale_lifecycle(self):
  d=self.definitions["approval_queue"];self.assertTrue({"viz_pending","viz_activated","viz_rejected","viz_total","viz_queue","viz_request_summary","viz_decision_context","viz_decision_actions"}.issubset(d["visualizations"]))
  text=json.dumps(d,ensure_ascii=False);self.assertIn("staged_inactive",text);self.assertIn("activated",text);self.assertIn("release_status",text)
  self.assertEqual(d["visualizations"]["viz_request_summary"]["type"],"splunk.table")
  self.assertEqual(d["visualizations"]["viz_decision_context"]["type"],"splunk.table")
  self.assertEqual(d["visualizations"]["viz_decision_actions"]["type"],"four_eyes_for_splunk_es.approval_decision_actions_studio1_v0103")
  self.assertEqual(d["visualizations"]["viz_semantic_diff"]["type"],"splunk.table")
  self.assertEqual(d["visualizations"]["viz_raw_snapshots"]["type"],"splunk.table")
  self.assertEqual(d["dataSources"]["ds_request_summary"]["options"]["extend"],"ds_selected")
  self.assertEqual(d["dataSources"]["ds_decision_context"]["options"]["extend"],"ds_selected")
  self.assertEqual(d["dataSources"]["ds_semantic_diff"]["options"]["extend"],"ds_selected")
  self.assertEqual(d["dataSources"]["ds_raw_snapshots"]["options"]["extend"],"ds_selected")
  semantic_query=d["dataSources"]["ds_semantic_diff"]["options"]["query"]
  self.assertIn("semantic_diff",semantic_query)
  self.assertIn('where NOT like(Field, "%$missing")',semantic_query)
  self.assertIn('Before="{\\"$missing\\": true}"',semantic_query)
  self.assertIn('After="{\\"$missing\\": true}"',semantic_query)
  self.assertIn('where NOT (Before="—" AND After="—")',semantic_query)
  selected_query=d["dataSources"]["ds_selected"]["options"]["query"]
  raw_query=d["dataSources"]["ds_raw_snapshots"]["options"]["query"]
  for obsolete in ("base_snapshot","candidate_snapshot","candidate_conf "):
   self.assertNotIn(obsolete,selected_query)
  self.assertIn("candidate_manifest",selected_query)
  self.assertIn("candidate_manifest_hash",raw_query)
  self.assertIn("semantic_diff_hash",raw_query)
  self.assertIn("es_version_hash",raw_query)
  self.assertIn("| transpose 0",raw_query)
  self.assertIn("release_gate_enabled",d["dataSources"]["ds_selected"]["options"]["query"])
  self.assertIn("gate_reason",d["dataSources"]["ds_selected"]["options"]["query"])
 def test_overview_decision_is_primary_and_raw_snapshots_are_secondary(self):
  d=self.definitions["approval_queue"]
  self.assertEqual([item["layoutId"] for item in d["layout"]["tabs"]["items"]],["layout_review","layout_raw"])
  self.assertEqual([item["label"] for item in d["layout"]["tabs"]["items"]],["Approval & diff","Technical raw data"])
  self.assertTrue(d["layout"]["tabs"]["options"]["showTabBar"])
  review=[item["item"] for item in d["layout"]["layoutDefinitions"]["layout_review"]["structure"]]
  raw=[item["item"] for item in d["layout"]["layoutDefinitions"]["layout_raw"]["structure"]]
  for item in ("viz_request_summary","viz_decision_context","viz_decision_actions","viz_semantic_diff"):self.assertIn(item,review)
  self.assertNotIn("viz_raw_snapshots",review);self.assertEqual(raw,["viz_raw_intro","viz_raw_snapshots"])
  self.assertNotIn("viz_review",review)
  self.assertIn("Activation gate",d["dataSources"]["ds_decision_context"]["options"]["query"])
  self.assertIn("Reviewer and separation of duties",d["dataSources"]["ds_decision_context"]["options"]["query"])
  self.assertIn("own=if(",d["dataSources"]["ds_decision_context"]["options"]["query"])
  self.assertIn("pending=if(",d["dataSources"]["ds_decision_context"]["options"]["query"])
  source=(APP/"appserver/static/visualizations/approval_decision_actions_studio1_v0103/visualization.js").read_text()
  self.assertIn("Approve & activate ES version",source);self.assertIn("Reject",source)
  self.assertNotIn("dap-diff",source);self.assertNotIn("req.base_snapshot",source);self.assertNotIn("req.candidate_conf",source)
  self.assertNotIn("req.detection_name",source);self.assertNotIn("dap-meta",source);self.assertNotIn("dap-access",source)
  self.assertFalse(any((APP/"appserver/static/visualizations/approval_review_studio6").glob("*")))
  custom=[v["type"] for v in d["visualizations"].values() if not v["type"].startswith("splunk.")]
  self.assertEqual(custom,["four_eyes_for_splunk_es.approval_decision_actions_studio1_v0103"])
  positions={item["item"]:item["position"] for item in d["layout"]["layoutDefinitions"]["layout_review"]["structure"]}
  self.assertGreaterEqual(positions["viz_decision_actions"]["h"],160)
  self.assertEqual(positions["viz_request_summary"]["y"],positions["viz_decision_context"]["y"])
  self.assertLess(positions["viz_decision_context"]["y"],positions["viz_decision_actions"]["y"])
  self.assertEqual(positions["viz_decision_actions"]["y"],positions["viz_semantic_diff"]["y"])
 def test_queue_exposes_explicit_selection(self):
  d=self.definitions["approval_queue"];q=d["dataSources"]["ds_queue"]["options"]["query"]
  self.assertIn("table Selection request_id",q);self.assertIn("▶ Open",q)
  for label in ("Creating ES version","Inactive and ready for review","Verifying activation","Active content unverified","Activation blocked","Legacy pending","Legacy ready"):
   self.assertIn(label,q)
  self.assertIn('release_status="activation_unverified"',q)
  self.assertIn('release_status="active_content_unverified"',q)
  self.assertIn('release_status="blocked_gate"',q)
  self.assertEqual(d["visualizations"]["viz_queue"]["eventHandlers"][0]["options"]["tokens"][0],{"key":"row.request_id.value","token":"tok_request_id"})
 def test_creator_tabs_native_inputs_and_narrow_components(self):
  d=self.definitions["creator"];items=d["layout"]["tabs"]["items"]
  self.assertEqual([x["layoutId"] for x in items],["layout_context","layout_search","layout_results","layout_review"])
  self.assertEqual([x["label"] for x in items],["1 · Context","2 · Search","3 · Results","4 · Submit"])
  self.assertEqual({x["type"] for x in d["inputs"].values()},{"input.text","input.dropdown"});self.assertNotIn("input_app_name",d["inputs"])
  custom={x["type"] for x in d["visualizations"].values() if not x["type"].startswith("splunk.")}
  self.assertEqual(custom,{"four_eyes_for_splunk_es.creator_spl_editor_v0103","four_eyes_for_splunk_es.creator_kv_editor_v0103","four_eyes_for_splunk_es.creator_base_loader_studio1_v0103","four_eyes_for_splunk_es.creator_submit_v0103"})
  self.assertEqual(d["inputs"]["input_base_detection"]["dataSources"]["primary"],"ds_creator_detection_options")
  self.assertEqual(d["inputs"]["input_base_version"]["dataSources"]["primary"],"ds_creator_version_options")
  self.assertTrue(d["inputs"]["input_base_detection"]["options"]["selectFirstSearchResult"])
  self.assertTrue(d["inputs"]["input_base_version"]["options"]["selectFirstSearchResult"])
  self.assertEqual(d["visualizations"]["viz_base_summary"]["type"],"splunk.table")
  self.assertEqual(d["visualizations"]["viz_base_loader"]["dataSources"]["primary"],"ds_creator_selected_base")
  self.assertNotIn("viz_import",d["visualizations"]);self.assertNotIn("ds_import",d["dataSources"])
 def test_creator_uses_native_responsive_grid_tab_layout_contract(self):
  d=self.definitions["creator"];layout=d["layout"]
  self.assertNotIn("type",layout)
  self.assertEqual(layout["options"],{"submitButton":False,"submitOnDashboardLoad":True})
  for name,definition in layout["layoutDefinitions"].items():
   self.assertEqual(definition["type"],"grid",name)
   self.assertNotIn("options",definition,name)
   for item in definition["structure"]:
    self.assertEqual(set(item["position"]),{"x","y","w","h"},name+":"+item["item"])
    self.assertGreater(item["position"]["w"],0,name+":"+item["item"])
    self.assertGreater(item["position"]["h"],0,name+":"+item["item"])
  placed=[item["item"] for definition in layout["layoutDefinitions"].values() for item in definition["structure"]]
  for input_id in d["inputs"]:self.assertEqual(placed.count(input_id),1,input_id)
 def test_creator_information_architecture_prioritizes_workflow_and_spl(self):
  d=self.definitions["creator"];definitions=d["layout"]["layoutDefinitions"]
  context={x["item"]:x["position"] for x in definitions["layout_context"]["structure"]}
  search={x["item"]:x["position"] for x in definitions["layout_search"]["structure"]}
  results={x["item"]:x["position"] for x in definitions["layout_results"]["structure"]}
  review={x["item"]:x["position"] for x in definitions["layout_review"]["structure"]}
  self.assertLess(context["input_change_type"]["y"],context["input_name"]["y"])
  self.assertLess(context["input_detection_id"]["y"],context["input_name"]["y"])
  self.assertLess(context["input_base_detection"]["y"],context["input_name"]["y"])
  self.assertLess(context["input_base_version"]["y"],context["input_name"]["y"])
  self.assertLessEqual(search["viz_spl_editor"]["y"],110)
  self.assertIn("viz_entities",results);self.assertIn("viz_threats",results)
  self.assertLess(review["input_reason"]["y"],review["viz_submit"]["y"])
  self.assertLess(context["input_security_domain"]["w"],720)
  self.assertLess(context["input_analytic_type"]["w"],720)
 def test_creator_user_facing_labels_are_consistently_english(self):
  text=json.dumps(self.definitions["creator"],ensure_ascii=False)
  for obsolete in ("Pflichtfeld","Threat-Objekte","Suche testen","Einreichen","Änderungsart","Detection bearbeiten"):
   self.assertNotIn(obsolete,text)
 def test_creator_visibility_conditions_are_supported(self):
  d=self.definitions["creator"];conditions=set(d["expressions"]["conditions"]);serialized=json.dumps({"i":d["inputs"],"v":d["visualizations"]})
  for condition in conditions:self.assertIn(condition,serialized)
  self.assertIn("condition_create",conditions);self.assertIn("condition_update",conditions)
  self.assertIn("condition_update",d["visualizations"]["viz_base_loader"]["containerOptions"]["visibility"]["showConditions"])
  self.assertIn("condition_update",d["inputs"]["input_base_detection"]["containerOptions"]["visibility"]["showConditions"])
  self.assertIn("condition_create",d["inputs"]["input_detection_id"]["containerOptions"]["visibility"]["showConditions"])
  self.assertTrue(all("containerOptions" not in item for item in d["layout"]["tabs"]["items"]))
 def test_creator_conditions_and_geometry_are_native_editor_safe(self):
  d=self.definitions["creator"]
  for name,condition in d["expressions"]["conditions"].items():
   self.assertIsNone(re.search(r"\\b(?:AND|OR)\\b",condition["value"]),name)
  limits={"layout_context":1250,"layout_search":1000,"layout_results":1400,"layout_review":650}
  for name,layout in d["layout"]["layoutDefinitions"].items():
   self.assertLessEqual(max(item["position"]["y"]+item["position"]["h"] for item in layout["structure"]),limits[name],name)
   structures=layout["structure"]
   for index,left in enumerate(structures):
    a=left["position"]
    for right in structures[index+1:]:
     b=right["position"]
     overlap=a["x"] < b["x"]+b["w"] and b["x"] < a["x"]+a["w"] and a["y"] < b["y"]+b["h"] and b["y"] < a["y"]+a["h"]
     self.assertFalse(overlap,name+":"+left["item"]+"/"+right["item"])
  search={x["item"]:x["position"] for x in d["layout"]["layoutDefinitions"]["layout_search"]["structure"]}
  review={x["item"]:x["position"] for x in d["layout"]["layoutDefinitions"]["layout_review"]["structure"]}
  self.assertGreaterEqual(search["viz_spl_editor"]["w"],1100)
  self.assertGreaterEqual(search["viz_spl_editor"]["h"],320);self.assertLessEqual(search["viz_spl_editor"]["h"],420)
  self.assertEqual(review["input_reason"]["w"],GRID_WIDTH)
  self.assertNotIn("viz_create_notice",d["visualizations"]);self.assertNotIn("viz_update_notice",d["visualizations"])
 def test_carriers_are_draft_independent_and_have_no_sync_or_app_enumeration(self):
  creator=self.definitions["creator"];operator=self.definitions["system_status"];cq=creator["dataSources"]["ds_carrier"]["options"]["query"];oq=operator["dataSources"]["ds_carrier"]["options"]["query"]
  self.assertIn("submit_token",cq);self.assertIn("release_gate_enabled",cq);self.assertNotIn("tok_search",cq);self.assertNotIn("eligible_apps",cq)
  self.assertIn("release_gate_enabled",oq);self.assertNotIn("sync_token",oq);self.assertNotIn("operator_controls",json.dumps(operator))
 def test_workshop_keeps_authenticated_catalogs_preview_and_action_bridge(self):
  d=self.definitions["spl_workshop"]
  self.assertEqual(d["title"],"SPL Workshop")
  self.assertEqual(d["inputs"],{})
  viz=d["visualizations"]["viz_builder"]
  self.assertEqual(viz["dataSources"]["macros"],"ds_macros")
  self.assertEqual(viz["dataSources"]["lookups"],"ds_lookups")
  self.assertIn("| foureyesbuilder",d["dataSources"]["ds_builder"]["options"]["query"])
  self.assertIn("DA-ESS-ContentUpdate",d["dataSources"]["ds_macros"]["options"]["query"])
  self.assertIn("DA-ESS-UEBAContent",d["dataSources"]["ds_macros"]["options"]["query"])
  self.assertIn("exposure-analytics",d["dataSources"]["ds_lookups"]["options"]["query"])
  preview=d["dataSources"]["ds_preview"]["options"]
  self.assertEqual(preview["query"],"$builder_preview$ | head 100")
  self.assertEqual(preview["queryParameters"],{"earliest":"$global_time.earliest$","latest":"$global_time.latest$"})
  self.assertEqual(viz["eventHandlers"][1]["options"]["tokenNamespace"],"four_eyes_action")
  self.assertEqual(viz["dataSources"]["action"],"ds_action")
 def test_workshop_places_editor_first_and_native_results_immediately_below(self):
  d=self.definitions["spl_workshop"]
  panels=d["layout"]["layoutDefinitions"]["layout_builder"]["structure"]
  self.assertEqual([x["item"] for x in panels],["viz_builder","viz_preview"])
  self.assertEqual(panels[0]["position"]["y"],0)
  self.assertEqual(panels[1]["position"]["y"],panels[0]["position"]["h"])
 def test_systemstatus_current_gate_is_independent_and_drilldown_is_bounded(self):
  d=self.definitions["system_status"]
  self.assertEqual(d["title"],"System status")
  source=d["dataSources"]["ds_carrier"]["options"]
  self.assertEqual(source["queryParameters"],{"earliest":"-1m","latest":"now"})
  self.assertNotIn("global_time",json.dumps(source))
  query=d["dataSources"]["ds_steps"]["options"]["query"]
  self.assertIn("Operation=$tok_operation|s$",query)
  self.assertIn("head 200",query)
  self.assertEqual([i["label"] for i in d["layout"]["tabs"]["items"]],["Overview","Technical details"])
 def test_all_search_tokens_are_string_filtered(self):
  for view,d in self.definitions.items():
   for name,source in d["dataSources"].items():
    q=source["options"]["query"]
    for token,flt in re.findall(r"\$(tok_[A-Za-z0-9_]+)(\|s)?\$",q):self.assertEqual(flt,"|s",view+":"+name+":"+token)
 def test_audit_is_read_only_and_filterable(self):
  d=self.definitions["audit"];q=d["dataSources"]["ds_events"]["options"]["query"]
  for token in ("tok_request_id","tok_status","tok_actor","tok_event_type"):self.assertIn(token,q)
  self.assertIn("sort 0 - event_time",q);self.assertNotIn("approval_review",json.dumps(d))
  for field in ("operation_id","es_version","release_status","Event=case","Reason"):
   self.assertIn(field,q)
  status_items=d["inputs"]["input_status"]["options"]["items"]
  self.assertEqual(len({item["value"] for item in status_items}),len(status_items))
 def test_every_state_and_event_a_view_renders_keeps_its_pinned_label(self):
  # The audit view must tell apart what the operator views deliberately
  # collapse: _mark_stale writes status="stale" next to every blocked release
  # status, so an unlabelled verdict reads as "stale" rather than as a token.
  audit=self.definitions["audit"]["dataSources"]["ds_events"]["options"]["query"]
  for event,label in (("submitted","Request submitted"),("staged_inactive","Inactive ES version staged"),("staging_recovered","ES staging recovered"),("staging_failed","ES staging failed"),("activated","ES version activated"),("released","Legacy release approved · not activated"),("rejected","Request rejected"),("stale","Request stale"),("activation_unverified","Activation not verified"),("active_content_unverified","Activated content not verified"),("activation_not_attempted","No activation attempted · retry possible"),("activation_reconciled","Reconciled · approved version verified active"),("es_activation_gate_enabled","Activation gate opened"),("es_activation_gate_disabled","Activation gate closed")):
   self.assertIn('event_type="%s","%s"'%(event,label),audit,event)
  verdicts=(("staged_inactive","Review pending · ES inactive"),("activated","Activated"),("staged_rejected","Rejected · ES inactive"),("blocked_stage","Staging blocked"),("blocked_tampered","Blocked · candidate changed or corrupt"),("blocked_es_drift","Blocked · ES version drift"),("blocked_gate","Activation blocked · gate changed"),("activation_unverified","Activation uncertain"),("active_content_unverified","Active · content unverified"))
  for status,label in verdicts:
   self.assertIn('release_status="%s","%s"'%(status,label),audit,status)
  self.assertEqual(len({label for _,label in verdicts}),len(verdicts))
  for view,source in (("overview","ds_distribution"),("overview","ds_queue"),("approval_queue","ds_queue"),("approval_queue","ds_request_summary")):
   q=self.definitions[view]["dataSources"][source]["options"]["query"]
   for status,label in (("staged_inactive","Inactive and ready for review"),("activated","Activated"),("activation_unverified","Verifying activation"),("active_content_unverified","Active content unverified"),("blocked_gate","Activation blocked"),("ready","Legacy ready")):
    self.assertIn('release_status="%s","%s"'%(status,label),q,view+":"+source+":"+status)
 def test_system_log_is_internal_bounded_structured_and_independent_of_kv(self):
  d=self.definitions["system_status"]
  self.assertEqual(d["inputs"]["input_time"]["type"],"input.timerange")
  source=d["dataSources"]["ds_logs"]["options"]
  self.assertIn('index=_internal "FOUR_EYES_LOG"',source["query"])
  self.assertIn("spath input=four_eyes_json",source["query"])
  self.assertEqual(source["queryParameters"],{"earliest":"$global_time.earliest$","latest":"$global_time.latest$"})
  self.assertNotIn("inputlookup",json.dumps(d))
  self.assertTrue({"viz_failures","viz_groups","viz_recent","viz_durations"}.issubset(d["visualizations"]))
  self.assertEqual(d["dataSources"]["ds_operation_rollup"]["options"]["extend"],"ds_logs")
  self.assertIn("result_code",source["query"]);self.assertIn("ES_Version",source["query"])
  self.assertIn("BY Operation",d["dataSources"]["ds_operation_rollup"]["options"]["query"])
 def test_custom_visualizations_declare_event_handlers(self):
  for name in ("approval_decision_actions_studio1_v0103","creator_spl_editor_v0103","creator_kv_editor_v0103","creator_base_loader_studio1_v0103","creator_submit_v0103","search_builder_v0103"):
   config=json.loads((APP/"appserver/static/visualizations"/name/"config.json").read_text())
   self.assertTrue(config["hasEventHandlers"])
   self.assertTrue(config["showDrilldown"],name)
  self.assertFalse((APP/"appserver/static/visualizations/operator_controls").exists())

if __name__=="__main__":unittest.main()
