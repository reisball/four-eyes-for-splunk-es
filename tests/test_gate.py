import copy
import datetime as dt
import pathlib
import sys
import types
import unittest

BIN=pathlib.Path(__file__).parents[1]/"app"/"four_eyes_for_splunk_es"/"bin"
sys.path.insert(0,str(BIN))
for name in ["splunk","splunk.rest"]:
    sys.modules.setdefault(name,types.ModuleType(name))
sys.modules["splunk"].rest=sys.modules["splunk.rest"]
import four_eyes_dac
import four_eyes_runtime
from four_eyes_logic import TransitionError
from four_eyes_release_gate import APPROVAL_CONTRACT_PROFILE, ArtifactReleaseGate, GATE_KEY, contract_fingerprint

NOW=dt.datetime(2026,9,5,12,0,tzinfo=dt.timezone.utc)

def contract(version="0.9.4"):
    return {"profile":APPROVAL_CONTRACT_PROFILE,"app_version":version,"source_schema_sha256":"schema","artifact_schema":"four-eyes-content-app-manifest-v1","output":"inactive-versioned-es-detection","content_app_id":"DA-four_eyes_for_splunk_es","content_app_enabled":True,"content_app_bootstrap_required":True,"es_versioning_required":True,"detections_disabled_on_submit":True,"release_effect":"activate-exact-reviewed-es-version","activation_gate_default_enabled":True,"private_es_write_routes":["/detection/versioned","/detection/activation/{detection_name}"]}
def report(value=None):
    value=value or contract(); return {"ok":True,"contract":value,"fingerprint":contract_fingerprint(value)}

class Repo:
    def __init__(self): self.control={}; self.events=[]
    def get_control_optional(self,key): return copy.deepcopy(self.control.get(key))
    def put_control(self,value): self.control[value["_key"]]=copy.deepcopy(value)
    def append_event(self,value): self.events.append(copy.deepcopy(value))

class ArtifactReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.repo=Repo(); self.current=report(); self.gate=ArtifactReleaseGate(self.repo,lambda:copy.deepcopy(self.current),now=lambda:NOW)
    def test_default_on_and_scope_is_activation_only(self):
        self.assertEqual(self.gate.status()["reason"],"default_enabled")
        self.assertEqual(self.gate.require("activate"),self.current["fingerprint"])
        with self.assertRaisesRegex(TransitionError,"only authorizes"): self.gate.require("submit")
    def test_contract_is_purely_local_and_has_no_runtime_or_private_endpoint_identity(self):
        published=self.gate.contract_report()["contract"]
        self.assertEqual(len(published["private_es_write_routes"]),2)
        self.assertEqual(published["content_app_id"], "DA-four_eyes_for_splunk_es")
        self.assertTrue(published["content_app_enabled"])
        self.assertTrue(published["detections_disabled_on_submit"])
        self.assertTrue(published["activation_gate_default_enabled"])
        self.assertNotIn("server",published); self.assertNotIn("products",published); self.assertNotIn("endpoints",published)
    def test_shipped_contract_binds_the_detection_profile_so_a_change_is_not_read_as_tampering(self):
        shipped=four_eyes_runtime.delivery_contract_report()["contract"]
        self.assertEqual(shipped["profile"],APPROVAL_CONTRACT_PROFILE)
        self.assertEqual(shipped["detection_contract_profile"],four_eyes_dac.DETECTION_CONTRACT_PROFILE)
        self.assertNotEqual(shipped["detection_contract_profile"],shipped["profile"])
        moved=dict(shipped,detection_contract_profile=shipped["detection_contract_profile"]+"-next")
        self.assertNotEqual(contract_fingerprint(moved),contract_fingerprint(shipped))
    def test_enable_binds_exact_local_contract_and_audits(self):
        state=self.gate.enable("admin",self.current["fingerprint"],"review-42")
        self.assertTrue(state["enabled"]); self.assertEqual(self.repo.control[GATE_KEY]["acknowledged_by"],"admin")
        self.assertEqual(self.gate.require("activate",self.current["fingerprint"]),self.current["fingerprint"])
        self.assertEqual(self.repo.events[-1]["event_type"],"es_activation_gate_enabled")
    def test_forged_enable_is_rejected_and_contract_change_uses_current_default(self):
        with self.assertRaisesRegex(TransitionError,"no longer current"): self.gate.enable("admin","forged","x")
        self.gate.enable("admin",self.current["fingerprint"],"x"); self.current=report(contract("0.6.1"))
        state=self.gate.status(); self.assertTrue(state["enabled"]); self.assertEqual(state["reason"],"default_enabled")
        self.assertEqual(state["fallback_from"],"contract_changed")
        with self.assertRaisesRegex(TransitionError,"stale local artifact contract"):
            self.gate.require("activate",contract_fingerprint(contract()))
        self.assertEqual(self.gate.require("activate",self.current["fingerprint"]),self.current["fingerprint"])
    def test_unavailable_contract_never_enables(self):
        broken=ArtifactReleaseGate(self.repo,lambda:{"ok":False},now=lambda:NOW)
        self.assertEqual(broken.status()["reason"],"contract_unavailable")
        with self.assertRaises(TransitionError): broken.enable("admin","x","ticket")
    def test_malformed_control_state_never_inherits_default_on(self):
        self.repo.control[GATE_KEY]={"_key":GATE_KEY,"enabled":"true"}
        state=self.gate.status(); self.assertFalse(state["enabled"]); self.assertEqual(state["reason"],"invalid_control_state")
    def test_expiry_falls_back_to_default_on_but_explicit_disable_stays_closed(self):
        gate=ArtifactReleaseGate(self.repo,lambda:self.current,now=lambda:NOW,ttl_hours=1)
        gate.enable("admin",self.current["fingerprint"],"x")
        later=ArtifactReleaseGate(self.repo,lambda:self.current,now=lambda:NOW+dt.timedelta(hours=2),ttl_hours=1)
        state=later.status(); self.assertTrue(state["enabled"]); self.assertEqual(state["fallback_from"],"acknowledgement_expired")
        self.assertFalse(later.disable("admin","maintenance")["enabled"])
        self.current=report(contract("0.9.4"))
        self.assertEqual(later.status()["reason"],"not_enabled")
        with self.assertRaisesRegex(TransitionError,"delivery gate is closed"): later.require("activate")
        self.assertEqual(self.repo.events[-1]["event_type"],"es_activation_gate_disabled")

if __name__=="__main__": unittest.main()
