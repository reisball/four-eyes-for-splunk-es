"""Fresh-interpreter regression for pilot modules cached by persistentPython."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "app/four_eyes_for_splunk_es/bin"

# Explicit historical names keep a reverted import from escaping poisoning.
LEGACY_NAMES = {
    "four_eyes_action": "dap_action",
    "four_eyes_builder": "dap_builder",
    "four_eyes_carrier": "dap_carrier",
    "four_eyes_claims": "dap_claims",
    "four_eyes_dac": "dap_dac",
    "four_eyes_es_delivery": "dap_es_delivery",
    "four_eyes_logic": "dap_logic",
    "four_eyes_nonce": "dap_nonce",
    "four_eyes_observability": "dap_observability",
    "four_eyes_rbac": "dap_rbac",
    "four_eyes_release_gate": "dap_release_gate",
    "four_eyes_runtime": "dap_runtime",
    "four_eyes_search_builder": "dap_search_builder",
    "four_eyes_workflow": "dap_workflow",
    "four_eyes_rest": "detection_approval_rest",
    "four_eyes_action_rest": "detection_approval_action_rest",
}

PRELUDE = r"""
import ast
import importlib
import json
import os
from pathlib import Path
import sys
import types

assert sys.flags.isolated and sys.dont_write_bytecode
assert not any(key.upper().startswith("GIT") for key in os.environ)
bin_path = Path(sys.argv[1]).resolve()
legacy_names = json.loads(sys.argv[2])
sys.path.insert(0, str(bin_path))

def forbidden_network(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.bind"):
        raise AssertionError("Regression must not use a live network: " + event)
sys.addaudithook(forbidden_network)

# Only Splunk transport/persistent-connection API are replaced, not app code.
for name in ("splunk", "splunk.rest", "splunk.Intersplunk",
             "splunk.persistconn", "splunk.persistconn.application"):
    module = types.ModuleType(name)
    module.__path__ = []
    sys.modules[name] = module
    parent, _, child = name.rpartition(".")
    if parent:
        setattr(sys.modules[parent], child, module)
sys.modules["splunk.persistconn.application"].PersistentServerConnectionApplication = object
calls = []
def simple_request(uri, **kwargs):
    calls.append((uri, kwargs))
    return {"status": 200}, '{"_key": "isolation-probe"}'
sys.modules["splunk.rest"].simpleRequest = simple_request

accesses = []
class LegacySentinel(types.ModuleType):
    def __getattr__(self, attribute):
        accesses.append((self.__name__, attribute))
        raise AssertionError("Legacy cached module accessed: %s.%s" %
                             (self.__name__, attribute))
sentinels = {}
for name in legacy_names.values():
    sentinel = LegacySentinel(name)
    sentinel.__file__ = "/opt/splunk/etc/apps/detection_approval_pilot/bin/" + name + ".py"
    sentinel.__path__ = []
    sentinel.__package__ = ""
    sys.modules[name] = sentinel
    sentinels[name] = sentinel

def assert_current_repository(handler):
    runtime = importlib.import_module("four_eyes_runtime")
    assert handler.SplunkKVRepository is runtime.SplunkKVRepository
    assert handler.SplunkKVRepository.__module__ == "four_eyes_runtime"
    calls.clear()
    record = handler.SplunkKVRepository("offline-test-token").get("isolation-probe")
    assert record["_key"] == "isolation-probe"
    assert calls == [(
        "/servicesNS/nobody/four_eyes_for_splunk_es/storage/collections/data/four_eyes_requests/isolation-probe",
        {"sessionKey": "offline-test-token", "method": "GET", "raiseAllErrors": True},
    )], calls
"""


class NativeModuleIsolationTests(unittest.TestCase):
    def run_isolated(self, script, *arguments):
        # -I ignores PYTHONPATH/user site; -B prevents source bytecode writes.
        # No inherited Git bindings or shared user config enter the subprocess.
        env = {key: value for key, value in os.environ.items()
               if not key.upper().startswith("GIT")}
        with tempfile.TemporaryDirectory(prefix="four-eyes-import-") as directory:
            env.update(HOME=directory, XDG_CONFIG_HOME=directory)
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-c",
                 PRELUDE + "\n" + textwrap.dedent(script),
                 str(BIN), json.dumps(LEGACY_NAMES), *arguments],
                cwd=directory, env=env, text=True, capture_output=True, timeout=30,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_handlers_ignore_poisoned_pilot_cache_in_either_order(self):
        for first, second in [
            ("four_eyes_rest", "four_eyes_action_rest"),
            ("four_eyes_action_rest", "four_eyes_rest"),
        ]:
            with self.subTest(first=first):
                self.run_isolated("""
                    handlers = [importlib.import_module(name) for name in sys.argv[3:]]
                    for handler in handlers:
                        assert_current_repository(handler)
                    rest = sys.modules["four_eyes_rest"]
                    action = sys.modules["four_eyes_action_rest"]
                    runtime = sys.modules["four_eyes_runtime"]
                    assert runtime.APP == rest.APP == "four_eyes_for_splunk_es"
                    assert runtime.APP_VERSION == action.APP_VERSION == rest.VERSION == "0.10.3"
                    assert runtime.CLAIMS == "four_eyes_claims"
                    assert runtime.dac_contract_report()["contract"]["app_version"] == "0.10.3"
                    assert runtime.kv_uri(runtime.NONCES) == (
                        "/servicesNS/nobody/four_eyes_for_splunk_es/storage/collections/data/four_eyes_nonces")
                    assert rest.DetectionWorkflow is action.DetectionWorkflow
                    assert rest.DetectionWorkflow.__module__ == "four_eyes_workflow"
                    assert runtime.SplunkESVersionDelivery.__module__ == "four_eyes_es_delivery"
                    assert runtime.ArtifactReleaseGate.__module__ == "four_eyes_release_gate"
                    assert not accesses, accesses
                    assert all(sys.modules[name] is sentinel for name, sentinel in sentinels.items())
                """, first, second)

    def test_all_shipped_sibling_imports_resolve_to_own_modules(self):
        self.run_isolated("""
            paths = sorted(bin_path.glob("*.py"))
            assert paths, "No shipped Python modules found"
            assert all(path.stem.startswith("four_eyes_") for path in paths), paths
            assert set(legacy_names).issubset({path.stem for path in paths})
            for path in paths:
                module = importlib.import_module(path.stem)
                assert Path(module.__file__).resolve() == path
                # Inspect the actual bindings too: a cached class/function can
                # retain old globals even when its import succeeds.
                tree = ast.parse(path.read_text(), filename=str(path))
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom):
                        source = node.module or ""
                        assert source.split(".")[0] not in sentinels, (path, source)
                        if source.startswith("four_eyes_"):
                            sibling = importlib.import_module(source)
                            assert Path(sibling.__file__).resolve().parent == bin_path
                            for alias in node.names:
                                assert alias.name != "*", (path, source)
                                bound = getattr(module, alias.asname or alias.name)
                                assert bound is getattr(sibling, alias.name), (path, alias.name)
                    elif isinstance(node, ast.Import):
                        for alias in node.names:
                            assert alias.name.split(".")[0] not in sentinels, (path, alias.name)
                for value in vars(module).values():
                    origin = getattr(value, "__module__", "")
                    assert origin not in sentinels, (path, origin)
                    if isinstance(value, types.ModuleType):
                        assert value.__name__ not in sentinels, (path, value.__name__)
            assert not accesses, accesses
        """)

    def test_controlled_old_import_names_reproduce_stale_runtime_namespace(self):
        self.run_isolated("""
            # Model a valid old cached runtime: imports succeed but its globals
            # send requests to the retired namespace. No historical/live app.
            current_runtime = importlib.import_module("four_eyes_runtime")
            stale = types.ModuleType("dap_runtime")
            stale.__file__ = sentinels["dap_runtime"].__file__
            old_source = (bin_path / "four_eyes_runtime.py").read_text()
            old_source = old_source.replace(
                'APP = "four_eyes_for_splunk_es"', 'APP = "detection_approval_pilot"')
            old_source = old_source.replace('APP_VERSION = "0.10.3"', 'APP_VERSION = "0.10.2"')
            exec(compile(old_source, stale.__file__, "exec"), stale.__dict__)
            assert stale.APP == "detection_approval_pilot"
            assert stale.APP_VERSION == "0.10.2"
            for current, legacy in legacy_names.items():
                if current not in ("four_eyes_rest", "four_eyes_action_rest"):
                    sys.modules[legacy] = importlib.import_module(current)
            sys.modules["dap_runtime"] = stale

            # Revert only imports in memory to reproduce the pre-fix handler.
            path = bin_path / "four_eyes_action_rest.py"
            tree = ast.parse(path.read_text(), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module in legacy_names:
                    node.module = legacy_names[node.module]
            old_handler = types.ModuleType("detection_approval_action_rest")
            old_handler.__file__ = str(path)
            exec(compile(tree, str(path), "exec"), old_handler.__dict__)
            assert old_handler.APP_VERSION == "0.10.2"
            assert old_handler.SplunkKVRepository is stale.SplunkKVRepository
            calls.clear()
            old_handler.SplunkKVRepository("offline-test-token").get("isolation-probe")
            assert calls[0][0].startswith(
                "/servicesNS/nobody/detection_approval_pilot/storage/collections/data/")
            try:
                assert_current_repository(old_handler)
            except AssertionError:
                pass
            else:
                raise AssertionError("Regression oracle accepted the stale cached runtime")
            assert current_runtime.APP_VERSION == "0.10.3"
            assert not accesses, accesses
        """)


if __name__ == "__main__":
    unittest.main()
