import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("offline_checks", ROOT / "tools/offline_checks.py")
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


class StaticTests(unittest.TestCase):
    def test_production_surface(self):
        self.assertGreaterEqual(GATE.static_boundary(ROOT / "endpoint_workbench"), 4)

    def test_network_and_execution_rejected(self):
        for code in ("import socket", "from os import system", "import os\nos.system('synthetic')",
                     "eval('1')", "open('sample')"):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / "bad.py").write_text(code)
                with self.assertRaises(GATE.GateError):
                    GATE.static_boundary(root)


class SarifTests(unittest.TestCase):
    def test_empty_is_valid_but_results_and_bad_runs_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            file = root / "python.sarif"
            with self.assertRaises(GATE.GateError):
                GATE.codeql_gate(root)
            run = {"tool": {"driver": {"name": "CodeQL"}}, "results": []}
            fixture = {"version": "2.1.0", "runs": [run]}
            file.write_text(json.dumps(fixture))
            self.assertEqual(GATE.codeql_gate(root), 1)
            run["results"] = [{"ruleId": "synthetic"}]
            file.write_text(json.dumps(fixture))
            with self.assertRaises(GATE.GateError):
                GATE.codeql_gate(root)
            run["results"] = []
            run["invocations"] = [{"executionSuccessful": False}]
            file.write_text(json.dumps(fixture))
            with self.assertRaises(GATE.GateError):
                GATE.codeql_gate(root)
