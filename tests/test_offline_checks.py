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


    def test_error_notifications_fail_even_with_empty_results(self):
        for field in GATE.NOTIFICATIONS:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                report = {"version": "2.1.0", "runs": [{
                    "tool": {"driver": {"name": "CodeQL"}}, "results": [],
                    "invocations": [{"executionSuccessful": True,
                                     field: [{"level": "error", "message": {"text": "synthetic"}}]}],
                }]}
                (root / "python.sarif").write_text(json.dumps(report))
                with self.assertRaisesRegex(GATE.GateError, "error notification"):
                    GATE.codeql_gate(root)

    def test_malformed_notification_metadata_fails_closed(self):
        invalid_notices = [None, {}, "notice", [None], [{"level": 1}],
                           [{"level": "unknown"}],
                           [{"level": "warning", "message": "invalid"}],
                           [{"level": "warning", "message": None}],
                           [{"level": "warning", "message": {"text": 1, "id": "synthetic"}}],
                           [{"level": "warning", "message": {"id": "synthetic", "arguments": [1]}}]]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            file = root / "python.sarif"
            run = {"tool": {"driver": {"name": "CodeQL"}}, "results": []}
            fixture = {"version": "2.1.0", "runs": [run]}
            for field in GATE.NOTIFICATIONS:
                for notices in invalid_notices:
                    with self.subTest(field=field, notices=notices):
                        run["invocations"] = [{"executionSuccessful": True, field: notices}]
                        file.write_text(json.dumps(fixture))
                        with self.assertRaises(GATE.GateError):
                            GATE.codeql_gate(root)
                run["invocations"] = [{"executionSuccessful": True, field: [
                    {"level": "warning", "message": {"text": "synthetic warning"}},
                    {"message": {"text": "synthetic default warning"}},
                    {"level": "warning"},
                    {"level": "note", "message": {}},
                    {"level": "none", "message": {"text": ""}},
                    {"level": "note", "message": {"id": "synthetic-message", "arguments": ["synthetic"]}},
                ]}]
                file.write_text(json.dumps(fixture))
                self.assertEqual(GATE.codeql_gate(root), 1)
            for bad in (None, {}, [None], [{}], [{"executionSuccessful": 1}]):
                run["invocations"] = bad
                file.write_text(json.dumps(fixture))
                with self.assertRaises(GATE.GateError):
                    GATE.codeql_gate(root)
            run.pop("invocations")
            run[GATE.NOTIFICATIONS[0]] = []
            file.write_text(json.dumps(fixture))
            with self.assertRaises(GATE.GateError):
                GATE.codeql_gate(root)

    def test_malformed_run_and_tool_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for runs in ("invalid", {}, [None], [{"tool": []}],
                         [{"tool": {"driver": []}, "results": []}],
                         [{"tool": {"driver": {"name": "CodeQL"}}, "results": {}}]):
                (root / "python.sarif").write_text(json.dumps({"version": "2.1.0", "runs": runs}))
                with self.assertRaises(GATE.GateError):
                    GATE.codeql_gate(root)


    def test_notification_effective_descriptor_and_override_levels(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            file = root / "python.sarif"
            driver = {"name": "CodeQL", "notifications": [
                {"id": "scanner-notice", "defaultConfiguration": {"level": "error"}},
            ]}
            notification = {"descriptor": {"id": "scanner-notice"}, "message": {"id": "synthetic-message", "arguments": ["fixture"]}}
            invocation = {"executionSuccessful": True, "toolExecutionNotifications": [notification]}
            run = {"tool": {"driver": driver}, "results": [], "invocations": [invocation]}
            document = {"version": "2.1.0", "runs": [run]}

            def write():
                file.write_text(json.dumps(document))

            write()
            with self.assertRaisesRegex(GATE.GateError, "error notification"):
                GATE.codeql_gate(root)
            driver["notifications"][0]["defaultConfiguration"]["level"] = "warning"
            invocation["notificationConfigurationOverrides"] = [
                {"descriptor": {"index": 0}, "configuration": {"level": "error"}},
            ]
            write()
            with self.assertRaisesRegex(GATE.GateError, "error notification"):
                GATE.codeql_gate(root)
            invocation["notificationConfigurationOverrides"][0]["configuration"]["level"] = "note"
            write()
            self.assertEqual(GATE.codeql_gate(root), 1)
            invocation["notificationConfigurationOverrides"].append(
                {"descriptor": {"id": "scanner-notice"}, "configuration": {"level": "note"}}
            )
            write()
            with self.assertRaises(GATE.GateError):
                GATE.codeql_gate(root)
            invocation.pop("notificationConfigurationOverrides")
            notification["descriptor"]["id"] = "missing"
            write()
            with self.assertRaises(GATE.GateError):
                GATE.codeql_gate(root)

    def test_notification_extension_descriptor_level(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            file = root / "python.sarif"
            run = {
                "tool": {"driver": {"name": "CodeQL"}, "extensions": [
                    {"name": "query-pack", "notifications": [
                        {"id": "notice", "defaultConfiguration": {"level": "error"}},
                    ]},
                ]},
                "results": [],
                "invocations": [{"executionSuccessful": True, "toolConfigurationNotifications": [
                    {"descriptor": {"id": "notice", "index": 0,
                                    "toolComponent": {"index": 0, "name": "query-pack"}}},
                ]}],
            }
            file.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
            with self.assertRaisesRegex(GATE.GateError, "error notification"):
                GATE.codeql_gate(root)
            # Explicit extension override is the effective severity.
            invocation = run["invocations"][0]
            invocation["notificationConfigurationOverrides"] = [{
                "descriptor": {"id": "notice", "toolComponent": {"index": 0}},
                "configuration": {"level": "note"},
            }]
            file.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
            self.assertEqual(GATE.codeql_gate(root), 1)
            invocation.pop("notificationConfigurationOverrides")
            notice = invocation["toolConfigurationNotifications"][0]
            # Conflicting index/identifier cannot silently select another descriptor.
            notice["descriptor"]["id"] = "different-id"
            file.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
            with self.assertRaises(GATE.GateError):
                GATE.codeql_gate(root)
            # Unindexed duplicate descriptor IDs are ambiguous.
            notice["descriptor"]["id"] = "notice"
            notice["descriptor"].pop("index")
            run["tool"]["extensions"][0]["notifications"].append(
                {"id": "notice", "defaultConfiguration": {"level": "warning"}}
            )
            file.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
            with self.assertRaises(GATE.GateError):
                GATE.codeql_gate(root)
