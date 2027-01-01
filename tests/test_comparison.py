import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from endpoint_workbench.analysis import analyze
from endpoint_workbench.comparison import compare_files
from endpoint_workbench.evidence import MAX_BYTES, parse
from endpoint_workbench.synthetic import generate

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = (ROOT / "fixtures/synthetic.json").read_bytes()
MARKER = "synthetic-private-comparison-marker"
BASE_FIELDS = {"comparison_report_version", "assessment", "source_authentication",
               "action_authorization", "collection_completeness_verified", "status", "limitations"}
ACCEPTED_FIELDS = BASE_FIELDS | {
    "evidence_schema_version", "analyzer_report_version", "reference_input_sha256",
    "candidate_input_sha256", "exact_bytes_equal", "typed_records_equal",
    "analyzer_records_equal", "asset_count", "record_deltas", "finding_deltas", "coverage_delta",
}


def encode(bundle):
    return json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")


def invoke(*args):
    return subprocess.run([sys.executable, "-B", "-m", "endpoint_workbench", *args],
                          cwd=ROOT, capture_output=True, text=True, timeout=10)


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.reference = Path(self.temp.name) / f"{MARKER}-reference.json"
        self.candidate = Path(self.temp.name) / f"{MARKER}-candidate.json"
        self.reference.write_bytes(FIXTURE)
        self.candidate.write_bytes(FIXTURE)

    def actual(self, *args):
        return invoke("compare", "--reference", str(self.reference),
                      "--input", str(self.candidate), *args)

    def assert_boundary(self, receipt):
        self.assertEqual(receipt["assessment"], "supplied_snapshot_comparison_only")
        self.assertEqual(receipt["source_authentication"], "not_performed")
        self.assertEqual(receipt["action_authorization"], "not_performed")
        self.assertIs(receipt["collection_completeness_verified"], False)

    def valid_report(self):
        result = self.actual()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        report = json.loads(result.stdout)
        self.assertEqual(set(report), ACCEPTED_FIELDS)
        self.assertEqual(report["status"], "compared")
        self.assert_boundary(report)
        for secret in (MARKER, "model-demo", "agent-demo", "e-digest",
                       "synthetic-demo-01", "1800003600", "write_workspace", "a"*64, "b"*64):
            self.assertNotIn(secret, result.stdout)
        for name in ("record_deltas", "finding_deltas"):
            for row in report[name].values():
                self.assertEqual(row["reference_count"], row["unchanged"] + row.get("changed", 0) + row["reference_only"])
                self.assertEqual(row["candidate_count"], row["unchanged"] + row.get("changed", 0) + row["candidate_only"])
        return report

    def test_identical_and_reserialized_snapshot(self):
        first = self.valid_report()
        for key in ("exact_bytes_equal", "typed_records_equal", "analyzer_records_equal"):
            self.assertIs(first[key], True)
        self.assertEqual(first["reference_input_sha256"], hashlib.sha256(FIXTURE).hexdigest())
        self.assertEqual(self.actual().stdout, self.actual().stdout)
        value = json.loads(FIXTURE)
        value["assets"][1]["allowed_actions"] = ["read_workspace", "read_config"]
        self.reference.write_bytes(encode(value))
        for name in ("assets", "telemetry", "events"):
            value[name].reverse()
        next(item for item in value["assets"] if item["kind"] == "ai_agent")["allowed_actions"].reverse()
        data = json.dumps(value, indent=2).encode()
        self.candidate.write_bytes(data)
        result = self.valid_report()
        self.assertIs(result["exact_bytes_equal"], False)
        self.assertIs(result["typed_records_equal"], True)
        self.assertIs(result["analyzer_records_equal"], True)
        self.assertEqual(result["candidate_input_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(self.candidate.read_bytes(), data)
        markdown = self.actual("--format", "markdown")
        self.assertEqual(markdown.returncode, 0)
        self.assertIn("Typed records equal: True", markdown.stdout)
        self.assertIn("Reference SHA-256", markdown.stdout)
        self.assertIn("not temporal changes", markdown.stdout)
        self.assertNotIn(MARKER, markdown.stdout)

    def test_equal_finding_counts_can_hide_changed_records(self):
        value = json.loads(FIXTURE)
        value["events"][1]["payload"]["action"] = "read_config"  # synthetic enum, still outside declared set.
        self.candidate.write_bytes(encode(value))
        report = self.valid_report()
        self.assertIs(report["typed_records_equal"], False)
        self.assertIs(report["analyzer_records_equal"], False)
        self.assertEqual(report["record_deltas"]["events"]["changed"], 1)
        self.assertEqual(report["coverage_delta"]["changed"], 0)
        self.assertEqual(report["finding_deltas"]["observation"], {
            "reference_count": 2, "candidate_count": 2, "unchanged": 1,
            "reference_only": 1, "candidate_only": 1,
        })

    def test_changed_payload_can_keep_same_analyzer_records(self):
        value = json.loads(FIXTURE)
        value["events"][0]["payload"]["observed_sha256"] = "c" * 64  # still differs from declared digest
        self.candidate.write_bytes(encode(value))
        report = self.valid_report()
        self.assertIs(report["typed_records_equal"], False)
        self.assertIs(report["analyzer_records_equal"], True)
        self.assertEqual(report["record_deltas"]["events"]["changed"], 1)
        self.assertEqual(report["finding_deltas"]["observation"]["unchanged"], 2)
        self.assertNotIn("c" * 64, self.actual().stdout)

    def test_changed_counts_coverage_and_exact_removal_addition(self):
        value = json.loads(FIXTURE)
        value["events"][0]["payload"]["observed_sha256"] = value["assets"][0]["approved_sha256"]
        value["events"][-1]["id"] = "alternate-synthetic-cpu"
        value["telemetry"][4]["state"] = "unsupported"
        self.candidate.write_bytes(encode(value))
        report = self.valid_report()
        self.assertFalse(report["analyzer_records_equal"])
        self.assertEqual(report["record_deltas"]["events"], {
            "reference_count": 4, "candidate_count": 4, "unchanged": 2,
            "changed": 1, "reference_only": 1, "candidate_only": 1,
        })
        self.assertEqual(report["record_deltas"]["telemetry"]["changed"], 1)
        self.assertEqual(report["coverage_delta"]["changed"], 1)
        self.assertEqual(report["finding_deltas"]["observation"]["reference_only"], 1)
        self.assertEqual(report["finding_deltas"]["observation"]["candidate_only"], 0)
        self.assertEqual(report["finding_deltas"]["correlation"]["reference_only"], 1)
        self.assertEqual(report["finding_deltas"]["correlation"]["candidate_only"], 1)
        self.assertEqual(report["finding_deltas"]["unknown"]["reference_only"], 1)
        self.assertEqual(report["finding_deltas"]["unknown"]["candidate_only"], 1)

    def assert_incompatible(self, expected):
        with patch("endpoint_workbench.comparison.analyze") as analyzer:
            report = compare_files(self.reference, self.candidate)
            analyzer.assert_not_called()
        self.assertEqual(set(report), BASE_FIELDS | {"scope_mismatches"})
        self.assertEqual(report["scope_mismatches"], expected)
        self.assertEqual(report["status"], "not_comparable")
        self.assert_boundary(report)
        result = self.actual()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(json.loads(result.stderr), report)
        self.assertNotIn(MARKER, result.stderr)
        self.assertNotIn("input_sha256", result.stderr)

    def test_scope_rejects_different_declared_identity_time_assets_or_policy(self):
        value = json.loads(FIXTURE)
        value["bundle_id"] = MARKER
        value["analysis_at"] += 1
        value["assets"][0]["approved_sha256"] = "c" * 64
        self.candidate.write_bytes(encode(value))
        self.assert_incompatible(["bundle_identity", "analysis_reference_time", "declared_references"])
        value = json.loads(FIXTURE)
        value["assets"].append({"id": MARKER, "kind": "host"})
        self.candidate.write_bytes(encode(value))
        self.assert_incompatible(["asset_scope"])
        value = json.loads(FIXTURE)
        value["assets"][-1]["kind"] = "executable"  # same declared signal, different kind
        self.candidate.write_bytes(encode(value))
        self.assert_incompatible(["asset_scope"])
        value = json.loads(FIXTURE)
        value["assets"][1]["allowed_actions"] = []
        self.reference.write_bytes(encode(value))
        del value["assets"][1]["allowed_actions"]
        self.candidate.write_bytes(encode(value))
        self.assert_incompatible(["declared_references"])
        value = json.loads(FIXTURE)
        self.reference.write_bytes(FIXTURE)
        del value["assets"][0]["approved_sha256"]
        self.candidate.write_bytes(encode(value))
        self.assert_incompatible(["declared_references"])

    def test_malformed_either_side_and_fixed_failure_output(self):
        value = json.loads(FIXTURE)
        value["events"][2]["payload"]["count"] = True
        duplicate = json.loads(FIXTURE)
        duplicate["events"].append(copy.deepcopy(duplicate["events"][0]))
        cases = [
            (b'{"x":1,"\\u0078":2}', "json"),
            (b"\xff", "json"),
            (b'{"x":3.5}', "json"),
            (b"[" * 9 + b"]" * 9, "json"),
            (b"{}", "bundle"),
            (encode(value), "events"),
            (encode(duplicate), "events"),
            (b" " * (MAX_BYTES + 1), "file_policy"),
            (json.dumps({"note": MARKER}).encode(), "bundle"),
        ]
        for bad, stage in cases:
            for path, side in ((self.reference, "reference"), (self.candidate, "candidate")):
                self.reference.write_bytes(FIXTURE)
                self.candidate.write_bytes(FIXTURE)
                path.write_bytes(bad)
                with self.subTest(stage=stage, side=side):
                    with patch("endpoint_workbench.comparison.analyze") as analyzer:
                        direct = compare_files(self.reference, self.candidate)
                        analyzer.assert_not_called()
                    result = self.actual()
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    report = json.loads(result.stderr)
                    self.assertEqual(report, direct)
                    self.assertEqual(set(report), BASE_FIELDS | {"failed_side", "failed_stage", "detail"})
                    self.assertEqual(report["status"], "rejected")
                    self.assertEqual(report["failed_side"], side)
                    self.assertEqual(report["failed_stage"], stage)
                    self.assertNotIn(MARKER, result.stderr)
                    self.assert_boundary(report)
        self.reference.write_bytes(FIXTURE)
        self.candidate.unlink()
        os.mkfifo(self.candidate)
        result = self.actual("--format", "markdown")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("Rejected candidate", result.stderr)
        self.assertNotIn(MARKER, result.stderr)

    def test_bad_cli_arguments_and_previous_last_input_contract(self):
        for args in (
            ("compare", "--input", str(self.candidate)),
            ("compare", "--reference", str(self.reference), "--reference", str(self.reference), "--input", str(self.candidate)),
            ("compare", "--reference", str(self.reference), "--input", str(self.candidate), "--input", str(self.candidate)),
            ("validate", "--reference", str(self.reference), "--input", str(self.candidate)),
        ):
            result = invoke(*args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "Invalid arguments. Use --help.\n")
        for command in ("validate", "analyze", "quality", "explain"):
            original = invoke(command, "--input", str(self.candidate))
            repeated = invoke(command, "--input", str(Path(self.temp.name) / "absent.json"),
                              "--input", str(self.candidate))
            self.assertEqual((original.returncode, original.stdout, original.stderr),
                             (repeated.returncode, repeated.stdout, repeated.stderr))

    def test_largest_fixture_and_independent_existing_analyzer_oracle(self):
        data, _ = generate(seed=17, groups=8, windows=30)
        original = json.loads(data)
        candidate = copy.deepcopy(original)
        for name in ("assets", "telemetry", "events"):
            candidate[name].reverse()
        self.reference.write_bytes(data)
        self.candidate.write_bytes(encode(candidate))
        report = self.valid_report()
        self.assertEqual(report["asset_count"], 128)
        self.assertEqual(report["record_deltas"]["events"]["unchanged"], 1984)
        self.assertEqual(report["record_deltas"]["telemetry"]["unchanged"], 224)
        self.assertTrue(report["analyzer_records_equal"])
        self.assertFalse(report["exact_bytes_equal"])
        self.assertLess(len(self.actual().stdout), 6000)
        # Independent oracle using existing analyzer's deterministic IDs for
        # these generated fixtures (which have unique IDs).
        base_analysis = analyze(*parse(data))
        for category, row in report["finding_deltas"].items():
            expected = base_analysis["summary"][category]
            self.assertEqual(row["unchanged"], expected)
            self.assertEqual(row["reference_count"], expected)
            self.assertEqual(row["candidate_count"], expected)
