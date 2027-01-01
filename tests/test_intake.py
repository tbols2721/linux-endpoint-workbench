import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from endpoint_workbench.__main__ import main
from endpoint_workbench.evidence import EvidenceError, MAX_BYTES, parse
from endpoint_workbench.intake import inspect_intake
from endpoint_workbench.synthetic import generate

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = (ROOT / "fixtures/synthetic.json").read_bytes()
BASE_FIELDS = {"intake_report_version", "assessment", "source_authentication",
               "action_authorization", "coverage_assessment", "limitations", "status"}
MARKER = "synthetic-private-marker"


def invocation(filename, *args):
    return subprocess.run(
        [sys.executable, "-B", "-m", "endpoint_workbench", "validate",
         "--input", str(filename), *args], cwd=ROOT, capture_output=True,
        text=True, timeout=5,
    )


def encoded(bundle):
    return json.dumps(bundle).encode("utf-8")


class IntakeTests(unittest.TestCase):
    def assert_boundary(self, receipt):
        self.assertEqual(receipt["intake_report_version"], 1)
        self.assertEqual(receipt["assessment"], "structural_validation_only")
        for key in ("source_authentication", "action_authorization", "coverage_assessment"):
            self.assertEqual(receipt[key], "not_performed")
        self.assertIn("remains untrusted", " ".join(receipt["limitations"]))

    def test_exact_accepted_receipt_and_input_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / f"{MARKER}.json"
            value = json.loads(FIXTURE)
            value["bundle_id"] = MARKER
            original = encoded(value)
            path.write_bytes(original)
            first = invocation(path)
            self.assertEqual(first.returncode, 0)
            self.assertEqual(first.stderr, "")
            self.assertEqual(first.stdout, invocation(path).stdout)
            receipt = json.loads(first.stdout)
            self.assertEqual(set(receipt), BASE_FIELDS | {
                "evidence_schema_version", "input_sha256", "supplied_counts"})
            self.assert_boundary(receipt)
            self.assertEqual(receipt["status"], "accepted")
            self.assertEqual(receipt["input_sha256"], hashlib.sha256(original).hexdigest())
            self.assertEqual(receipt["supplied_counts"], {
                key: len(value[key]) for key in ("assets", "telemetry", "events")})
            self.assertNotIn(MARKER, first.stdout)
            self.assertNotIn("model-demo", first.stdout)
            self.assertNotIn("read_workspace", first.stdout)
            self.assertNotIn(str(value["analysis_at"]), first.stdout)
            self.assertNotIn(value["assets"][0]["approved_sha256"], first.stdout)
            path.write_bytes(original + b"\n")
            other = json.loads(invocation(path).stdout)
            self.assertNotEqual(other["input_sha256"], receipt["input_sha256"])
            self.assertEqual(other["supplied_counts"], receipt["supplied_counts"])
            self.assertEqual(path.read_bytes(), original + b"\n")

    def test_accepted_markdown_and_no_analysis_calls(self):
        path = ROOT / "fixtures/synthetic.json"
        with patch("endpoint_workbench.__main__.analyze") as analyze, \
                patch("endpoint_workbench.__main__.quality") as quality, \
                patch("endpoint_workbench.__main__.explain") as explain, \
                redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            code = main(["validate", "--input", str(path), "--format", "markdown"])
            self.assertEqual(code, 0)
            for operation in (analyze, quality, explain):
                operation.assert_not_called()
            self.assertIn("Structural validation only", stdout.getvalue())
            self.assertIn("Input SHA-256:", stdout.getvalue())
            self.assertNotIn("model-demo", stdout.getvalue())
            self.assertEqual(stderr.getvalue(), "")

    def test_stage_specific_fail_closed_differential_and_privacy(self):
        def with_field(section, key, entry):
            value = json.loads(FIXTURE)
            target = value if section == "bundle" else value[section][0]
            target[key] = entry
            return encoded(value)

        cases = [
            ("json", b'{"x":1,"\\u0078":2}'),
            ("json", b'{"x":NaN}'),
            ("json", b"\xff"),
            ("json", b"[" * 9 + b"]" * 9),
            ("json", b'{"x":3.5}'),
            ("json", b'{"x":999999999999}'),
            ("json", b'{"comment":"' + MARKER.encode() + b'"'),
            ("bundle", with_field("bundle", "comment", MARKER)),
            ("bundle", with_field("bundle", "schema_version", True)),
            ("assets", with_field("assets", "unknown", MARKER)),
            ("assets", with_field("assets", "id", "invalid/" + MARKER)),
            ("telemetry", with_field("telemetry", "asset_id", MARKER)),
            ("events", with_field("events", "payload", {"comment": MARKER})),
            ("events", with_field("events", "telemetry_id", MARKER)),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / f"{MARKER}.json"
            for stage, data in cases:
                with self.subTest(stage=stage, data=data[:30]):
                    path.write_bytes(data)
                    with self.assertRaises(EvidenceError) as caught:
                        parse(data)
                    self.assertEqual(caught.exception.stage, stage)
                    result = invocation(path)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertNotIn(MARKER, result.stderr)
                    receipt = json.loads(result.stderr)
                    self.assertEqual(set(receipt), BASE_FIELDS | {"failed_stage", "detail"})
                    self.assert_boundary(receipt)
                    self.assertEqual(receipt["status"], "rejected")
                    self.assertEqual(receipt["failed_stage"], stage)
                    self.assertNotIn("input_sha256", receipt)
            markdown_result = invocation(path, "--format", "markdown")
            self.assertEqual(markdown_result.returncode, 1)
            self.assertEqual(markdown_result.stdout, "")
            self.assertIn("Rejected at: `events`", markdown_result.stderr)
            self.assertNotIn(MARKER, markdown_result.stderr)
            # Existing command retains its prior sanitized stderr and exit status.
            previous = subprocess.run([sys.executable, "-B", "-m", "endpoint_workbench",
                                       "analyze", "--input", str(path)], cwd=ROOT,
                                      capture_output=True, text=True, timeout=5)
            self.assertEqual(previous.returncode, 1)
            self.assertTrue(previous.stderr.startswith("Evidence rejected: "))
            self.assertEqual(previous.stdout, "")
            self.assertNotIn(MARKER, previous.stderr)

    def test_file_policy_and_io_rejection_without_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            valid = root / "valid.json"
            valid.write_bytes(FIXTURE)
            link = root / f"{MARKER}-link.json"
            link.symlink_to(valid)
            fifo = root / f"{MARKER}-fifo.json"
            os.mkfifo(fifo)
            oversized = root / f"{MARKER}-large.json"
            oversized.write_bytes(b" " * (MAX_BYTES + 1))
            for path, stage in (
                (link, "file_policy"), (fifo, "file_policy"),
                (oversized, "file_policy"), (root / f"{MARKER}.txt", "file_policy"),
                (root / f"{MARKER}-absent.json", "file_access"),
            ):
                with self.subTest(stage=stage):
                    result = invocation(path)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertNotIn(MARKER, result.stderr)
                    receipt = json.loads(result.stderr)
                    self.assertEqual(receipt["failed_stage"], stage)
                    self.assertEqual(set(receipt), BASE_FIELDS | {"failed_stage", "detail"})

    def test_largest_synthetic_receipt_constant_shape_and_no_health(self):
        # Keep the generator and parser as the only sources of row bounds.
        data, _ = generate(seed=17, groups=8, windows=30)
        bundle = json.loads(data)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic.json"
            path.write_bytes(data)
            r = inspect_intake(path)
            self.assert_boundary(r)
            self.assertEqual(r["status"], "accepted")
            self.assertEqual(r["supplied_counts"], {
                "assets": 128, "telemetry": 224, "events": 1984})
            self.assertLess(len(json.dumps(r)), 2048)
            # A syntactically valid empty evidence set still cannot prove health.
            sparse = copy.deepcopy(bundle)
            sparse["telemetry"] = []
            sparse["events"] = []
            path.write_bytes(encoded(sparse))
            r = inspect_intake(path)
            self.assertEqual(r["status"], "accepted")
            self.assertEqual(r["supplied_counts"]["events"], 0)
            self.assert_boundary(r)
