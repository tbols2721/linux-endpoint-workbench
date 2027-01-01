"""Ground-truth and actual process regression tests for inert synthetic workloads."""
import copy
import hashlib
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from endpoint_workbench.analysis import analyze
from endpoint_workbench.evidence import MAX_ASSETS, MAX_BYTES, MAX_EVENTS, parse
from endpoint_workbench.synthetic import SyntheticError, encode, generate, verify_report

ROOT = Path(__file__).resolve().parents[1]


def invoke(module, *args, cwd=ROOT):
    return subprocess.run([sys.executable, "-B", "-m", module, *args], cwd=cwd,
                          capture_output=True, timeout=40, check=False)


class GeneratorTests(unittest.TestCase):
    def test_determinism_and_exact_fixture_digest(self):
        fixture, truth = generate(17, 2, 3)
        self.assertEqual((fixture, truth), generate(17, 2, 3))
        self.assertNotEqual(fixture, generate(18, 2, 3)[0])
        self.assertEqual(truth["input_sha256"], hashlib.sha256(fixture).hexdigest())
        self.assertTrue(verify_report(analyze(*parse(fixture)), truth))
        self.assertNotIn(b"approved_sha256", encode(truth))
        self.assertNotIn(b"observed_sha256", encode(truth))

    def test_exact_ground_truth_and_boundaries(self):
        fixture, truth = generate(0, 1, 2)
        report = analyze(*parse(fixture))
        self.assertEqual(report["summary"], {"unknown": 12, "observation": 3, "correlation": 2})
        self.assertEqual(truth["fixture_counts"]["assets"], 16)
        self.assertEqual(truth["fixture_counts"]["telemetry"], 28)
        self.assertEqual(truth["fixture_counts"]["events"], 24)
        self.assertTrue(verify_report(report, truth))
        coverage = {(row["asset_id"], row["signal"]): row for row in report["coverage"]}
        self.assertEqual(coverage[("synth-g00-c07", "activity")]["state"], "unreported")
        self.assertEqual(coverage[("synth-g00-c14", "activity")]["state"], "available")
        self.assertEqual(report["analysis_at"] - coverage[("synth-g00-c14", "activity")]["observed_at"], 3600)
        self.assertEqual(coverage[("synth-g00-c04", "integrity")]["state"], "stale")
        self.assertEqual(report["analysis_at"] - coverage[("synth-g00-c04", "integrity")]["observed_at"], 3601)
        for f in report["findings"]:
            if f["category"] == "correlation":
                self.assertEqual(f["asset_id"], "synth-g00-c10")
                self.assertEqual(len([ref for ref in f["evidence_refs"] if ref.startswith("event:")]), 4)
                self.assertEqual(f["measurements"]["activity_count"], 100)
                self.assertEqual(f["measurements"]["cpu_percent_max"], 80)

    def test_near_schema_limits_with_exact_ground_truth(self):
        for seed in (17, 4294967295):
            fixture, truth = generate(seed, 8, 30)
            counts = truth["fixture_counts"]
            self.assertEqual(counts["assets"], MAX_ASSETS)
            self.assertEqual(counts["events"], 1984)
            self.assertLessEqual(counts["events"], MAX_EVENTS)
            self.assertLessEqual(counts["bytes"], MAX_BYTES)
            self.assertEqual(truth["summary"], {"unknown":96,"observation":24,"correlation":240})
            self.assertTrue(verify_report(analyze(*parse(fixture)), truth))

    def test_ground_truth_catches_missing_wrong_and_forged_findings(self):
        data, truth = generate()
        baseline = analyze(*parse(data))

        def rehash(item):
            value = {key: val for key, val in item.items() if key != "finding_id"}
            item["finding_id"] = hashlib.sha256(json.dumps(value, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest()

        for field, value in (("observed_at", 1), ("evidence_refs", []), ("measurements", {}),
                             ("rule_id", "other"), ("confidence_scope", "healthy")):
            report = copy.deepcopy(baseline)
            report["findings"][0][field] = value
            rehash(report["findings"][0])
            report["findings"].sort(key=lambda item: (item["asset_id"], item["rule_id"], item["finding_id"]))
            with self.subTest(field=field), self.assertRaises(SyntheticError):
                verify_report(report, truth)
        for field, value in (("coverage", []), ("summary", {}), ("input_sha256", "wrong"), ("findings", [])):
            report = copy.deepcopy(baseline)
            report[field] = value
            with self.subTest(field=field), self.assertRaises(SyntheticError):
                verify_report(report, truth)
        report = copy.deepcopy(baseline)
        report["findings"].reverse()
        with self.assertRaises(SyntheticError):
            verify_report(report, truth)

    def test_oracle_rejects_bool_float_nonfinite_and_unknown_fields(self):
        data, truth = generate(17, 1, 1)
        baseline = analyze(*parse(data))
        for field, value in (("report_version", True), ("evidence_schema_version", 1.0),
                             ("analysis_at", float(baseline["analysis_at"])),
                             ("limitations", [float("nan")]), ("extra", "unexpected")):
            report = copy.deepcopy(baseline)
            report[field] = value
            with self.subTest(field=field), self.assertRaises(SyntheticError):
                verify_report(report, truth)

        for value in (False, 0.0, True, 1.0, float("inf")):
            report = copy.deepcopy(baseline)
            target = (next(row for row in report["coverage"] if row["event_count"] == int(value))
                      if math.isfinite(value) else report["coverage"][0])
            target["event_count"] = value
            with self.subTest(coverage=value), self.assertRaises(SyntheticError):
                verify_report(report, truth)
        for value in (True, 1.0, float("nan")):
            report = copy.deepcopy(baseline)
            report["summary"]["correlation"] = value
            with self.subTest(summary=value), self.assertRaises(SyntheticError):
                verify_report(report, truth)

        for value in (100.0, float("inf"), float("nan"), True):
            report = copy.deepcopy(baseline)
            item = next(f for f in report["findings"] if f["rule_id"] == "activity_cpu_coincidence")
            item["measurements"]["activity_count"] = value
            # Even a recomputed self-consistent ID must not defeat the oracle.
            fields = {key: val for key, val in item.items() if key != "finding_id"}
            item["finding_id"] = hashlib.sha256(json.dumps(fields, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest()
            report["findings"].sort(key=lambda f: (f["asset_id"], f["rule_id"], f["finding_id"]))
            with self.subTest(measurement=value), self.assertRaises(SyntheticError):
                verify_report(report, truth)

        report = copy.deepcopy(baseline)
        report["findings"][0]["extra"] = "unexpected"
        with self.assertRaises(SyntheticError):
            verify_report(report, truth)


    def test_rejects_bounds_without_generation(self):
        for args in ({"seed":True}, {"seed":-1}, {"seed":4294967296},
                     {"groups":0}, {"groups":9}, {"windows":0}, {"windows":31}):
            with self.subTest(args=args), self.assertRaises(SyntheticError):
                generate(**args)


class ProcessTests(unittest.TestCase):
    def test_actual_generator_and_existing_analyzer_entrypoint(self):
        args = ("--seed", "17", "--groups", "2", "--windows", "3")
        fixture = invoke("endpoint_workbench.synthetic", *args)
        truth = invoke("endpoint_workbench.synthetic", *args, "--format", "truth")
        self.assertEqual(fixture.returncode, 0, fixture.stderr)
        self.assertEqual(truth.returncode, 0, truth.stderr)
        self.assertEqual(hashlib.sha256(fixture.stdout).hexdigest(), json.loads(truth.stdout)["input_sha256"])
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "benign.json"
            file.write_bytes(fixture.stdout)
            result = invoke("endpoint_workbench", "analyze", "--input", str(file), "--format", "json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(verify_report(json.loads(result.stdout), json.loads(truth.stdout)))
            self.assertEqual(list(Path(tmp).iterdir()), [file])

    def test_actual_benchmark_entrypoint_and_reproducible_report_digest(self):
        args = ("--seed", "17", "--groups", "1", "--windows", "2", "--iterations", "2", "--warmups", "1")
        first = invoke("tools.synthetic_benchmark", *args)
        second = invoke("tools.synthetic_benchmark", *args)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        one, two = json.loads(first.stdout), json.loads(second.stdout)
        self.assertEqual(one["kind"], "synthetic-offline-analysis-benchmark-v1")
        self.assertTrue(one["ground_truth_verified"])
        self.assertEqual(one["input_sha256"], two["input_sha256"])
        self.assertEqual(one["report_sha256"], two["report_sha256"])
        self.assertEqual(one["expected_summary"], {"unknown": 12, "observation": 3, "correlation": 2})
        self.assertEqual(len(one["parse_analyze_latency_ns"]["samples"]), 2)
        self.assertTrue(all(x >= 0 for x in one["parse_analyze_latency_ns"]["samples"]))
        self.assertGreater(one["peak_traced_python_allocation_bytes"]["max"], 0)
        self.assertEqual(one["limits"]["address_space_bytes"], 256*1024*1024)
        self.assertEqual(one["limits"]["wall_seconds"], 30)

    def test_cli_fails_closed_and_does_not_echo_untrusted_arguments(self):
        for module, args in (
            ("endpoint_workbench.synthetic", ("--seed", "private-placeholder")),
            ("endpoint_workbench.synthetic", ("--groups", "9")),
            ("endpoint_workbench.synthetic", ("--windows", "31")),
            ("tools.synthetic_benchmark", ("--iterations", "9")),
            ("tools.synthetic_benchmark", ("--warmups", "3")),
            ("tools.synthetic_benchmark", ("--seed", "9"*100)),
            ("tools.synthetic_benchmark", ("--groups", "9")),
        ):
            result = invoke(module, *args)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"private-placeholder", result.stderr)
