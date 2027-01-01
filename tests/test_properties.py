"""Finite, deterministic acceptance matrix over inert synthetic evidence.

The recipes name individual schema constraints and expected outcomes. They
do not discover or execute attack behavior, read real evidence, or modify
production code. Case labels and seeds make every failure reproducible.
"""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from endpoint_workbench.analysis import analyze
from endpoint_workbench.comparison import compare_files
from endpoint_workbench.evidence import (
    EvidenceError, MAX_ASSETS, MAX_BYTES, MAX_DEPTH, MAX_EVENTS,
    MAX_TELEMETRY, MAX_TIME, parse, rows,
)
from endpoint_workbench.explanation import explain
from endpoint_workbench.intake import inspect_intake
from endpoint_workbench.quality import quality
from endpoint_workbench.synthetic import generate, verify_report

ROOT = Path(__file__).resolve().parents[1]
SEEDS = (0, 1, 2, 3, 7, 17, 53, 127, 255, 1023, 65535, 4294967295)
SECTIONS = ("assets", "telemetry", "events")
CATEGORIES = ("unknown", "observation", "correlation")
MARKER = "synthetic-private-property-marker"
INTAKE_MAX_OUTPUT = 2048
COMPARE_MAX_OUTPUT = 6000


def encode(bundle):
    return json.dumps(bundle, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode()


def fixture(seed):
    return generate(seed=seed, groups=1 + seed % 2, windows=2 + seed % 3)


def index(rows, predicate):
    return next(i for i, row in enumerate(rows) if predicate(row))


def at(value, path):
    for key in path:
        value = value[key]
    return value


def changed(bundle, path, value):
    result = copy.deepcopy(bundle)
    at(result, path[:-1])[path[-1]] = value
    return result


def removed(bundle, path):
    result = copy.deepcopy(bundle)
    del at(result, path[:-1])[path[-1]]
    return result


def appended(bundle, section, value):
    result = copy.deepcopy(bundle)
    result[section].append(copy.deepcopy(value))
    return result


def indices(bundle):
    assets, telemetry, events = (bundle[name] for name in SECTIONS)
    return {
        "approved": index(assets, lambda row: "approved_sha256" in row),
        "policy": index(assets, lambda row: "allowed_actions" in row),
        "missing_policy": index(assets, lambda row: row["kind"] == "ai_agent" and "allowed_actions" not in row),
        "host": index(assets, lambda row: row["kind"] == "host"),
        "available": index(telemetry, lambda row: row["state"] == "available"),
        "unavailable": index(telemetry, lambda row: row["state"] != "available"),
        "integrity_event": index(events, lambda row: row["kind"] == "integrity"),
        "tool_event": index(events, lambda row: row["kind"] == "tool_request"),
        "activity_event": index(events, lambda row: row["kind"] == "activity"),
        "cpu_event": index(events, lambda row: row["kind"] == "performance"),
    }


def schema_mutations(bundle):
    """Single deliberate invalid edit per case, with a fixed expected stage."""
    picks = indices(bundle)
    a, p, h = (picks[name] for name in ("approved", "policy", "host"))
    t, u = picks["available"], picks["unavailable"]
    i, tool, count, cpu = (picks[name] for name in ("integrity_event", "tool_event", "activity_event", "cpu_event"))
    entries = (
        ("bundle", "version-bool", ("schema_version",), True),
        ("bundle", "version-unsupported", ("schema_version",), 2),
        ("bundle", "negative-time", ("analysis_at",), -1),
        ("bundle", "beyond-time", ("analysis_at",), MAX_TIME),
        ("bundle", "invalid-bundle-label", ("bundle_id",), MARKER + "/"),
        ("bundle", "unexpected-field", ("extra",), MARKER),
        ("assets", "assets-not-array", ("assets",), {}),
        ("assets", "empty-assets", ("assets",), []),
        ("assets", "asset-unknown-field", ("assets", a, "extra"), MARKER),
        ("assets", "asset-id-control", ("assets", a, "id"), MARKER + "\n"),
        ("assets", "asset-id-overlength", ("assets", a, "id"), "x" * 65),
        ("assets", "asset-kind", ("assets", a, "kind"), MARKER),
        ("assets", "digest-type", ("assets", a, "approved_sha256"), 0),
        ("assets", "digest-uppercase", ("assets", a, "approved_sha256"), "A" * 64),
        ("assets", "policy-duplicate", ("assets", p, "allowed_actions"), ["read_config", "read_config"]),
        ("assets", "policy-unknown-enum", ("assets", p, "allowed_actions"), [MARKER]),
        ("assets", "policy-on-host", ("assets", h, "allowed_actions"), []),
        ("assets", "digest-on-host", ("assets", h, "approved_sha256"), "a" * 64),
        ("telemetry", "telemetry-not-array", ("telemetry",), None),
        ("telemetry", "telemetry-unknown-field", ("telemetry", t, "extra"), MARKER),
        ("telemetry", "telemetry-unknown-asset", ("telemetry", t, "asset_id"), MARKER),
        ("telemetry", "telemetry-unknown-signal", ("telemetry", t, "signal"), MARKER),
        ("telemetry", "telemetry-unknown-state", ("telemetry", t, "state"), MARKER),
        ("telemetry", "unavailable-with-time", ("telemetry", u, "observed_at"), 0),
        ("telemetry", "available-time-bool", ("telemetry", t, "observed_at"), False),
        ("telemetry", "available-future-time", ("telemetry", t, "observed_at"), bundle["analysis_at"] + 1),
        ("events", "events-not-array", ("events",), {}),
        ("events", "event-unknown-field", ("events", i, "extra"), MARKER),
        ("events", "event-unknown-asset", ("events", i, "asset_id"), MARKER),
        ("events", "event-unknown-source", ("events", i, "telemetry_id"), MARKER),
        ("events", "event-unknown-kind", ("events", i, "kind"), MARKER),
        ("events", "event-future-time", ("events", i, "observed_at"), bundle["analysis_at"] + 1),
        ("events", "event-bool-time", ("events", i, "observed_at"), False),
        ("events", "event-wrong-payload", ("events", i, "payload"), {"extra": MARKER}),
        ("events", "event-digest-format", ("events", i, "payload", "observed_sha256"), MARKER),
        ("events", "event-action-enum", ("events", tool, "payload", "action"), MARKER),
        ("events", "activity-bool", ("events", count, "payload", "count"), False),
        ("events", "activity-negative", ("events", count, "payload", "count"), -1),
        ("events", "activity-over-max", ("events", count, "payload", "count"), 1000001),
        ("events", "cpu-bool", ("events", cpu, "payload", "cpu_percent"), True),
        ("events", "cpu-over-max", ("events", cpu, "payload", "cpu_percent"), 101),
    )
    for stage, name, path, value in entries:
        yield stage, name, encode(changed(bundle, path, value))
    yield "bundle", "missing-envelope-key", encode(removed(bundle, ("bundle_id",)))
    yield "assets", "missing-asset-kind", encode(removed(bundle, ("assets", a, "kind")))
    yield "telemetry", "available-without-time", encode(removed(bundle, ("telemetry", t, "observed_at")))
    yield "events", "missing-event-payload", encode(removed(bundle, ("events", i, "payload")))
    for section in SECTIONS:
        yield section, "duplicate-row-id", encode(appended(bundle, section, bundle[section][0]))
    duplicate = dict(bundle["telemetry"][t], id="synthetic-duplicate-signal")
    yield "telemetry", "duplicate-asset-signal", encode(appended(bundle, "telemetry", duplicate))
    duplicate = dict(bundle["events"][count], id="synthetic-duplicate-sample")
    yield "events", "duplicate-sample-time", encode(appended(bundle, "events", duplicate))


def reordered(bundle, seed):
    """A legal schema-defined reorder; no randomized or unbounded generation."""
    result = copy.deepcopy(bundle)
    for name in SECTIONS:
        rows = result[name]
        offset = seed % len(rows)
        rows[:] = list(reversed(rows[offset:] + rows[:offset]))
    for asset in result["assets"]:
        if "allowed_actions" in asset:
            asset["allowed_actions"].reverse()
    return json.dumps(result, ensure_ascii=True, indent=2).encode()


def without_fingerprint(report):
    return {key: value for key, value in report.items() if key != "input_sha256"}


def same_typed_value(left, right):
    """Recursive equality that does not conflate Python bool/int/float."""
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(same_typed_value(left[k], right[k]) for k in left)
    if type(left) is list:
        return len(left) == len(right) and all(same_typed_value(a, b) for a, b in zip(left, right))
    return left == right


def direct_row_counts(reference, candidate, key):
    """Simple independent oracle: compare complete typed rows by known identity."""
    right = {key(row): row for row in candidate}
    equal = edited = removed_count = 0
    for row in reference:
        other = right.pop(key(row), None)
        if other is None:
            removed_count += 1
        elif same_typed_value(row, other):
            equal += 1
        else:
            edited += 1
    return {"reference_count": len(reference), "candidate_count": len(candidate),
            "unchanged": equal, "changed": edited, "reference_only": removed_count,
            "candidate_only": len(right)}


def direct_finding_counts(reference, candidate, category):
    """A matching/removal oracle, independent of hashes and Counter operations."""
    left = [item for item in reference if item["category"] == category]
    right = [item for item in candidate if item["category"] == category]
    right_count = len(right)
    shared = 0
    for item in left:
        matched = next((i for i, value in enumerate(right) if same_typed_value(item, value)), None)
        if matched is not None:
            right.pop(matched)
            shared += 1
    return {"reference_count": len(left), "candidate_count": right_count,
            "unchanged": shared, "reference_only": len(left) - shared, "candidate_only": len(right)}


class PropertyAcceptanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.reference = Path(tmp.name) / (MARKER + "-reference.json")
        self.candidate = Path(tmp.name) / (MARKER + "-candidate.json")

    def assert_private_receipt(self, report, maximum):
        rendered = json.dumps(report, ensure_ascii=True, sort_keys=True)
        self.assertLess(len(rendered.encode()), maximum)
        self.assertNotIn(MARKER, rendered)
        self.assertNotIn("synth-g00", rendered)
        self.assertNotIn("approved_sha256", rendered)
        self.assertNotIn("observed_sha256", rendered)
        self.assertNotIn("allowed_actions", rendered)
        self.assertNotIn("write_workspace", rendered)
        self.assertEqual(report["source_authentication"], "not_performed")
        self.assertEqual(report["action_authorization"], "not_performed")

    def assert_rejected(self, data, stage, *, intake_stage=None):
        with self.assertRaises(EvidenceError) as caught:
            parse(data)
        self.assertEqual(caught.exception.stage, stage)
        self.assertNotIn(MARKER, str(caught.exception))
        self.candidate.write_bytes(data)
        report = inspect_intake(self.candidate)
        self.assertEqual(report["status"], "rejected")
        self.assertEqual(report["failed_stage"], intake_stage or stage)
        self.assertEqual(set(report), {
            "intake_report_version", "assessment", "source_authentication", "action_authorization",
            "coverage_assessment", "limitations", "status", "failed_stage", "detail",
        })
        self.assertEqual(report["coverage_assessment"], "not_performed")
        self.assert_private_receipt(report, INTAKE_MAX_OUTPUT)

    def test_seeded_schema_rejections_and_redacted_intake(self):
        count = 0
        for seed in SEEDS:
            data, truth = fixture(seed)
            bundle, digest = parse(data)
            self.assertTrue(verify_report(analyze(bundle, digest), truth))
            for stage, label, invalid in schema_mutations(bundle):
                with self.subTest(seed=seed, stage=stage, case=label):
                    self.assert_rejected(invalid, stage)
                    count += 1
        # Explicit finite case count, not an open-ended fuzz loop.
        self.assertEqual(count, 600)

    def test_json_profile_and_resource_boundaries(self):
        self.assertEqual((MAX_BYTES, MAX_DEPTH, MAX_ASSETS, MAX_TELEMETRY, MAX_EVENTS, MAX_TIME),
                         (524288, 8, 128, 512, 2000, 4102444800))
        cases = (
            ("json", "duplicate-root-key", b'{"a":1,"a":2}'),
            ("json", "escaped-duplicate-key", b'{"a":1,"\\u0061":2}'),
            ("json", "nested-duplicate-key", b'{"x":{"a":1,"a":2}}'),
            ("json", "utf8", b"\xff"),
            ("json", "truncated", b'{"x":'),
            ("json", "fraction", b'{"x":1.0}'),
            ("json", "exponent", b'{"x":1e0}'),
            ("json", "nonfinite", b'{"x":NaN}'),
            ("json", "infinity", b'{"x":Infinity}'),
            ("json", "large-integer", b'{"x":123456789012}'),
            ("bundle", "bounded-integer-wrong-envelope", b'{"x":12345678901}'),
            ("bundle", "depth-limit-wrong-envelope", b"[" * 8 + b"]" * 8),
            ("json", "depth-over-limit", b"[" * 9 + b"]" * 9),
            ("bundle", "field-limit-wrong-envelope", encode({str(n): 0 for n in range(16)})),
            ("json", "field-over-limit", encode({str(n): 0 for n in range(17)})),
        )
        for stage, name, data in cases:
            with self.subTest(case=name):
                self.assert_rejected(data, stage)
        data, _ = fixture(0)
        padded = data + b" " * (MAX_BYTES - len(data))
        self.assertEqual(len(padded), MAX_BYTES)
        bundle, fingerprint = parse(padded)
        self.assertEqual(fingerprint, hashlib.sha256(padded).hexdigest())
        self.candidate.write_bytes(padded)
        self.assertEqual(inspect_intake(self.candidate)["status"], "accepted")
        self.assert_rejected(padded + b" ", "json", intake_stage="file_policy")
        self.assert_rejected(b"", "json", intake_stage="file_policy")
        for timestamp in (0, MAX_TIME - 1):
            minimal = {"schema_version": 1, "bundle_id": "synthetic-limits",
                       "analysis_at": timestamp, "assets": [{"id": "synthetic-host", "kind": "host"}],
                       "telemetry": [], "events": []}
            self.assertEqual(parse(encode(minimal))[0], minimal)

    def test_exact_row_bounds(self):
        data, truth = generate(17, 8, 30)
        bundle, digest = parse(data)
        self.assertEqual(len(bundle["assets"]), 128)
        self.assertEqual(len(bundle["events"]), 1984)
        self.assertTrue(verify_report(analyze(bundle, digest), truth))
        too_many = appended(bundle, "assets", {"id": "synthetic-extra", "kind": "host"})
        self.assert_rejected(encode(too_many), "assets")
        # 512 telemetry is a syntactic cap; current schema can describe at
        # most three signals per asset. Do not claim 512 valid available rows.
        allowed_rows = [None] * MAX_TELEMETRY
        self.assertEqual(len(rows(allowed_rows, MAX_TELEMETRY)), 512)
        with self.assertRaises(EvidenceError):
            rows(allowed_rows + [None], MAX_TELEMETRY)
        excessive = copy.deepcopy(bundle)
        excessive["telemetry"] = [bundle["telemetry"][0]] * (MAX_TELEMETRY + 1)
        self.assert_rejected(encode(excessive), "telemetry")
        expanded = copy.deepcopy(bundle)
        tool_event = next(row for row in expanded["events"] if row["kind"] == "tool_request")
        # Distinct event IDs at a common timestamp are permitted for this
        # event-driven signal, unlike periodic activity/CPU samples.
        for n in range(MAX_EVENTS - len(expanded["events"])):
            expanded["events"].append(dict(tool_event, id=f"synthetic-extra-tool-{n}"))
        self.assertEqual(len(expanded["events"]), MAX_EVENTS)
        full = encode(expanded)
        self.assertLess(len(full), MAX_BYTES)
        self.assertEqual(len(parse(full)[0]["events"]), 2000)
        too_many = appended(expanded, "events", dict(tool_event, id="synthetic-over-event-limit"))
        self.assert_rejected(encode(too_many), "events")

    def test_legal_representations_preserve_single_bundle_reports(self):
        checked = 0
        for seed in SEEDS:
            data, truth = fixture(seed)
            original, digest = parse(data)
            self.assertTrue(verify_report(analyze(original, digest), truth))
            representations = (data, encode(original), reordered(original, seed))
            for position, variant in enumerate(representations):
                with self.subTest(seed=seed, representation=position):
                    bundle, fingerprint = parse(variant)
                    self.assertEqual(fingerprint, hashlib.sha256(variant).hexdigest())
                    self.candidate.write_bytes(variant)
                    receipt = inspect_intake(self.candidate)
                    self.assertEqual(receipt["status"], "accepted")
                    self.assertEqual(receipt["input_sha256"], fingerprint)
                    self.assertEqual(set(receipt), {
                        "intake_report_version", "assessment", "source_authentication", "action_authorization",
                        "coverage_assessment", "limitations", "status", "evidence_schema_version",
                        "input_sha256", "supplied_counts",
                    })
                    self.assertTrue(same_typed_value(receipt["supplied_counts"],
                                                     {name: len(original[name]) for name in SECTIONS}))
                    self.assertEqual(receipt["coverage_assessment"], "not_performed")
                    self.assert_private_receipt(receipt, INTAKE_MAX_OUTPUT)
                    for operation in (analyze, quality, explain):
                        self.assertTrue(same_typed_value(without_fingerprint(operation(bundle, fingerprint)),
                                                         without_fingerprint(operation(original, digest))))
                    checked += 1
        self.assertEqual(checked, 36)

    def assert_compatible_oracle(self, left_data, right_data):
        self.reference.write_bytes(left_data)
        self.candidate.write_bytes(right_data)
        report = compare_files(self.reference, self.candidate)
        self.assertEqual(report["status"], "compared")
        self.assertEqual(set(report), {
            "comparison_report_version", "assessment", "source_authentication", "action_authorization",
            "collection_completeness_verified", "status", "limitations", "evidence_schema_version",
            "analyzer_report_version", "reference_input_sha256", "candidate_input_sha256",
            "exact_bytes_equal", "typed_records_equal", "analyzer_records_equal", "asset_count",
            "record_deltas", "finding_deltas", "coverage_delta",
        })
        self.assert_private_receipt(report, COMPARE_MAX_OUTPUT)
        self.assertIs(report["collection_completeness_verified"], False)
        left, left_sha = parse(left_data)
        right, right_sha = parse(right_data)
        self.assertEqual(report["reference_input_sha256"], left_sha)
        self.assertEqual(report["candidate_input_sha256"], right_sha)
        self.assertIs(report["exact_bytes_equal"], left_data == right_data)
        self.assertTrue(same_typed_value(report["asset_count"], len(left["assets"])))
        expected_rows = {name: direct_row_counts(left[name], right[name], lambda row: row["id"])
                         for name in ("telemetry", "events")}
        self.assertTrue(same_typed_value(report["record_deltas"], expected_rows))
        self.assertIs(report["typed_records_equal"],
                         all(row["unchanged"] == row["reference_count"] == row["candidate_count"]
                             for row in expected_rows.values()))
        left_report, right_report = analyze(left, left_sha), analyze(right, right_sha)
        expected_findings = {category: direct_finding_counts(left_report["findings"], right_report["findings"], category)
                             for category in CATEGORIES}
        expected_coverage = direct_row_counts(left_report["coverage"], right_report["coverage"],
                                              lambda row: (row["asset_id"], row["signal"]))
        self.assertTrue(same_typed_value(report["finding_deltas"], expected_findings))
        self.assertTrue(same_typed_value(report["coverage_delta"], expected_coverage))
        self.assertIs(report["analyzer_records_equal"],
                      same_typed_value(left_report["findings"], right_report["findings"]) and
                      same_typed_value(left_report["coverage"], right_report["coverage"]))

    def assert_incompatible(self, left, right, expected):
        self.reference.write_bytes(encode(left))
        self.candidate.write_bytes(encode(right))
        # Both are valid on their own; no analyzer call after scope mismatch.
        parse(self.reference.read_bytes())
        parse(self.candidate.read_bytes())
        with patch("endpoint_workbench.comparison.analyze") as analyzer:
            report = compare_files(self.reference, self.candidate)
            analyzer.assert_not_called()
        self.assertEqual(report["status"], "not_comparable")
        self.assertEqual(report["scope_mismatches"], expected)
        self.assertIs(report["collection_completeness_verified"], False)
        self.assertEqual(set(report), {
            "comparison_report_version", "assessment", "source_authentication",
            "action_authorization", "collection_completeness_verified",
            "status", "limitations", "scope_mismatches",
        })
        self.assert_private_receipt(report, COMPARE_MAX_OUTPUT)

    def test_comparison_property_matrix(self):
        compatible = incompatible = 0
        for seed in SEEDS:
            data, _ = fixture(seed)
            bundle, _ = parse(data)
            picks = indices(bundle)
            count = picks["activity_event"]
            u = picks["unavailable"]
            current_count = bundle["events"][count]["payload"]["count"]
            current_state = bundle["telemetry"][u]["state"]
            variants = (
                ("identical", data),
                ("reordered", reordered(bundle, seed)),
                ("count-change", encode(changed(bundle, ("events", count, "payload", "count"),
                                                  0 if current_count else 1))),
                ("event-deletion", encode(removed(bundle, ("events", count)))),
                ("unavailable-state-change", encode(changed(bundle, ("telemetry", u, "state"),
                                                              "denied" if current_state != "denied" else "missing"))),
                ("event-label-change", encode(changed(bundle, ("events", count, "id"), "synthetic-relabelled"))),
            )
            for label, variant in variants:
                with self.subTest(seed=seed, case=label):
                    self.assert_compatible_oracle(data, variant)
                    compatible += 1
            two_actions = changed(bundle, ("assets", picks["policy"], "allowed_actions"),
                                  ["read_workspace", "read_config"])
            with self.subTest(seed=seed, case="policy-order"):
                self.assert_compatible_oracle(encode(two_actions), reordered(two_actions, seed))
                compatible += 1
            mismatches = (
                ("bundle-id", changed(bundle, ("bundle_id",), MARKER), ["bundle_identity"]),
                ("reference-time", changed(bundle, ("analysis_at",), bundle["analysis_at"] + 1), ["analysis_reference_time"]),
                ("asset-scope", appended(bundle, "assets", {"id": MARKER, "kind": "host"}), ["asset_scope"]),
                ("digest-reference", removed(bundle, ("assets", picks["approved"], "approved_sha256")), ["declared_references"]),
                ("omitted-vs-empty", changed(bundle, ("assets", picks["missing_policy"], "allowed_actions"), []), ["declared_references"]),
            )
            for label, other, reason in mismatches:
                with self.subTest(seed=seed, case=label):
                    self.assert_incompatible(bundle, other, reason)
                    incompatible += 1
        self.assertEqual((compatible, incompatible), (84, 60))

    def test_representative_cli_stage_outputs_are_redacted(self):
        data, _ = fixture(17)
        bundle, _ = parse(data)
        choices = {stage: payload for stage, _, payload in schema_mutations(bundle)}
        choices["json"] = b'{"a":1,"a":2}'
        self.reference.write_bytes(data)
        for stage in ("json", *SECTIONS, "bundle"):
            with self.subTest(stage=stage):
                self.candidate.write_bytes(choices[stage])
                args = [sys.executable, "-B", "-m", "endpoint_workbench"]
                intake = subprocess.run([*args, "validate", "--input", str(self.candidate)],
                                        cwd=ROOT, capture_output=True, timeout=8)
                comparison = subprocess.run([*args, "compare", "--reference", str(self.reference),
                                             "--input", str(self.candidate)], cwd=ROOT,
                                            capture_output=True, timeout=8)
                for result, limit in ((intake, INTAKE_MAX_OUTPUT), (comparison, COMPARE_MAX_OUTPUT)):
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, b"")
                    report = json.loads(result.stderr)
                    self.assertEqual(report["failed_stage"], stage)
                    self.assert_private_receipt(report, limit)
                self.assertEqual(json.loads(comparison.stderr)["failed_side"], "candidate")
