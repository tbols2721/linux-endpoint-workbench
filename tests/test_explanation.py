"""Benign synthetic outcome checks; no live collection or tool execution."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from endpoint_workbench.analysis import analyze, STALE_SECONDS
from endpoint_workbench.evidence import MAX_ASSETS, MAX_EVENTS, parse
from endpoint_workbench.explanation import explain, markdown
from endpoint_workbench.quality import quality

ROOT = Path(__file__).resolve().parents[1]
NOW = 1800003600


def encoded(bundle):
    return json.dumps(bundle, separators=(",", ":")).encode()


def fixture():
    assets = [
        {"id": "model", "kind": "model_artifact", "approved_sha256": "a"*64},
        {"id": "missing-baseline", "kind": "dependency"},
        {"id": "agent", "kind": "ai_agent", "allowed_actions": ["read_workspace"]},
        {"id": "empty-policy", "kind": "ai_agent", "allowed_actions": []},
        {"id": "missing-policy", "kind": "ai_agent"},
        {"id": "silent", "kind": "ai_agent", "allowed_actions": []},
        {"id": "denied", "kind": "executable", "approved_sha256": "a"*64},
        {"id": "unreported", "kind": "model_artifact", "approved_sha256": "a"*64},
        {"id": "host", "kind": "host"},
    ]
    telemetry = []
    events = []

    def source(aid, kind, state="available", time=NOW):
        item = {"id": "t-"+aid, "asset_id": aid, "signal": kind, "state": state}
        if state == "available":
            item["observed_at"] = time
        telemetry.append(item)

    def event(aid, kind, eid, value, stamp):
        key = "observed_sha256" if kind == "integrity" else "action"
        events.append({"id": eid, "asset_id": aid, "telemetry_id": "t-"+aid,
                       "kind": kind, "observed_at": stamp, "payload": {key: value}})

    source("model", "integrity", time=NOW-STALE_SECONDS-1)
    event("model", "integrity", "model-match", "a"*64, NOW-STALE_SECONDS-1)
    for eid in ("z-model-mismatch", "a-model-mismatch"):
        event("model", "integrity", eid, "b"*64, NOW-STALE_SECONDS-2)
    source("missing-baseline", "integrity")
    event("missing-baseline", "integrity", "unverified-model", "c"*64, NOW)
    source("agent", "tool_request")
    event("agent", "tool_request", "new-match", "read_workspace", NOW)
    event("agent", "tool_request", "old-mismatch", "write_workspace", NOW-STALE_SECONDS-1)
    source("empty-policy", "tool_request")
    event("empty-policy", "tool_request", "outside", "read_workspace", NOW)
    source("missing-policy", "tool_request")
    event("missing-policy", "tool_request", "unknown-request", "read_workspace", NOW)
    source("silent", "tool_request")
    source("denied", "integrity", "denied")
    return {"schema_version": 1, "bundle_id": "comparison-demo",
            "analysis_at": NOW, "assets": assets, "telemetry": telemetry, "events": events}


def result(bundle):
    return explain(*parse(encoded(bundle)))


def keyed(report):
    return {row["asset_id"]: row for row in report["rows"]}


class ComparisonExplanationTests(unittest.TestCase):
    def test_reference_missing_empty_and_declared_are_distinct(self):
        reports = keyed(result(fixture()))
        self.assertEqual(reports["model"]["outcome_counts"],
                         {"matching": 1, "mismatching": 2, "unevaluated": 0})
        self.assertEqual(reports["agent"]["outcome_counts"],
                         {"matching": 1, "mismatching": 1, "unevaluated": 0})
        self.assertEqual(reports["empty-policy"]["reference_state"], "declared")
        self.assertEqual(reports["empty-policy"]["outcome_counts"],
                         {"matching": 0, "mismatching": 1, "unevaluated": 0})
        for aid in ("missing-baseline", "missing-policy"):
            self.assertEqual(reports[aid]["reference_state"], "missing")
            self.assertEqual(reports[aid]["comparison_state"], "reference_missing")
            self.assertEqual(reports[aid]["outcome_counts"],
                             {"matching": 0, "mismatching": 0, "unevaluated": 1})
        self.assertNotIn("host", reports)

    def test_unknown_source_and_no_observation_are_not_matching(self):
        rows = keyed(result(fixture()))
        for aid, state in [("denied", "denied"), ("unreported", "unreported"),
                           ("silent", "available")]:
            row = rows[aid]
            self.assertEqual(row["source_state"], state)
            self.assertEqual(row["observation_state"], "not_supplied")
            self.assertEqual(row["observation_count"], 0)
            self.assertEqual(row["outcome_counts"], dict.fromkeys(("matching", "mismatching", "unevaluated"), 0))
            self.assertIsNone(row["latest_observed_at"])
        self.assertEqual(rows["silent"]["comparison_state"], "no_observation_supplied")
        self.assertEqual(rows["denied"]["comparison_state"], "source_unavailable")
        self.assertEqual(rows["unreported"]["comparison_state"], "source_unavailable")
        for state in ("missing", "unsupported", "timeout"):
            data = fixture()
            next(source for source in data["telemetry"] if source["asset_id"]=="denied")["state"]=state
            row = keyed(result(data))["denied"]
            self.assertEqual(row["source_state"], state)
            self.assertEqual(row["comparison_state"], "source_unavailable")

    def test_stale_evidence_and_matching_latest_do_not_erase_mismatch(self):
        rows = keyed(result(fixture()))
        model, agent = rows["model"], rows["agent"]
        self.assertEqual(model["source_state"], "stale")
        self.assertEqual(model["observation_state"], "stale")
        self.assertEqual(model["comparison_state"], "compared_supplied_observations")
        self.assertEqual(model["representative_events"]["mismatching"],
                         {"event_id": "a-model-mismatch", "observed_at": NOW-STALE_SECONDS-2})
        self.assertEqual(agent["source_state"], "available")
        self.assertEqual(agent["observation_state"], "within_threshold")
        self.assertEqual(agent["representative_events"]["matching"]["event_id"], "new-match")
        self.assertEqual(agent["representative_events"]["mismatching"]["event_id"], "old-mismatch")
        self.assertEqual(agent["evidence_refs"], ["asset:agent", "telemetry:t-agent", "event:new-match", "event:old-mismatch"])

    def test_determinism_provenance_and_differential_rule_counts(self):
        data = fixture()
        bundle, sha = parse(encoded(data))
        prior_analysis, prior_quality = analyze(bundle, sha), quality(bundle, sha)
        report = explain(bundle, sha)
        self.assertEqual(report, explain(bundle, sha))
        self.assertEqual(prior_analysis, analyze(bundle, sha))
        self.assertEqual(prior_quality, quality(bundle, sha))
        self.assertEqual(report["input_sha256"], hashlib.sha256(encoded(data)).hexdigest())
        evidence = {f"{kind}:{item['id']}" for kind, key in
                    (("asset", "assets"), ("telemetry", "telemetry"), ("event", "events"))
                    for item in bundle[key]}
        for row in report["rows"]:
            self.assertEqual(sum(row["outcome_counts"].values()), row["observation_count"])
            expected = [finding for finding in prior_analysis["findings"]
                        if finding["rule_id"] == row["comparison_rule_id"]
                        and finding["asset_id"] == row["asset_id"]]
            self.assertEqual(row["outcome_counts"]["mismatching"], len(expected))
            self.assertTrue(set(row["evidence_refs"]) <= evidence)
            self.assertLessEqual(len(row["evidence_refs"]), 5)
        shuffled = copy.deepcopy(data)
        for key in ("assets", "telemetry", "events"):
            shuffled[key].reverse()
        changed = result(shuffled)
        self.assertNotEqual(changed["input_sha256"], report["input_sha256"])
        self.assertEqual(changed["rows"], report["rows"])

    def test_maximum_rows_events_and_output_do_not_expand_per_event(self):
        assets = [{"id": f"a-{i}", "kind": "ai_agent", "allowed_actions": ["read_workspace"]}
                  for i in range(MAX_ASSETS)]
        telemetry = [{"id": f"t-{i}", "asset_id": asset["id"], "signal": "tool_request",
                      "state": "available", "observed_at": NOW}
                     for i, asset in enumerate(assets)]
        events = [{"id": f"e-{i:04}", "asset_id": "a-0", "telemetry_id": "t-0",
                   "kind": "tool_request", "observed_at": NOW, "payload":
                   {"action": "read_workspace" if i%2 else "write_workspace"}}
                  for i in range(MAX_EVENTS)]
        report = result({"schema_version": 1, "bundle_id": "bound-demo", "analysis_at": NOW,
                         "assets": assets, "telemetry": telemetry, "events": events})
        rows = keyed(report)
        self.assertEqual(len(rows), MAX_ASSETS)
        self.assertEqual(rows["a-0"]["outcome_counts"], {"matching": 1000, "mismatching": 1000, "unevaluated": 0})
        self.assertEqual(rows["a-0"]["representative_events"]["matching"]["event_id"], "e-0001")
        self.assertEqual(rows["a-0"]["representative_events"]["mismatching"]["event_id"], "e-0000")
        self.assertLessEqual(len(rows["a-0"]["evidence_refs"]), 4)
        self.assertLess(len(json.dumps(report)), 150_000)

    def test_rendered_output_has_no_values_and_reports_limits(self):
        report = result(fixture())
        for rendered in (json.dumps(report), markdown(report)):
            for secret_marker in ("a"*64, "b"*64, "c"*64, "read_workspace", "write_workspace"):
                self.assertNotIn(secret_marker, rendered)
            self.assertIn("not action-time authorization", rendered)
            self.assertIn("not signature verification", rendered)
        empty = {"schema_version": 1, "bundle_id": "host-only", "analysis_at": NOW,
                 "assets": [{"id": "host", "kind": "host"}], "telemetry": [], "events": []}
        self.assertEqual(result(empty)["rows"], [])
        self.assertIn("No integrity or tool-request comparison", markdown(result(empty)))

    def test_actual_cli_valid_and_sanitized_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic.json"
            path.write_bytes(encoded(fixture()))
            def invoke(fmt):
                return subprocess.run([sys.executable, "-B", "-m", "endpoint_workbench", "explain",
                    "--input", str(path), "--format", fmt], cwd=ROOT, capture_output=True,
                    text=True, timeout=15)
            response = invoke("json")
            self.assertEqual(response.returncode, 0, response.stderr)
            self.assertEqual(json.loads(response.stdout), result(fixture()))
            response = invoke("markdown")
            self.assertEqual(response.returncode, 0, response.stderr)
            self.assertIn("not health or authorization", response.stdout)
            invalid = fixture()
            invalid["assets"][0]["forbidden_marker"] = "synthetic-private-marker"
            path.write_bytes(encoded(invalid))
            response = invoke("json")
            self.assertEqual(response.returncode, 1)
            self.assertEqual(response.stdout, "")
            self.assertNotIn("synthetic-private-marker", response.stderr)
            self.assertNotIn(str(path), response.stderr)
