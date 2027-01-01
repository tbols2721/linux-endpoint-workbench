import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from endpoint_workbench.analysis import STALE_SECONDS, analyze
from endpoint_workbench.evidence import MAX_ASSETS, MAX_EVENTS, parse
from endpoint_workbench.quality import quality, markdown

ROOT = Path(__file__).resolve().parents[1]
NOW = 1800003600


def fixture():
    return {
        "schema_version": 1, "bundle_id": "quality-demo", "analysis_at": NOW,
        "assets": [
            {"id": "model", "kind": "model_artifact", "approved_sha256": "a"*64},
            {"id": "host", "kind": "host"},
            {"id": "agent", "kind": "ai_agent", "allowed_actions": ["read_workspace"]},
            {"id": "silent", "kind": "ai_agent"},
        ],
        "telemetry": [
            {"id": "tm", "asset_id": "model", "signal": "integrity", "state": "available", "observed_at": NOW},
            {"id": "th", "asset_id": "host", "signal": "activity", "state": "denied"},
            {"id": "ta", "asset_id": "agent", "signal": "activity", "state": "available", "observed_at": NOW-STALE_SECONDS},
            {"id": "tp", "asset_id": "agent", "signal": "performance", "state": "available", "observed_at": NOW-STALE_SECONDS-1},
            {"id": "tt", "asset_id": "agent", "signal": "tool_request", "state": "available", "observed_at": NOW},
            {"id": "ts", "asset_id": "silent", "signal": "tool_request", "state": "available", "observed_at": NOW},
            {"id": "tsp", "asset_id": "silent", "signal": "performance", "state": "available", "observed_at": NOW},
        ],
        "events": [
            {"id": "old-integrity", "asset_id": "model", "telemetry_id": "tm", "kind": "integrity",
             "observed_at": NOW-STALE_SECONDS-1, "payload": {"observed_sha256": "b"*64}},
            {"id": "activity-edge", "asset_id": "agent", "telemetry_id": "ta", "kind": "activity",
             "observed_at": NOW-STALE_SECONDS, "payload": {"count": 0}},
            {"id": "cpu-old", "asset_id": "agent", "telemetry_id": "tp", "kind": "performance",
             "observed_at": NOW-STALE_SECONDS-2, "payload": {"cpu_percent": 0}},
            *[{"id": eid, "asset_id": "agent", "telemetry_id": "tt", "kind": "tool_request",
               "observed_at": NOW-age, "payload": {"action": "exec_local"}}
              for eid, age in [("z-latest", 0), ("older", 5), ("a-latest", 0)]],
        ],
    }


def encoded(bundle):
    return json.dumps(bundle, separators=(",", ":")).encode()


def report(bundle):
    return quality(*parse(encoded(bundle)))


class EvidenceQualityTests(unittest.TestCase):
    def test_source_recency_does_not_imply_observation_recency(self):
        result = report(fixture())
        rows = {(row["asset_id"], row["signal"]): row for row in result["rows"]}
        mismatch = rows["model", "integrity"]
        self.assertEqual(mismatch["source_state"], "available")
        self.assertEqual(mismatch["source_age_seconds"], 0)
        self.assertEqual(mismatch["observation_state"], "stale")
        self.assertEqual(mismatch["latest_age_seconds"], 3601)
        self.assertEqual(mismatch["source_to_latest_gap_seconds"], 3601)
        self.assertEqual(mismatch["evidence_refs"], ["asset:model", "telemetry:tm", "event:old-integrity"])
        self.assertEqual(rows["agent", "activity"]["source_state"], "available")
        self.assertEqual(rows["agent", "activity"]["observation_state"], "within_threshold")
        self.assertEqual(rows["agent", "activity"]["latest_age_seconds"], 3600)
        self.assertEqual(rows["agent", "performance"]["source_state"], "stale")
        self.assertEqual(rows["agent", "performance"]["observation_state"], "stale")

    def test_absent_denied_and_event_driven_silence_are_not_zero_ages(self):
        rows = {(row["asset_id"], row["signal"]): row for row in report(fixture())["rows"]}
        for key, state in [(("host", "activity"), "denied"), (("host", "performance"), "unreported"),
                           (("silent", "performance"), "available"), (("silent", "tool_request"), "available")]:
            row = rows[key]
            self.assertEqual(row["source_state"], state)
            self.assertEqual(row["observation_state"], "not_supplied")
            self.assertIsNone(row["latest_observed_at"])
            self.assertIsNone(row["latest_age_seconds"])
            self.assertIsNone(row["source_to_latest_gap_seconds"])
            self.assertEqual(row["observation_count"], 0)
            self.assertEqual(row["latest_timestamp_count"], 0)
        self.assertEqual(rows["silent", "tool_request"]["observation_class"], "event_driven")
        self.assertEqual(rows["silent", "performance"]["observation_class"], "sample")
        self.assertEqual(rows["silent", "tool_request"]["source_age_seconds"], 0)
        self.assertIsNone(rows["host", "activity"]["source_age_seconds"])
        self.assertEqual(rows["host", "performance"]["evidence_refs"], ["asset:host"])

    def test_latest_tie_break_and_exact_input_provenance(self):
        data = fixture()
        original = report(data)
        row = next(r for r in original["rows"] if r["asset_id"] == "agent" and r["signal"] == "tool_request")
        self.assertEqual(row["observation_count"], 3)
        self.assertEqual(row["latest_timestamp_count"], 2)
        self.assertEqual(row["latest_observed_at"], NOW)
        self.assertEqual(row["latest_age_seconds"], 0)
        self.assertEqual(row["evidence_refs"][-1], "event:a-latest")
        self.assertEqual(original["input_sha256"], hashlib.sha256(encoded(data)).hexdigest())
        reordered = copy.deepcopy(data)
        for name in ("assets", "telemetry", "events"):
            reordered[name].reverse()
        changed = report(reordered)
        self.assertNotEqual(changed["input_sha256"], original["input_sha256"])
        self.assertEqual(changed["rows"], original["rows"])
        self.assertEqual(report(data), original)

    def test_output_excludes_payload_and_keeps_analysis_contract(self):
        bundle, sha = parse(encoded(fixture()))
        original = analyze(bundle, sha)
        result = quality(bundle, sha)
        self.assertEqual(analyze(bundle, sha), original)
        for rendered in (json.dumps(result), markdown(result)):
            self.assertNotIn("a"*64, rendered)
            self.assertNotIn("b"*64, rendered)
            self.assertNotIn("exec_local", rendered)
            self.assertNotIn("read_workspace", rendered)
        rendered = markdown(result)
        self.assertIn("offline evidence quality", rendered)
        self.assertIn("not health", rendered)
        self.assertIn("unknown", rendered)
        self.assertIn("event:a-latest", rendered)
        self.assertIn("Absence of a supplied request does not establish", rendered)

    def test_maximum_rows_and_tied_events_have_bounded_provenance(self):
        assets = [{"id": f"asset-{n:03d}-"+"x"*54, "kind": "ai_agent"} for n in range(MAX_ASSETS)]
        # Max row count with max sized asset and telemetry identifiers.
        telemetry = [{"id": f"t-{n:03d}-{k}-"+"y"*56, "asset_id": asset["id"], "signal": signal,
                      "state": "available", "observed_at": NOW}
                     for n, asset in enumerate(assets) for k, signal in enumerate(("activity", "performance", "tool_request"))]
        source = telemetry[2]
        events = [{"id": f"e-{i:04d}", "asset_id": source["asset_id"], "telemetry_id": source["id"],
                   "kind": "tool_request", "observed_at": NOW, "payload": {"action": "exec_local"}}
                  for i in range(MAX_EVENTS)]
        bundle = {"schema_version": 1, "bundle_id": "sample-max", "analysis_at": NOW,
                  "assets": assets, "telemetry": telemetry, "events": events}
        # Byte budget includes repeated IDs so exercise row and tie bounds separately.
        row_bundle = dict(bundle, events=[])
        rows = report(row_bundle)["rows"]
        self.assertEqual(len(rows), MAX_ASSETS*3)
        self.assertTrue(all(len(row["evidence_refs"]) <= 2 for row in rows))
        # Maximum rows with one maximum-length event ID per signal.
        payloads = {"activity": {"count": 0}, "performance": {"cpu_percent": 0},
                    "tool_request": {"action": "read_workspace"}}
        full_rows = dict(row_bundle, events=[
            {"id": f"event-{i:03d}-"+"q"*54, "asset_id": item["asset_id"],
             "telemetry_id": item["id"], "kind": item["signal"], "observed_at": NOW,
             "payload": payloads[item["signal"]]}
            for i, item in enumerate(telemetry)])
        full_report = report(full_rows)
        self.assertEqual(len(full_report["rows"]), MAX_ASSETS*3)
        self.assertTrue(all(len(row["evidence_refs"]) == 3 for row in full_report["rows"]))
        self.assertLess(len(json.dumps(full_report, indent=2)), 524288)
        short_bundle = dict(bundle, assets=[{"id": "a", "kind": "ai_agent"}],
                            telemetry=[{"id": "t", "asset_id": "a", "signal": "tool_request",
                                        "state": "available", "observed_at": NOW}],
                            events=[dict(event, asset_id="a", telemetry_id="t") for event in events])
        tied = next(r for r in report(short_bundle)["rows"] if r["signal"] == "tool_request")
        self.assertEqual(tied["latest_timestamp_count"], MAX_EVENTS)
        self.assertEqual(tied["observation_count"], MAX_EVENTS)
        self.assertEqual(tied["evidence_refs"], ["asset:a", "telemetry:t", "event:e-0000"])
        self.assertLess(len(json.dumps(report(row_bundle), indent=2)), 524288)

    def test_real_cli_formats_and_failure_are_local_and_redacted(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"evidence.json"
            path.write_bytes(encoded(fixture()))
            def cli(fmt):
                return subprocess.run([sys.executable, "-B", "-m", "endpoint_workbench", "quality",
                                       "--input", str(path), "--format", fmt], cwd=ROOT,
                                      capture_output=True, timeout=10, check=False)
            js = cli("json")
            self.assertEqual(js.returncode, 0, js.stderr)
            self.assertEqual(json.loads(js.stdout), report(fixture()))
            md = cli("markdown")
            self.assertEqual(md.returncode, 0, md.stderr)
            self.assertIn(b"Evidence |", md.stdout)
            self.assertNotIn(str(path).encode(), md.stdout)
            path.write_bytes(b'{"untrusted":"secret-marker"}')
            rejected = cli("json")
            self.assertEqual(rejected.returncode, 1)
            self.assertEqual(rejected.stdout, b"")
            self.assertNotIn(b"secret-marker", rejected.stderr)


if __name__ == "__main__":
    unittest.main()
