import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from endpoint_workbench.analysis import analyze, markdown
from endpoint_workbench.evidence import (
    EvidenceError, MAX_BYTES, MAX_EVENTS, parse, read_file,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = (ROOT / "fixtures/synthetic.json").read_bytes()


def fixture():
    return json.loads(FIXTURE)


def report(value):
    data = json.dumps(value).encode()
    return analyze(*parse(data))


class SchemaTests(unittest.TestCase):
    def reject(self, bundle):
        with self.assertRaises(EvidenceError):
            parse(json.dumps(bundle).encode())

    def test_duplicate_key_and_escaped_duplicate(self):
        for data in (b'{"x":1,"x":2}', b'{"x":1,"\\u0078":2}',
                     b'{"nested":{"x":1,"x":2}}'):
            with self.subTest(data=data), self.assertRaises(EvidenceError):
                parse(data)

    def test_oversized_malformed_or_nested(self):
        for data in (b" " * (MAX_BYTES + 1), b"", b"\xff", b'{',
                     b"[" * 9 + b"]" * 9, b'{"a":NaN}', b'{"a":1.1}',
                     b'{"a":12345678901234567890}'):
            with self.subTest(data=data[:40]), self.assertRaises(EvidenceError):
                parse(data)

    def test_nesting_scan_respects_escaped_quotes_and_brackets(self):
        with self.assertRaises(EvidenceError) as caught:
            parse(b'{"a":"\\\"[[[[[[[[[[[]]]]]]]]]]]"}')
        self.assertNotIn("nesting", str(caught.exception))

    def test_unknown_raw_fields_at_all_levels(self):
        for target in (
            lambda b: b,
            lambda b: b["assets"][0],
            lambda b: b["telemetry"][0],
            lambda b: b["events"][0],
            lambda b: b["events"][0]["payload"],
        ):
            b = fixture()
            target(b)["unknown_secret"] = "synthetic-sensitive-placeholder"
            with self.assertRaises(EvidenceError) as caught:
                parse(json.dumps(b).encode())
            self.assertNotIn("synthetic-sensitive-placeholder", str(caught.exception))
            self.assertNotIn("unknown_secret", str(caught.exception))

    def test_invalid_identifiers_numbers_and_types(self):
        for field, value in (
            ("schema_version", True), ("schema_version", 2), ("analysis_at", -1),
            ("analysis_at", 4102444800), ("analysis_at", 3.5),
            ("bundle_id", "../raw/path"), ("bundle_id", "line\ncontrol"),
            ("bundle_id", "x" * 65), ("bundle_id", "\u202eexample"),
            ("assets", {}), ("assets", []), ("telemetry", None), ("events", {}),
        ):
            b = fixture()
            b[field] = value
            with self.subTest(field=field, value=value):
                self.reject(b)

    def test_bounds_and_duplicate_rows(self):
        b = fixture()
        b["events"] = [b["events"][0]] * (MAX_EVENTS + 1)
        self.reject(b)
        for key in ("assets", "telemetry", "events"):
            b = fixture()
            b[key].append(copy.deepcopy(b[key][0]))
            self.reject(b)
        b = fixture()
        b["assets"] = [{"id": f"asset-{n}", "kind": "host"} for n in range(129)]
        self.reject(b)

    def test_inconsistent_references_and_unavailable_events(self):
        for key, value in (("asset_id", "missing"), ("telemetry_id", "missing"),
                           ("telemetry_id", "t-agent"), ("kind", "activity"),
                           ("observed_at", 1800003600)):
            b = fixture()
            b["events"][0][key] = value
            self.reject(b)
        b = fixture()
        b["telemetry"][0]["state"] = "missing"
        del b["telemetry"][0]["observed_at"]
        self.reject(b)

    def test_state_timestamp_and_policy_types(self):
        b = fixture()
        b["telemetry"][0]["state"] = "denied"
        self.reject(b)
        b = fixture()
        del b["telemetry"][0]["observed_at"]
        self.reject(b)
        b = fixture()
        b["telemetry"][0]["observed_at"] = b["analysis_at"] + 1
        self.reject(b)
        b = fixture()
        b["assets"][0]["approved_sha256"] = "A" * 64
        self.reject(b)
        b = fixture()
        b["assets"][1]["allowed_actions"] = ["read_workspace", "read_workspace"]
        self.reject(b)
        b = fixture()
        b["assets"][2]["allowed_actions"] = []
        self.reject(b)

    def test_payload_bounds_and_repeated_samples(self):
        for index, key, value in (
            (0, "observed_sha256", "not-a-digest"), (1, "action", "arbitrary"),
            (2, "count", True), (2, "count", 1_000_001), (3, "cpu_percent", 101),
        ):
            b = fixture()
            b["events"][index]["payload"][key] = value
            self.reject(b)
        b = fixture()
        event = copy.deepcopy(b["events"][2])
        event["id"] = "different-id"
        b["events"].append(event)
        self.reject(b)


class FileTests(unittest.TestCase):
    def test_regular_and_symlinks_fifo_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "fixture.json"
            source.write_bytes(FIXTURE)
            self.assertEqual(read_file(source), FIXTURE)
            link = root / "link.json"
            link.symlink_to(source)
            with self.assertRaises(EvidenceError):
                read_file(link)
            directory = root / "directory"
            directory.mkdir()
            (directory / "fixture.json").write_bytes(FIXTURE)
            alias = root / "alias"
            alias.symlink_to(directory, target_is_directory=True)
            with self.assertRaises(OSError):
                read_file(alias / "fixture.json")
            fifo = root / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(EvidenceError):
                read_file(fifo)
            nonfile = root / "dir.json"
            nonfile.mkdir()
            with self.assertRaises(EvidenceError):
                read_file(nonfile)

    def test_file_bounds_path_and_noncollection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            large = root / "large.json"
            large.write_bytes(b"x" * (MAX_BYTES + 1))
            with self.assertRaises(EvidenceError):
                read_file(large)
            for path in ("/proc/fixture.json", "/sys/fixture.json", "/dev/fixture.json",
                         str(root / ".." / "data.json"), str(root / "not-json.txt")):
                with self.assertRaises(EvidenceError):
                    read_file(path)

    def test_change_after_open_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "fixture.json"
            source.write_bytes(FIXTURE)
            original = os.read
            changed = False

            def modifying_read(fd, count):
                nonlocal changed
                if not changed:
                    changed = True
                    source.write_bytes(FIXTURE + b" ")
                return original(fd, count)

            with patch("endpoint_workbench.evidence.os.read", modifying_read):
                with self.assertRaises(EvidenceError):
                    read_file(source)


class RuleTests(unittest.TestCase):
    def test_fixture_rules_and_exact_references(self):
        r = analyze(*parse(FIXTURE))
        rules = {finding["rule_id"] for finding in r["findings"]}
        self.assertTrue({"integrity_digest_mismatch", "tool_request_outside_policy",
                         "activity_cpu_coincidence", "integrity_baseline_missing",
                         "telemetry_unavailable"} <= rules)
        mismatch = next(f for f in r["findings"] if f["rule_id"] == "integrity_digest_mismatch")
        self.assertEqual(mismatch["evidence_refs"], ["asset:model-demo", "event:e-digest", "telemetry:t-integrity"])
        self.assertEqual(r["assessment"], "offline_evidence_only")
        self.assertNotIn("aaaaaaaaaaaaaaaa", json.dumps(r))
        self.assertNotIn("bbbbbbbbbbbbbbbb", markdown(r))

    def test_finding_observation_times_and_markdown(self):
        r = analyze(*parse(FIXTURE))
        mismatch = next(f for f in r["findings"] if f["rule_id"] == "integrity_digest_mismatch")
        tool = next(f for f in r["findings"] if f["rule_id"] == "tool_request_outside_policy")
        coincidence = next(f for f in r["findings"] if f["rule_id"] == "activity_cpu_coincidence")
        unknown = next(f for f in r["findings"] if f["rule_id"] == "telemetry_unavailable")
        self.assertEqual(mismatch["observed_at"], 1800003570)
        self.assertIn("not a current status", mismatch["detail"])
        self.assertEqual(tool["observed_at"], 1800003570)
        self.assertEqual(coincidence["observed_at"], 1800003575)
        self.assertIsNone(unknown["observed_at"])
        output = markdown(r)
        self.assertIn("Observed at (UTC epoch)", output)
        self.assertIn("| `model-demo` | integrity | available | 1800003590 |", output)
        self.assertIn("| `host-demo` | activity | denied | unknown |", output)
        b = fixture()
        b["analysis_at"] += 3601
        stale = next(f for f in report(b)["findings"]
                     if f["rule_id"] == "telemetry_stale" and f["asset_id"] == "model-demo")
        self.assertEqual(stale["observed_at"], 1800003590)

    def test_unknown_states_stale_and_unreported(self):
        for state in ("missing", "denied", "unsupported", "timeout"):
            b = fixture()
            item = b["telemetry"][0]
            item["state"] = state
            del item["observed_at"]
            b["events"].pop(0)
            r = report(b)
            row = next(row for row in r["coverage"] if row["asset_id"] == "model-demo")
            self.assertEqual(row["state"], state)
            self.assertIsNone(row["observed_at"])
            self.assertTrue(any(f["category"] == "unknown" and f["asset_id"] == "model-demo"
                                for f in r["findings"]))
        b = fixture()
        b["analysis_at"] += 3601
        r = report(b)
        self.assertEqual(next(row["state"] for row in r["coverage"]
                              if row["asset_id"] == "model-demo"), "stale")
        b = fixture()
        b["analysis_at"] = b["telemetry"][0]["observed_at"] + 3600
        self.assertEqual(next(row["state"] for row in report(b)["coverage"]
                              if row["asset_id"] == "model-demo"), "available")
        b["telemetry"].pop(0)
        b["events"].pop(0)
        self.assertEqual(next(row["state"] for row in report(b)["coverage"]
                              if row["asset_id"] == "model-demo"), "unreported")

    def test_baseline_match_allowed_action_noncausal_boundary(self):
        b = fixture()
        b["events"][0]["payload"]["observed_sha256"] = b["assets"][0]["approved_sha256"]
        b["events"][1]["payload"]["action"] = "read_workspace"
        b["events"][3]["observed_at"] -= 60  # different fixed window
        r = report(b)
        self.assertEqual(r["summary"]["observation"], 0)
        self.assertEqual(r["summary"]["correlation"], 0)
        self.assertIn("does not establish a healthy endpoint", " ".join(r["limitations"]))

    def test_available_without_observation_and_empty_policy(self):
        b = fixture()
        b["events"].pop(0)
        b["assets"][1]["allowed_actions"] = []
        r = report(b)
        self.assertIn("integrity_observation_missing", {f["rule_id"] for f in r["findings"]})
        self.assertIn("tool_request_outside_policy", {f["rule_id"] for f in r["findings"]})
        del b["assets"][1]["allowed_actions"]
        self.assertIn("tool_policy_missing", {f["rule_id"] for f in report(b)["findings"]})

    def test_reproducible_findings_and_report_ordering(self):
        left = analyze(*parse(FIXTURE))
        self.assertEqual(left, analyze(*parse(FIXTURE)))
        b = fixture()
        for key in ("assets", "telemetry", "events"):
            b[key].reverse()
        right = report(b)
        self.assertEqual(left["findings"], right["findings"])
        self.assertEqual(left["coverage"], right["coverage"])
        self.assertNotEqual(left["input_sha256"], right["input_sha256"])
        self.assertEqual(len({f["finding_id"] for f in left["findings"]}), len(left["findings"]))

    def test_zero_observations_not_healthy(self):
        b = {"schema_version": 1, "bundle_id": "benign", "analysis_at": 0,
             "assets": [{"id": "host", "kind": "host"}],
             "telemetry": [{"id": "a", "asset_id": "host", "signal": "activity",
                            "state": "available", "observed_at": 0},
                           {"id": "p", "asset_id": "host", "signal": "performance",
                            "state": "available", "observed_at": 0}], "events": []}
        r = report(b)
        self.assertEqual(r["findings"], [])
        self.assertIn("does not establish safety", markdown(r))


class CLITests(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run([sys.executable, "-B", "-m", "endpoint_workbench", *args],
                              cwd=ROOT, capture_output=True, text=True, timeout=5)

    def test_stdout_json_markdown_and_no_side_effect(self):
        for format in ("json", "markdown"):
            result = self.invoke("analyze", "--input", str(ROOT / "fixtures/synthetic.json"),
                                 "--format", format)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            if format == "json":
                self.assertEqual(json.loads(result.stdout)["assessment"], "offline_evidence_only")
            else:
                self.assertIn("Coverage (not health)", result.stdout)

    def test_rejected_content_not_echoed(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "input.json"
            source.write_text('{"secret":"synthetic-raw-placeholder"}')
            result = self.invoke("analyze", "--input", str(source))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("synthetic-raw-placeholder", result.stderr)
            self.assertNotIn(str(source), result.stderr)
        bad_arg = self.invoke("analyze", "--secret", "synthetic-raw-placeholder")
        self.assertNotEqual(bad_arg.returncode, 0)
        self.assertNotIn("synthetic-raw-placeholder", bad_arg.stderr)
