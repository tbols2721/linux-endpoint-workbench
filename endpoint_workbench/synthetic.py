"""Deterministic benign evidence scenarios and independently specified expectations.

Only synthetic labels, pseudonyms, digest strings, counts and timestamps. No
host reads, commands, telemetry, executable content, inference or enforcement.
"""
import hashlib
import json
import sys

from .__main__ import SafeParser
from .evidence import MAX_ASSETS, MAX_BYTES, MAX_EVENTS, MAX_TELEMETRY

MAX_GROUPS = 8
MAX_WINDOWS = 30
MAX_SEED = 2**32 - 1
SCENARIOS = (
    "matching_digest", "mismatching_digest", "baseline_missing", "observation_missing",
    "stale_mismatch", "missing_denied", "unsupported_timeout", "unreported_gap",
    "policy_unknown", "policy_outside", "coincidence", "below_threshold",
    "separate_windows", "stale_policy_unknown", "available_empty", "integrity_denied",
)


class SyntheticError(ValueError):
    """Sanitized synthetic generator/verification failure."""


def bounded(name, value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise SyntheticError(f"Invalid synthetic {name}.")
    return value


def integer(value):
    # Bound argument processing and never echo a supplied invalid value.
    if not value.isascii() or not value.isdecimal() or len(value) > 10:
        raise SyntheticError("Invalid synthetic integer.")
    return int(value)


def encode(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def ordering(seed, item):
    return digest(f"{seed}:{item['id']}")


def finding(rule, category, aid, signal, refs, observed_at=None, measurements=None):
    # A ground-truth projection intentionally excludes analyzer's detail prose
    # and generated ID; verify_report separately validates ID and scope.
    return {"rule_id": rule, "category": category, "asset_id": aid, "signal": signal,
            "evidence_refs": sorted(set(refs)), "observed_at": observed_at,
            "measurements": measurements}


class Scenario:
    def __init__(self, aid, kind, now, fixture, truth, **extra):
        self.aid = aid
        self.ar = "asset:" + aid
        self.now = now
        self.fixture = fixture
        self.truth = truth
        self.signals = {}
        self.rows = {}
        self.index = 0
        fixture["assets"].append({"id": aid, "kind": kind, **extra})

    def source(self, signal, state="available", *, stale=False, boundary=False):
        # State is declared by the recipe, not inferred from analyzer behavior.
        tid = self.aid + "-" + signal
        observed = self.now - (3601 if stale else 3600 if boundary else 0)
        refs = [self.ar]
        if state != "unreported":
            item = {"id": tid, "asset_id": self.aid, "signal": signal, "state": state}
            if state == "available":
                item["observed_at"] = observed
            self.fixture["telemetry"].append(item)
            refs.append("telemetry:" + tid)
            self.signals[signal] = tid
        else:
            observed = None
        actual = "stale" if stale else state
        row = {"asset_id": self.aid, "signal": signal, "state": actual,
               "observed_at": observed if state == "available" else None,
               "event_count": 0, "evidence_refs": refs}
        self.rows[signal] = row
        self.truth["coverage"].append(row)
        if stale:
            self.expect("telemetry_stale", "unknown", signal, refs,
                        observed_at=observed, measurements={"age_seconds": 3601, "threshold_seconds": 3600})
        elif state == "unreported":
            self.expect("telemetry_unreported", "unknown", signal, refs)
        elif state != "available":
            self.expect("telemetry_unavailable", "unknown", signal, refs, measurements={"state": state})

    def event(self, signal, timestamp, payload):
        self.index += 1
        eid = f"{self.aid}-e{self.index:03d}"
        tid = self.signals[signal]
        self.fixture["events"].append({"id": eid, "asset_id": self.aid,
            "telemetry_id": tid, "kind": signal, "observed_at": timestamp, "payload": payload})
        self.rows[signal]["event_count"] += 1
        return ["event:" + eid, "telemetry:" + tid]

    def expect(self, rule, category, signal, refs=(), observed_at=None, measurements=None):
        self.truth["findings"].append(finding(rule, category, self.aid, signal,
                                  [self.ar, *refs], observed_at, measurements))


def generate(seed=17, groups=1, windows=3):
    """Return (exact fixture bytes, expected result) for a bounded scenario grid."""
    bounded("seed", seed, 0, MAX_SEED)
    bounded("groups", groups, 1, MAX_GROUPS)
    bounded("windows", windows, 1, MAX_WINDOWS)
    now = (1700000000 + seed % 10000) // 60 * 60 + 59
    fixture = {"schema_version": 1, "bundle_id": f"synthetic-{seed}-{groups}-{windows}",
               "analysis_at": now, "assets": [], "telemetry": [], "events": []}
    truth = {"kind": "synthetic-ground-truth-v1", "fixture_parameters": {
                "seed": seed, "groups": groups, "windows": windows},
             "scenario_names": list(SCENARIOS), "assessment": "offline_evidence_only",
             "coverage": [], "findings": []}
    base_window = now // 60 * 60 - 120 * (windows + 2)
    for group in range(groups):
        prefix = f"synth-g{group:02d}"
        approved = digest(f"synthetic:{seed}:{group}:approved")
        observed = digest(f"synthetic:{seed}:{group}:different")

        def case(index, kind, **extra):
            return Scenario(f"{prefix}-c{index:02d}", kind, now, fixture, truth, **extra)

        s = case(0, "executable", approved_sha256=approved)
        s.source("integrity")
        s.event("integrity", now, {"observed_sha256": approved})

        s = case(1, "model_artifact", approved_sha256=approved)
        s.source("integrity")
        refs = s.event("integrity", now, {"observed_sha256": observed})
        s.expect("integrity_digest_mismatch", "observation", "integrity", refs, now)

        s = case(2, "dependency")
        s.source("integrity")
        s.event("integrity", now, {"observed_sha256": approved})
        s.expect("integrity_baseline_missing", "unknown", "integrity")

        s = case(3, "executable", approved_sha256=approved)
        s.source("integrity")
        s.expect("integrity_observation_missing", "unknown", "integrity", s.rows["integrity"]["evidence_refs"])

        s = case(4, "model_artifact", approved_sha256=approved)
        s.source("integrity", stale=True)
        refs = s.event("integrity", now - 3601, {"observed_sha256": observed})
        s.expect("integrity_digest_mismatch", "observation", "integrity", refs, now - 3601)

        s = case(5, "host")
        s.source("activity", "missing")
        s.source("performance", "denied")

        s = case(6, "host")
        s.source("activity", "unsupported")
        s.source("performance", "timeout")

        s = case(7, "host")
        s.source("activity", "unreported")
        s.source("performance")

        s = case(8, "ai_agent")
        for signal in ("tool_request", "activity", "performance"):
            s.source(signal)
        s.event("tool_request", now, {"action": "read_workspace"})
        s.expect("tool_policy_missing", "unknown", "tool_request")

        s = case(9, "ai_agent", allowed_actions=["read_workspace"])
        for signal in ("tool_request", "activity", "performance"):
            s.source(signal)
        s.event("tool_request", now, {"action": "read_workspace"})
        refs = s.event("tool_request", now, {"action": "write_workspace"})
        s.expect("tool_request_outside_policy", "observation", "tool_request", refs, now,
                 {"action": "write_workspace"})

        # Positive threshold case, exactly at fixed thresholds; every recipe
        # window is separated by an empty 60-second bucket.
        s = case(10, "host")
        s.source("activity")
        s.source("performance")
        for window in range(windows):
            start = base_window + 120 * window
            refs = s.event("activity", start, {"count": 60})
            refs += s.event("activity", start + 10, {"count": 40})
            refs += s.event("performance", start + 15, {"cpu_percent": 79})
            refs += s.event("performance", start + 59, {"cpu_percent": 80})
            s.expect("activity_cpu_coincidence", "correlation", None, refs, start + 59,
                     {"window_start": start, "window_seconds": 60, "activity_count": 100,
                      "cpu_percent_max": 80, "activity_threshold": 100, "cpu_threshold": 80})

        s = case(11, "host")
        s.source("activity")
        s.source("performance")
        for window in range(windows):
            start = base_window + 120 * window
            s.event("activity", start, {"count": 99 if window % 2 == 0 else 100})
            s.event("performance", start + 59, {"cpu_percent": 80 if window % 2 == 0 else 79})

        s = case(12, "host")
        s.source("activity")
        s.source("performance")
        for window in range(windows):
            start = base_window + 120 * window
            s.event("activity", start + 59, {"count": 100})
            s.event("performance", start + 60, {"cpu_percent": 80})

        s = case(13, "ai_agent")
        s.source("tool_request", stale=True)
        s.source("activity")
        s.source("performance")
        s.event("tool_request", now - 3601, {"action": "read_config"})
        s.expect("tool_policy_missing", "unknown", "tool_request")

        s = case(14, "host")
        s.source("activity", boundary=True)
        s.source("performance")

        s = case(15, "dependency", approved_sha256=approved)
        s.source("integrity", "denied")

    # Deliberately reorder rows by a stable seed-derived hash. Ground truth
    # is in canonical asset/signal order; independent of input array order.
    for key, limit in (("assets", MAX_ASSETS), ("telemetry", MAX_TELEMETRY), ("events", MAX_EVENTS)):
        if len(fixture[key]) > limit:
            raise SyntheticError("Generated fixture exceeds schema row bounds.")
        fixture[key].sort(key=lambda item: ordering(seed, item))
    data = encode(fixture)
    if len(data) > MAX_BYTES:
        raise SyntheticError("Generated fixture exceeds schema byte bound.")
    truth["coverage"].sort(key=lambda row: (row["asset_id"], row["signal"]))
    truth["findings"].sort(key=encode)
    truth["summary"] = {category: sum(item["category"] == category for item in truth["findings"])
                        for category in ("unknown", "observation", "correlation")}
    truth["input_sha256"] = hashlib.sha256(data).hexdigest()
    truth["fixture_counts"] = {"bytes": len(data), **{key: len(fixture[key])
                               for key in ("assets", "telemetry", "events")}}
    truth["bundle_id"] = fixture["bundle_id"]
    truth["analysis_at"] = now
    return data, truth


def verify_report(report, truth):
    """Check exact JSON types and semantics, not Python's numeric equality."""
    try:
        return _verify_report(report, truth)
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
        # Never echo malformed report values; SyntheticError is also a ValueError.
        raise SyntheticError("Synthetic report ground-truth verification failed.") from None


def _verify_report(report, truth):
    report_fields = {"report_version", "evidence_schema_version", "bundle_id",
                     "input_sha256", "analysis_at", "assessment", "summary",
                     "coverage", "findings", "limitations"}
    if type(report) is not dict or report.keys() != report_fields:
        raise SyntheticError("Synthetic report field shape mismatch.")
    # Canonical byte comparison distinguishes true, false, 0, 1, 1.0;
    # allow_nan=False rejects invalid JSON numeric values everywhere.
    encode(report)
    if (type(report["report_version"]) is not int or report["report_version"] != 1 or
        type(report["evidence_schema_version"]) is not int or report["evidence_schema_version"] != 1 or
        any(encode(report[field]) != encode(truth[field]) for field in
            ("bundle_id", "input_sha256", "analysis_at", "assessment", "summary", "coverage"))):
        raise SyntheticError("Synthetic report metadata, coverage or summary mismatch.")
    if type(report["findings"]) is not list:
        raise SyntheticError("Synthetic finding list malformed.")
    projected_fields = ("rule_id", "category", "asset_id", "signal", "evidence_refs",
                        "observed_at", "measurements")
    fields = set(projected_fields) | {"finding_id", "detail", "confidence_scope"}
    projections = []
    for item in report["findings"]:
        if (type(item) is not dict or item.keys() != fields or
            item["confidence_scope"] != "supplied_evidence_only" or
            type(item["detail"]) is not str or not item["detail"]):
            raise SyntheticError("Synthetic finding shape or scope mismatch.")
        value = {key: val for key, val in item.items() if key != "finding_id"}
        identity = hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                           allow_nan=False).encode()).hexdigest()
        if item["finding_id"] != identity:
            raise SyntheticError("Synthetic finding identity mismatch.")
        projections.append({key: item[key] for key in projected_fields})
    if encode(report["findings"]) != encode(sorted(report["findings"], key=lambda item:
            (item["asset_id"], item["rule_id"], item["finding_id"]))):
        raise SyntheticError("Synthetic finding order mismatch.")
    if encode(sorted(projections, key=encode)) != encode(truth["findings"]):
        raise SyntheticError("Synthetic finding evidence, time or measurement mismatch.")
    if (type(report["limitations"]) is not list or not report["limitations"] or
        any(type(item) is not str or not item for item in report["limitations"])):
        raise SyntheticError("Synthetic report limitations missing.")
    return True


def add_parameters(parser):
    parser.add_argument("--seed", type=integer, default=17)
    parser.add_argument("--groups", type=integer, default=1)
    parser.add_argument("--windows", type=integer, default=3)


def main(argv=None):
    parser = SafeParser(description="Generate synthetic inert evidence or its separate ground truth; no host collection.")
    add_parameters(parser)
    parser.add_argument("--format", choices=["fixture", "truth"], default="fixture")
    try:
        args = parser.parse_args(argv)
        data, truth = generate(args.seed, args.groups, args.windows)
        sys.stdout.buffer.write(data if args.format == "fixture" else encode(truth))
    except SyntheticError:
        print("Synthetic fixture rejected. Use --help.", file=sys.stderr)
        return 2
    except OSError:
        print("Synthetic output failed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
