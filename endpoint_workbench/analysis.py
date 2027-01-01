"""Deterministic, transparent rules over validated supplied evidence only."""
from __future__ import annotations

from collections import defaultdict
import hashlib
import json

from .evidence import EXPECTED

STALE_SECONDS = 3600
WINDOW_SECONDS = 60
ACTIVITY_THRESHOLD = 100
CPU_THRESHOLD = 80

LIMITATIONS = [
    "Input is supplied evidence, not authenticated telemetry or live host assessment.",
    "An available signal or no matching rule does not establish a healthy endpoint.",
    "Approval digests and tool policies are supplied assertions; no enforcement or prevention was tested.",
    "Window coincidence is descriptive, not evidence of causation or malicious intent.",
]


def analyze(bundle, input_sha256):
    assets = {asset["id"]: asset for asset in bundle["assets"]}
    tele = {(item["asset_id"], item["signal"]): item for item in bundle["telemetry"]}
    events = defaultdict(list)
    for event in bundle["events"]:
        events[(event["asset_id"], event["kind"])].append(event)
    findings, coverage = [], []
    now = bundle["analysis_at"]

    def add(rule, category, aid, refs, detail, signal=None, measurements=None, observed_at=None):
        evidence = sorted(set(refs))
        value = {"rule_id": rule, "category": category, "asset_id": aid,
                 "signal": signal, "evidence_refs": evidence,
                 "detail": detail, "measurements": measurements, "observed_at": observed_at,
                 "confidence_scope": "supplied_evidence_only"}
        value["finding_id"] = hashlib.sha256(
            json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        findings.append(value)

    for aid, asset in sorted(assets.items()):
        kind = asset["kind"]
        ar = f"asset:{aid}"
        for signal in sorted(EXPECTED[kind]):
            item = tele.get((aid, signal))
            count = len(events[(aid, signal)])
            if item is None:
                row = {"asset_id": aid, "signal": signal, "state": "unreported",
                       "observed_at": None, "event_count": count, "evidence_refs": [ar]}
                add("telemetry_unreported", "unknown", aid, [ar],
                    "Expected signal was not declared in supplied evidence.", signal)
            else:
                refs = [ar, f"telemetry:{item['id']}"]
                observed = item.get("observed_at")
                state = item["state"]
                if state == "available" and now - observed > STALE_SECONDS:
                    state = "stale"
                row = {"asset_id": aid, "signal": signal, "state": state,
                       "observed_at": observed, "event_count": count, "evidence_refs": refs}
                if state == "stale":
                    add("telemetry_stale", "unknown", aid, refs,
                        "Supplied signal is older than the fixed freshness threshold.", signal,
                        {"age_seconds": now - observed, "threshold_seconds": STALE_SECONDS}, observed_at=observed)
                elif state != "available":
                    add("telemetry_unavailable", "unknown", aid, refs,
                        "Supplied signal is unavailable; coverage is unknown.", signal,
                        {"state": state})
            coverage.append(row)

        if "integrity" in EXPECTED[kind]:
            items = events[(aid, "integrity")]
            baseline = asset.get("approved_sha256")
            if baseline is None:
                add("integrity_baseline_missing", "unknown", aid, [ar],
                    "No approved digest was supplied; integrity comparison is unavailable.", "integrity")
            source = tele.get((aid, "integrity"))
            if not items and source and source["state"] == "available":
                add("integrity_observation_missing", "unknown", aid,
                    [ar, f"telemetry:{source['id']}"],
                    "No digest observation was supplied despite reported signal availability.", "integrity")
            if baseline is not None:
                for event in items:
                    if event["payload"]["observed_sha256"] != baseline:
                        add("integrity_digest_mismatch", "observation", aid,
                            [ar, f"telemetry:{event['telemetry_id']}", f"event:{event['id']}"],
                            "At the supplied observation time, the digest differed from the supplied approved digest; not a current status or proof of compromise.",
                            "integrity", observed_at=event["observed_at"])

        if kind == "ai_agent":
            policy = asset.get("allowed_actions")
            if policy is None:
                add("tool_policy_missing", "unknown", aid, [ar],
                    "No tool-action policy was supplied; authorization comparison is unavailable.", "tool_request")
            else:
                for event in events[(aid, "tool_request")]:
                    action = event["payload"]["action"]
                    if action not in policy:
                        add("tool_request_outside_policy", "observation", aid,
                            [ar, f"telemetry:{event['telemetry_id']}", f"event:{event['id']}"],
                            "At the supplied observation time, the fixture reports a request outside declared policy; execution, enforcement and current status are not established.",
                            "tool_request", {"action": action}, observed_at=event["observed_at"])

        if {"activity", "performance"} <= EXPECTED[kind]:
            windows = defaultdict(lambda: {"activity": [], "performance": []})
            for signal in ("activity", "performance"):
                for event in events[(aid, signal)]:
                    window = event["observed_at"] // WINDOW_SECONDS * WINDOW_SECONDS
                    windows[window][signal].append(event)
            for start, group in sorted(windows.items()):
                count = sum(event["payload"]["count"] for event in group["activity"])
                cpu = max((event["payload"]["cpu_percent"] for event in group["performance"]), default=-1)
                if count >= ACTIVITY_THRESHOLD and cpu >= CPU_THRESHOLD:
                    refs = [ar]
                    for event in group["activity"] + group["performance"]:
                        refs.extend([f"event:{event['id']}", f"telemetry:{event['telemetry_id']}"])
                    add("activity_cpu_coincidence", "correlation", aid, refs,
                        "Activity count and CPU sample crossed fixed thresholds in the same window; not causal evidence.",
                        measurements={"window_start": start, "window_seconds": WINDOW_SECONDS,
                                      "activity_count": count, "cpu_percent_max": cpu,
                                      "activity_threshold": ACTIVITY_THRESHOLD,
                                      "cpu_threshold": CPU_THRESHOLD},
                        observed_at=max(event["observed_at"] for event in group["activity"] + group["performance"]))

    findings.sort(key=lambda item: (item["asset_id"], item["rule_id"], item["finding_id"]))
    return {"report_version": 1, "evidence_schema_version": 1, "bundle_id": bundle["bundle_id"],
            "input_sha256": input_sha256, "analysis_at": now, "assessment": "offline_evidence_only",
            "coverage": coverage, "findings": findings, "limitations": list(LIMITATIONS),
            "summary": {category: sum(f["category"] == category for f in findings)
                        for category in ("unknown", "observation", "correlation")}}


def markdown(report):
    lines = ["# Linux Endpoint Workbench — offline evidence report", "",
             f"Bundle: `{report['bundle_id']}`",
             f"Input SHA-256: `{report['input_sha256']}`",
             f"Analysis reference time (UTC epoch seconds): `{report['analysis_at']}`", "",
             "## Coverage (not health)", "",
             "| Asset | Signal | State | Observed at (UTC epoch) | Evidence | Events |",
             "|---|---|---|---|---|---|"]
    for row in report["coverage"]:
        refs = ", ".join(f"`{ref}`" for ref in row["evidence_refs"])
        observed = row["observed_at"] if row["observed_at"] is not None else "unknown"
        lines.append(f"| `{row['asset_id']}` | {row['signal']} | {row['state']} | "
                     f"{observed} | {refs} | {row['event_count']} |")
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No rule matched the supplied observations. This does not establish safety.")
    for finding in report["findings"]:
        refs = ", ".join(f"`{ref}`" for ref in finding["evidence_refs"])
        lines += [f"### {finding['rule_id']} — {finding['category']}", "",
                  f"Asset: `{finding['asset_id']}`; evidence: {refs}.",
                  finding["detail"],
                  f"Observed at (UTC epoch; latest contributing sample for correlation): "
                  f"`{finding['observed_at'] if finding['observed_at'] is not None else 'unknown'}`.",
                  f"Finding ID: `{finding['finding_id']}`."]
        if finding["measurements"] is not None:
            lines.append("Measurements: `" + json.dumps(finding["measurements"], sort_keys=True) + "`.")
        lines.append("")
    lines.extend(["## Limitations", "", *[f"- {text}" for text in report["limitations"]], ""])
    return "\n".join(lines)
