"""Explain scoped comparisons over validated synthetic supplied evidence only."""
from __future__ import annotations

from collections import defaultdict

from .quality import quality

LIMITATIONS = [
    "The input, source state, timestamps and reference values are supplied assertions, not independently authenticated telemetry or policy.",
    "A digest match is consistency with a supplied digest, not signature verification, trusted provenance, admission or current integrity.",
    "A tool-label match is membership in a supplied list, not action-time authorization, execution or enforcement.",
    "Source availability, observation recency and comparison results are independent. Even an old observation can be compared within its supplied scope.",
    "No supplied observation does not establish that no request or change occurred.",
    "At most one latest representative event ID per outcome is retained; all outcome counts include every supplied event in that outcome.",
]
OUTCOMES = ("matching", "mismatching", "unevaluated")
SIGNALS = {
    "integrity": ("approved_sha256", "observed_sha256", "integrity_digest_mismatch"),
    "tool_request": ("allowed_actions", "action", "tool_request_outside_policy"),
}


def explain(bundle, input_sha256):
    """Produce one row per integrity-bearing or AI-agent comparisons.

    No raw reference, digest or action label is returned. An omitted policy
    differs from an explicitly empty policy. All counts are event counts,
    not unique requests, operations or verified compromise measurements.
    """
    assets = {asset["id"]: asset for asset in bundle["assets"]}
    coverage = quality(bundle, input_sha256)
    counts = defaultdict(lambda: dict.fromkeys(OUTCOMES, 0))
    representatives = defaultdict(dict)
    for event in bundle["events"]:
        signal, aid = event["kind"], event["asset_id"]
        if signal not in SIGNALS:
            continue
        reference_key, payload_key, _ = SIGNALS[signal]
        asset = assets[aid]
        if reference_key not in asset:
            outcome = "unevaluated"
        else:
            value = event["payload"][payload_key]
            consistent = (value == asset[reference_key] if signal == "integrity"
                          else value in asset[reference_key])
            outcome = "matching" if consistent else "mismatching"
        key = (aid, signal)
        counts[key][outcome] += 1
        # Newer supplied time wins; deterministic smallest ID breaks a tie.
        # No claimed clock or event chronology verification.
        previous = representatives[key].get(outcome)
        current = (event["observed_at"], event["id"])
        if (previous is None or current[0] > previous[0]
                or (current[0] == previous[0] and current[1] < previous[1])):
            representatives[key][outcome] = current

    rows = []
    for item in coverage["rows"]:
        aid, signal = item["asset_id"], item["signal"]
        if signal not in SIGNALS:
            continue
        reference_key, _, rule_id = SIGNALS[signal]
        key = (aid, signal)
        total = item["observation_count"]
        declared = reference_key in assets[aid]
        if not declared:
            state = "reference_missing"
        elif total == 0 and item["source_state"] not in {"available", "stale"}:
            state = "source_unavailable"
        elif total == 0:
            state = "no_observation_supplied"
        else:
            state = "compared_supplied_observations"
        representative = {}
        # Quality selected its own representative; this view retains only
        # the asset/source identity and outcome-specific representatives.
        refs = [ref for ref in item["evidence_refs"] if not ref.startswith("event:")]
        for outcome in OUTCOMES:
            selected = representatives[key].get(outcome)
            representative[outcome] = (
                {"observed_at": selected[0], "event_id": selected[1]}
                if selected is not None else None
            )
            if selected is not None:
                refs.append(f"event:{selected[1]}")
        rows.append({
            "asset_id": aid, "signal": signal, "comparison_rule_id": rule_id,
            "reference_state": "declared" if declared else "missing",
            "comparison_state": state, "source_state": item["source_state"],
            "source_observed_at": item["source_observed_at"],
            "observation_state": item["observation_state"],
            "latest_observed_at": item["latest_observed_at"],
            "observation_count": total, "outcome_counts": counts[key],
            "representative_events": representative,
            "evidence_refs": refs,
        })
    return {
        "explanation_report_version": 1, "evidence_schema_version": 1,
        "bundle_id": bundle["bundle_id"], "input_sha256": input_sha256,
        "analysis_at": bundle["analysis_at"],
        "assessment": "offline_supplied_comparison_only",
        "freshness_threshold_seconds": coverage["freshness_threshold_seconds"],
        "rows": rows, "limitations": list(LIMITATIONS),
    }


def markdown(report):
    def value(item):
        return "unknown" if item is None else str(item)

    lines = [
        "# Linux Endpoint Workbench — offline comparison explanation", "",
        f"Bundle: `{report['bundle_id']}`",
        f"Input SHA-256: `{report['input_sha256']}`",
        f"Analysis reference time (UTC epoch seconds): `{report['analysis_at']}`",
        f"Illustrative freshness threshold (seconds): `{report['freshness_threshold_seconds']}`", "",
        "## Supplied comparisons (not health or authorization)", "",
        "| Asset | Signal | Reference | Comparison state | Source state | Source timestamp | Observation state | Latest timestamp | Observations | Matching | Mismatching | Unevaluated |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in report["rows"]:
        fields = (
            f"`{row['asset_id']}`", row["signal"], row["reference_state"],
            row["comparison_state"], row["source_state"], row["source_observed_at"],
            row["observation_state"], row["latest_observed_at"], row["observation_count"],
            *(row["outcome_counts"][outcome] for outcome in OUTCOMES),
        )
        lines.append("| " + " | ".join(value(item) for item in fields) + " |")
    if not report["rows"]:
        lines += ["", "No integrity or tool-request comparison is applicable to the supplied assets."]
    lines += ["", "## Evidence representatives", ""]
    for row in report["rows"]:
        refs = ", ".join(f"`{ref}`" for ref in row["evidence_refs"])
        lines += [f"### `{row['asset_id']}` — {row['signal']}", "",
                  f"Mismatch rule: `{row['comparison_rule_id']}`.",
                  f"Evidence: {refs}."]
        for outcome in OUTCOMES:
            event = row["representative_events"][outcome]
            if event is not None:
                lines.append(f"{outcome}: `event:{event['event_id']}` at `{event['observed_at']}` UTC epoch seconds.")
        lines.append("")
    lines += ["## Limitations", "", *[f"- {text}" for text in report["limitations"]], ""]
    return "\n".join(lines)
