"""Bounded evidence-quality view over validated local input, not a health verdict."""
from __future__ import annotations

from collections import defaultdict

from .analysis import STALE_SECONDS
from .evidence import EXPECTED

LIMITATIONS = [
    "The input and timestamps are supplied assertions, not authenticated collection.",
    "Source availability and observation recency are distinct; neither establishes completeness or health.",
    "A tool request is event-driven. Absence of a supplied request does not establish that no request occurred.",
    "The freshness threshold is illustrative, not an expected sampling cadence or operational baseline.",
    "Only one representative event ID is shown for the latest timestamp; the tie count includes all events at that timestamp.",
]


def quality(bundle, input_sha256):
    """Summarize evidence presence and age without reading or returning payloads.

    Takes a previously validated bundle. One row per expected asset and signal,
    at most three provenance references per row; deterministic even for tied
    timestamps and reordered events. One pass through events plus a bounded
    sort of assets and expected signals.
    """
    now = bundle["analysis_at"]
    sources = {(item["asset_id"], item["signal"]): item for item in bundle["telemetry"]}
    # [event count, maximum timestamp, representative ID, events at maximum].
    observations = defaultdict(lambda: [0, None, None, 0])
    for event in bundle["events"]:
        current = observations[(event["asset_id"], event["kind"])]
        current[0] += 1
        stamp, eid = event["observed_at"], event["id"]
        if current[1] is None or stamp > current[1]:
            current[1:] = [stamp, eid, 1]
        elif stamp == current[1]:
            current[2] = min(current[2], eid)
            current[3] += 1

    rows = []
    for asset in sorted(bundle["assets"], key=lambda item: item["id"]):
        aid = asset["id"]
        for signal in sorted(EXPECTED[asset["kind"]]):
            refs = [f"asset:{aid}"]
            source = sources.get((aid, signal))
            source_state = source["state"] if source else "unreported"
            source_stamp = source.get("observed_at") if source else None
            source_age = now - source_stamp if source_stamp is not None else None
            if source is not None:
                refs.append(f"telemetry:{source['id']}")
            if source_age is not None and source_age > STALE_SECONDS:
                source_state = "stale"
            count, latest, representative, ties = observations[(aid, signal)]
            observation_age = now - latest if latest is not None else None
            if representative is None:
                observation_state = "not_supplied"
            else:
                observation_state = "stale" if observation_age > STALE_SECONDS else "within_threshold"
                refs.append(f"event:{representative}")
            rows.append({
                "asset_id": aid, "signal": signal,
                "observation_class": "event_driven" if signal == "tool_request" else "sample",
                "source_state": source_state, "source_observed_at": source_stamp,
                "source_age_seconds": source_age,
                "observation_state": observation_state, "latest_observed_at": latest,
                "latest_age_seconds": observation_age, "observation_count": count,
                "latest_timestamp_count": ties,
                "source_to_latest_gap_seconds": source_stamp-latest if latest is not None else None,
                "evidence_refs": refs,
            })
    return {
        "quality_report_version": 1, "evidence_schema_version": 1,
        "bundle_id": bundle["bundle_id"], "input_sha256": input_sha256,
        "analysis_at": now, "assessment": "offline_evidence_quality_only",
        "freshness_threshold_seconds": STALE_SECONDS,
        "rows": rows, "limitations": list(LIMITATIONS),
    }


def markdown(report):
    """Render all bounded quality rows, preserving null versus numeric zero."""
    def value(item):
        return "unknown" if item is None else str(item)

    lines = [
        "# Linux Endpoint Workbench — offline evidence quality", "",
        f"Bundle: `{report['bundle_id']}`",
        f"Input SHA-256: `{report['input_sha256']}`",
        f"Analysis reference time (UTC epoch seconds): `{report['analysis_at']}`",
        f"Illustrative freshness threshold (seconds): `{report['freshness_threshold_seconds']}`", "",
        "## Source and supplied observation quality (not health)", "",
        "| Asset | Signal | Class | Source state | Source timestamp | Source age (s) | Observation state | Latest timestamp | Latest age (s) | Count | Latest ties | Source gap (s) | Evidence |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in report["rows"]:
        refs = ", ".join(f"`{ref}`" for ref in row["evidence_refs"])
        fields = (
            f"`{row['asset_id']}`", row["signal"], row["observation_class"],
            row["source_state"], row["source_observed_at"], row["source_age_seconds"],
            row["observation_state"], row["latest_observed_at"], row["latest_age_seconds"],
            row["observation_count"], row["latest_timestamp_count"],
            row["source_to_latest_gap_seconds"], refs,
        )
        lines.append("| " + " | ".join(value(item) for item in fields) + " |")
    lines += ["", "## Limitations", "", *[f"- {item}" for item in report["limitations"]], ""]
    return "\n".join(lines)
