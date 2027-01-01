"""Compare two explicitly supplied, compatible offline evidence snapshots."""
from collections import Counter
import json

from .analysis import analyze
from .evidence import EvidenceError, parse, read_file
from .intake import STAGES


CATEGORIES = ("unknown", "observation", "correlation")
LIMITATIONS = [
    "Both inputs are untrusted supplied assertions, including any AI-generated evidence.",
    "A compatible declared scope does not verify identity, origin, completeness, time, authorization, or health.",
    "Fingerprints identify exact input bytes; record equality ignores only the documented collection ordering.",
    "Differences describe these two supplied representations, not temporal changes, new threats, remediation, execution, or prevention.",
    "Each input is read separately; no atomic capture of a shared endpoint or authenticated source is claimed.",
]


def _receipt(status):
    return {
        "comparison_report_version": 1,
        "assessment": "supplied_snapshot_comparison_only",
        "source_authentication": "not_performed",
        "action_authorization": "not_performed",
        "collection_completeness_verified": False,
        "status": status,
        "limitations": list(LIMITATIONS),
    }


def _record(value):
    # Only validated v1 primitive types / locally generated analyzer rows.
    # Type-exact serialization, not a general canonical JSON implementation.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


def _assets(bundle):
    # A declared list denotes set membership; its order does not affect the
    # existing analyzer. Omitted allowed_actions remains distinct from [].
    return {item["id"]: _record(dict(item, allowed_actions=sorted(item["allowed_actions"]))
                                if "allowed_actions" in item else item)
            for item in bundle["assets"]}


def _scope_mismatches(reference, candidate):
    reasons = []
    if reference["bundle_id"] != candidate["bundle_id"]:
        reasons.append("bundle_identity")
    if reference["analysis_at"] != candidate["analysis_at"]:
        reasons.append("analysis_reference_time")
    left_scope = {item["id"]: item["kind"] for item in reference["assets"]}
    right_scope = {item["id"]: item["kind"] for item in candidate["assets"]}
    if left_scope != right_scope:
        reasons.append("asset_scope")
    elif _assets(reference) != _assets(candidate):
        reasons.append("declared_references")
    return reasons


def _identity_rows(rows):
    return {row["id"]: _record(row) for row in rows}


def _row_delta(left, right):
    shared = left.keys() & right.keys()
    unchanged = sum(left[key] == right[key] for key in shared)
    return {
        "reference_count": len(left),
        "candidate_count": len(right),
        "unchanged": unchanged,
        "changed": len(shared) - unchanged,
        "reference_only": len(left.keys() - right.keys()),
        "candidate_only": len(right.keys() - left.keys()),
    }


def _finding_delta(reference, candidate, category):
    # Exact generated records, including all fields and evidence references.
    # Counters retain multiplicity and do not assume a hash proves identity.
    left = Counter(_record(f) for f in reference if f["category"] == category)
    right = Counter(_record(f) for f in candidate if f["category"] == category)
    unchanged = sum((left & right).values())
    return {
        "reference_count": sum(left.values()),
        "candidate_count": sum(right.values()),
        "unchanged": unchanged,
        "reference_only": sum((left - right).values()),
        "candidate_only": sum((right - left).values()),
    }


def _changed(delta):
    return any(delta.get(key, 0) for key in ("changed", "reference_only", "candidate_only"))


def _compare(reference, candidate):
    left_bytes, left, left_digest = reference
    right_bytes, right, right_digest = candidate
    reasons = _scope_mismatches(left, right)
    if reasons:
        # Do not produce partial comparisons or fingerprints for a mismatched
        # scope; both inputs remain structurally valid but incompatible.
        return dict(_receipt("not_comparable"), scope_mismatches=reasons)

    records = {name: _row_delta(_identity_rows(left[name]), _identity_rows(right[name]))
               for name in ("telemetry", "events")}
    # Reuse the existing analyzer unchanged. Its emitted action values,
    # IDs and time references stay internal; output only aggregate counts.
    left_report = analyze(left, left_digest)
    right_report = analyze(right, right_digest)
    findings = {name: _finding_delta(left_report["findings"], right_report["findings"], name)
                for name in CATEGORIES}
    coverage = _row_delta(
        {(item["asset_id"], item["signal"]): _record(item) for item in left_report["coverage"]},
        {(item["asset_id"], item["signal"]): _record(item) for item in right_report["coverage"]},
    )
    return dict(
        _receipt("compared"),
        evidence_schema_version=1,
        analyzer_report_version=left_report["report_version"],
        reference_input_sha256=left_digest,
        candidate_input_sha256=right_digest,
        exact_bytes_equal=left_bytes == right_bytes,
        typed_records_equal=not any(_changed(delta) for delta in records.values()),
        analyzer_records_equal=not _changed(coverage) and not any(_changed(delta) for delta in findings.values()),
        asset_count=len(left["assets"]),
        record_deltas=records,
        finding_deltas=findings,
        coverage_delta=coverage,
    )


def _load(filename):
    try:
        data = read_file(filename)
    except EvidenceError:
        return None, "file_policy"
    except OSError:
        return None, "file_access"
    try:
        bundle, fingerprint = parse(data)
    except EvidenceError as exc:
        return None, exc.stage if exc.stage in STAGES else "schema"
    return (data, bundle, fingerprint), None


def compare_files(reference_path, candidate_path):
    """Validate both explicit local files, compare only compatible declarations."""
    reference, stage = _load(reference_path)
    if stage:
        return dict(_receipt("rejected"), failed_side="reference", failed_stage=stage, detail=STAGES[stage])
    candidate, stage = _load(candidate_path)
    if stage:
        return dict(_receipt("rejected"), failed_side="candidate", failed_stage=stage, detail=STAGES[stage])
    return _compare(reference, candidate)


def markdown(report):
    lines = ["# Offline supplied snapshot comparison", "", f"Status: **{report['status']}**", ""]
    if report["status"] == "compared":
        lines += [
            f"Reference SHA-256: `{report['reference_input_sha256']}`",
            f"Candidate SHA-256: `{report['candidate_input_sha256']}`",
            f"Evidence schema version: {report['evidence_schema_version']}",
            f"Analyzer report version: {report['analyzer_report_version']}",
            f"Assets in declared scope: {report['asset_count']}",
            f"Exact bytes equal: {report['exact_bytes_equal']}",
            f"Typed records equal: {report['typed_records_equal']}",
            f"Analyzer records equal: {report['analyzer_records_equal']}", "",
            "| Record group | Reference | Candidate | Unchanged | Changed | Reference only | Candidate only |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        for label, row in list(report["record_deltas"].items()) + [("analyzer coverage", report["coverage_delta"])]:
            lines.append(f"| {label} | {row['reference_count']} | {row['candidate_count']} | "
                         f"{row['unchanged']} | {row['changed']} | {row['reference_only']} | {row['candidate_only']} |")
        lines += ["", "| Finding category | Reference | Candidate | Exact shared | Reference only | Candidate only |",
                  "|---|---:|---:|---:|---:|---:|"]
        for label, row in report["finding_deltas"].items():
            lines.append(f"| {label} | {row['reference_count']} | {row['candidate_count']} | "
                         f"{row['unchanged']} | {row['reference_only']} | {row['candidate_only']} |")
    elif report["status"] == "not_comparable":
        lines.append("Declared scope does not match: " + ", ".join(report["scope_mismatches"]))
    else:
        lines += [f"Rejected {report['failed_side']} at stage `{report['failed_stage']}`.", report["detail"]]
    lines += ["", "## Limitations", "",
              "Source authentication and action authorization not performed; collection completeness not verified.",
              *[f"- {item}" for item in report["limitations"]]]
    return "\n".join(lines)
