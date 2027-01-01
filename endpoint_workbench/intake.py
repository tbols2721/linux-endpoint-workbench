"""Minimal receipt for structural validation of untrusted supplied evidence."""
from .evidence import EvidenceError, parse, read_file


# Stages and messages are fixed local labels, never supplied keys, values,
# paths, exception messages, or parser offsets.
STAGES = {
    "file_policy": "The explicit local file did not meet the intake restrictions.",
    "file_access": "The explicit local file could not be read safely.",
    "json": "The bytes did not meet the bounded UTF-8 JSON profile.",
    "bundle": "The required bundle envelope or schema version is invalid.",
    "assets": "The asset declarations failed schema validation.",
    "telemetry": "The telemetry declarations or asset references failed validation.",
    "events": "The supplied events, payloads, times, or references failed validation.",
    "schema": "The supplied evidence did not meet the supported schema.",
}


def base_receipt():
    return {
        "intake_report_version": 1,
        "assessment": "structural_validation_only",
        "source_authentication": "not_performed",
        "action_authorization": "not_performed",
        "coverage_assessment": "not_performed",
        "limitations": [
            "All supplied evidence, including AI-generated evidence, remains untrusted.",
            "Schema conformance is not proof of source identity, truth, completeness, safety, or authorization.",
            "This operation does not collect evidence, analyze rules, execute requests, or perform enforcement.",
        ],
    }


def rejected(stage):
    stage = stage if stage in STAGES else "schema"
    return dict(base_receipt(), status="rejected", failed_stage=stage,
                detail=STAGES[stage])


def inspect_intake(filename):
    """Return a bounded receipt using precisely the same input path as analysis."""
    try:
        data = read_file(filename)
    except EvidenceError:
        return rejected("file_policy")
    except OSError:
        return rejected("file_access")
    try:
        bundle, fingerprint = parse(data)
    except EvidenceError as exc:
        return rejected(exc.stage)
    return dict(
        base_receipt(), status="accepted",
        evidence_schema_version=bundle["schema_version"],
        input_sha256=fingerprint,
        supplied_counts={name: len(bundle[name]) for name in ("assets", "telemetry", "events")},
    )


def markdown(receipt):
    lines = ["# Offline evidence intake", "", f"Status: **{receipt['status']}**",
             "", "Structural validation only; source authentication, action authorization and coverage assessment not performed."]
    if receipt["status"] == "accepted":
        lines.extend(["", f"Schema version: {receipt['evidence_schema_version']}",
                      f"Input SHA-256: `{receipt['input_sha256']}`", "", "Supplied row counts:"])
        lines.extend(f"- {name}: {receipt['supplied_counts'][name]}" for name in ("assets", "telemetry", "events"))
    else:
        lines.extend(["", f"Rejected at: `{receipt['failed_stage']}`", receipt["detail"]])
    lines.extend(["", "## Limits", ""])
    lines.extend(f"- {item}" for item in receipt["limitations"])
    return "\n".join(lines)
