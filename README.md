# Linux Endpoint Workbench

An independent, first-party Linux endpoint security and observability research project for authorized systems. The goal is an explainable, high-assurance platform that collects structured evidence, analyzes endpoint behavior, and detects security-relevant changes, including threats to AI workloads.

This is **an early-stage research and engineering project**, not a released antivirus, EDR, or accredited government product. It has no affiliation with the NSA or any other agency. No live collection or protection enforcement is enabled in the initial work.

## Direction

- Build our own normalized telemetry and evidence model, collectors, detection rules, performance analysis, local evidence store, and investigation workbench.
- Use documented Linux interfaces, not vendor-specific antivirus assumptions or proprietary telemetry.
- Make every finding traceable to evidence, scope, confidence, and limitations. Distinguish missing/denied/unsupported from healthy.
- Protect endpoint and AI workloads with least privilege, local-first data minimization, integrity and reproducibility. Begin with benign synthetic fixtures and offline analysis.
- Never infer operational security effectiveness from a passing synthetic test.

Code, design notes, architecture decisions, threat models and tests will be reviewed in small pull requests. No secrets or real endpoint data belong in this public repository.

## Offline MVP

Linux, Python 3.11+; no external Python packages, privileged service or live
connection required. Run against the included synthetic fixture:

```sh
python3 -B -m endpoint_workbench validate --input fixtures/synthetic.json --format json
python3 -B -m endpoint_workbench analyze --input fixtures/synthetic.json --format json
python3 -B -m endpoint_workbench analyze --input fixtures/synthetic.json --format markdown
python3 -B -m endpoint_workbench quality --input fixtures/synthetic.json --format markdown
python3 -B -m endpoint_workbench explain --input fixtures/synthetic.json --format markdown
python3 -B -m unittest discover -s tests -v
```

See the [versioned evidence schema](docs/evidence-schema.md) for limits,
typed signal states, deterministic rule definitions and report semantics.
The initial analyzer compares supplied digests and policy labels, exposes
missing or stale telemetry, and identifies a simple count/CPU time-window
coincidence. All findings cite supplied evidence. It does not authenticate
evidence, collect host data, execute tool requests, detect real compromise
with validated accuracy, or prevent attacks. Report output stays local.
Do not provide raw sensitive data or real endpoint logs to this repository.

The separate `quality` command distinguishes source availability from the
recency of the latest supplied observation. It reports evidence counts,
nullable timestamps and one reproducible representative event ID per
asset/signal. Event-driven silence never establishes that no request occurred.
No original event payload, baseline or tool-policy value appears in this view.
Reports include supplied IDs, timestamps and the input fingerprint; pseudonymize
inputs and treat the output as potentially sensitive.
See [evidence-quality report semantics](docs/evidence-schema.md#evidence-quality-view-v1).

The separate `explain` command makes scoped consistency visible alongside
mismatch observations. It counts matching, mismatching and unevaluated supplied
digest observations or tool-request labels for each applicable asset. Source
availability and latest observation recency remain separate. It exposes
missing references, missing observations and event-driven silence without
calling them healthy or treating a matching label as authorization. At most
one latest representative event ID per outcome is retained; there is no raw
digest, policy or action value in the view. A different source fingerprint
does not establish a changed rule result. See [comparison explanation
semantics](docs/evidence-schema.md#comparison-explanation-view-v1).

## Evidence intake

Run `validate` first when inspecting newly supplied or AI-generated evidence.
It uses the same bounded file reader and strict schema as all analysis commands;
it produces only a structural intake receipt, not a rule report. An accepted
receipt includes the exact input fingerprint and supplied row counts, without
asset IDs, event timestamps, paths, or payload values. A rejection uses a fixed
stage label and sanitized explanation on stderr, no partial receipt on stdout.
No input is authenticated, authorized, inferred, or collected by validation.
An accepted bundle can still be false, incomplete, stale, or unsafe. Treat even
the fingerprint and counts as potentially sensitive; keep receipts local.
See the [intake receipt contract](docs/evidence-schema.md#structural-intake-receipt-v1).

## Compare two supplied representations

When validating an offline producer or preserving an archived synthetic
snapshot, use `compare` on two explicit local files with the same declared
bundle ID, analysis reference time, asset IDs/kinds and policy/digest
references. It distinguishes exact byte equality from equality of typed
records (collection order is ignored), and from equality of the existing
analyzer's output records. A difference in supplied evidence is not necessarily
a difference in rule output. A difference in rule output is not a new threat
or evidence of remediation.

```sh
python3 -B -m endpoint_workbench compare --reference fixtures/synthetic.json \
  --input fixtures/synthetic.json --format json
```

Only aggregate row and finding counts plus the two exact input fingerprints
are returned; no raw identifiers, timestamps, policies, event values or paths.
Malformed input or incompatible declared scope fails closed with a sanitized
stderr diagnostic and no partial comparison. Neither file is authenticated or
assumed authoritative; the reference is simply the supplied comparison input.
Use only approved, minimized synthetic evidence. See the
[comparison contract](docs/evidence-schema.md#supplied-snapshot-comparison-v1).

## Synthetic stress benchmark

Generate reproducible benign evidence and a separate ground-truth report:
```sh
python3 -B -m endpoint_workbench.synthetic --seed 17 --groups 1 --windows 3
python3 -B -m endpoint_workbench.synthetic --seed 17 --groups 1 --windows 3 --format truth
python3 -B -m tools.synthetic_benchmark --seed 17 --groups 8 --windows 30
```
The largest generator case covers 128 assets and 1,984 events. The bounded
benchmark verifies the supplied-evidence analyzer's exact rule semantics and
measures local parse/analyze latency and traced Python allocations only.
See [synthetic scenario and benchmark documentation](docs/synthetic-benchmark.md).
It does not collect live endpoint evidence or measure operational detection
effectiveness.
