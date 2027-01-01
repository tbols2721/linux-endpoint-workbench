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
python3 -B -m endpoint_workbench analyze --input fixtures/synthetic.json --format json
python3 -B -m endpoint_workbench analyze --input fixtures/synthetic.json --format markdown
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
