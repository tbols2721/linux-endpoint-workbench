# Linux Endpoint Workbench

An independent, first-party Linux endpoint security and observability research project for authorized systems. The goal is an explainable, high-assurance platform that collects structured evidence, analyzes endpoint behavior, and detects security-relevant changes, including threats to AI workloads.

This is **an early-stage research and engineering project**, not a released antivirus, EDR, or accredited government product. It has no affiliation with the NSA or any other agency. No live collection or protection enforcement is enabled in the initial work.

## Direction

- Build our own normalized telemetry and evidence model, collectors, detection rules, performance analysis, local evidence store, and investigation workbench.
- Use documented Linux interfaces, not vendor-specific antivirus assumptions or proprietary telemetry.
- Make every finding traceable to evidence, scope, confidence, and limitations. Distinguish missing/denied/unsupported from healthy.
- Protect endpoint and AI workloads with least privilege, local-first data minimization, integrity and reproducibility. Begin with benign synthetic fixtures and offline analysis.
- Never infer operational security effectiveness from a passing synthetic test.

Read the [project charter and 24-hour research plan](docs/charter.md). Code, design notes, architecture decisions, threat models and tests will be reviewed in small pull requests. No secrets or real endpoint data belong in this public repository.
