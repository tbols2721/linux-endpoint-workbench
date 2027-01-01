# Pipeline runbook

**Repository:** linux-endpoint-workbench  
**Scope:** Current default branch `main`; workflow baseline verified at `f316cd6d64072af2a0cd2bc8f658937a04057ea9` on 2027-01-01. The validation and snapshot-comparison CLI commands below are covered by the existing test suite; workflow gates are unchanged. Workflow files are the executable authority. This document explains their operation; it does not change their behavior or grant permission to run releases.

## Architecture and defensive scope

The first-party offline evidence workbench is a Python 3.11+ standard-library analyzer. It validates a bounded, typed evidence input, compares supplied policy labels and digests, reports missing/stale/unavailable evidence, and generates scoped analysis, quality and explanation views. Its benchmark creates independent benign synthetic evidence and truth descriptions. See [README.md](README.md), [AGENTS.md](AGENTS.md), [evidence schema](docs/evidence-schema.md), and [synthetic benchmark](docs/synthetic-benchmark.md).

This is an early research prototype, not a live collector, privileged daemon, endpoint protection service or accredited product. It does not authenticate supplied evidence, execute requests, or demonstrate live detection/prevention. Treat IDs and timestamps in output as potentially sensitive. No actual host logs, model assets, personal data, external destinations or credentials belong in this public repository or its tests.

## Workflow graph and required checks

[Offline workbench checks](.github/workflows/offline.yml) runs on main pushes and PRs. Each of its independent jobs uses Ubuntu 24.04 and read-only contents permissions. Main has strict required contexts and PR review/thread resolution.

| Job ID / context | Time limit | Evidence |
|---|---:|---|
| test / Offline unit and adversarial tests | 10 min | unittest suite, real analyzer CLI with checked-in synthetic input, maximum bounded synthetic benchmark, offline-source AST policy |
| security / Tracked-source secret scan | 10 min | checksum-verified snapshot secret scan |
| static / CodeQL full Python source analysis | 25 min | whole-snapshot Python security-extended queries and fail-closed SARIF gate |

All external Actions in these workflow definitions use full commit SHA pins. Checkout disables credential persistence; default workflow scope is contents read. The secret scan downloads Gitleaks 8.30.1 over HTTPS, validates the fixed SHA-256 archive checksum before extracting the executable, scans a Git archive of the exact tracked tree, and redacts findings completely. The scanner uses default rules via an explicit temporary configuration, an empty ignore file, and ignores inline allow flags. CodeQL sets `CODEQL_ACTION_DIFF_INFORMED_QUERIES` false, uses linked tools and no-build Python mode; results remain in runner temp, with upload and database upload disabled. `tools/offline_checks.py sarif` gates reported results. Do not replace this with an incremental-only check or a result suppression list.

## Local reproduction

```sh
python3 -B -m unittest discover -s tests -v
python3 -B -m unittest discover -s tests -p test_properties.py -v
python3 -B -m endpoint_workbench validate --input fixtures/synthetic.json --format json
python3 -B -m endpoint_workbench compare --reference fixtures/synthetic.json --input fixtures/synthetic.json --format json
python3 -B -m endpoint_workbench analyze --input fixtures/synthetic.json --format json
python3 -B -m endpoint_workbench quality --input fixtures/synthetic.json --format markdown
python3 -B -m endpoint_workbench explain --input fixtures/synthetic.json --format markdown
python3 -B -m tools.synthetic_benchmark --seed 17 --groups 8 --windows 30 --iterations 2 --warmups 1
python3 -B tools/offline_checks.py static endpoint_workbench
```

Use only checked-in or locally generated synthetic input. The unit suite invokes the validation-only CLI on accepted and rejected synthetic inputs, verifies exact fingerprints and redacted stage output, and confirms that schema conformance does not authenticate or authorize an input. The comparison suite checks same-scope byte/typed/analyzer equality, exact aggregate differences, malformed inputs and incompatible scope, without host or network data. The [finite acceptance matrix](docs/evidence-schema.md#maintained-synthetic-acceptance-matrix) adds 600 stage-specific schema/intake subcases, 36 legal representation checks, 144 exact comparison pairs and fixed resource/CLI boundary cases in six test methods. The same normal unittest discovery executes this matrix; there is no new workflow, external generator, dependency or live test. CI stores its synthetic report with restrictive umask in temporary space and runs the specified benchmark (not a host benchmark). Run the scanner and CodeQL exactly as defined in the linked workflow. Python standard library only; no third-party runtime dependency lock to audit. Tool or operating-system advisories are a separate concern. No privileged install, root script, live machine collection, network test, model test, exploit or malware execution is authorized.

## Build, releases and secrets

No package upload, GitHub Release, dispatch, schedule or deploy workflow is configured. No secret variables are referenced. CI evaluates the offline code and its synthetic invariants, not production readiness or a live security posture. Do not collect real data or publish raw report output to an issue. Any future local collector, policy enforcement, packaging or deployment is a separate design/review phase; maintain permission minimization, bounded evidence, provenance, privacy, safe unknown states and independent acceptance tests.

## Change and incident procedure

1. Work on an isolated branch. Review the exact diff, dependency and action changes, output scope, and affected tests. Update this document when workflow commands, permissions, required contexts, artifact names, or triggers change.
2. Open a pull request; check the exact candidate SHA and all applicable required contexts in the Actions UI. A green check on a different commit is not evidence. Investigate failures without disabling checks, suppressing findings, widening credentials, or creating fake test results.
3. Merge only through the normal review and branch policy. Verify post-merge workflow results for the exact new main SHA. Do not mistake a skipped publication job for a published release.
4. If a security gate fails, preserve redacted evidence, contain any actual exposure, revoke/rotate affected credentials through the authorized service, repair the cause, and rerun the exact candidate. Scanner success is not proof of complete vulnerability coverage. Never commit private scan logs, raw credentials or actual personal data.

GitHub primary references: [Actions workflow syntax](https://docs.github.com/en/actions/writing-workflows/workflow-syntax-for-github-actions), [security hardening for GitHub Actions](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions), [repository rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets). Repo-specific claims are sourced to the linked workflow and operational documentation above.
