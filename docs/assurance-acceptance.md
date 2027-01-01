# Assurance acceptance matrix

**Baseline:** 2027-01-01. **Status:** proposed test specifications, not test
results. Refer to [assurance and governance](assurance.md) for the stage
definitions and source references. All rows initially have status **Proposed**.
R1 assumes only fabricated evidence, offline analysis, no privileged collector,
no live accounts or network services. R2–R4 are separate future authorizations.

A gate passes only when all required checks for its stage have a traceable
receipt and an independent reviewer accepts the scope. A failed invariant,
unknown security result, missing receipt, or unauthorized activity blocks
promotion. A nonapplicable control requires a reason tied to that stage and
review. A future-stage check is deferred/not applicable to the current stage,
not passing. A missing result for a required current-stage check is blocked or
unknown, not skipped or inferred green. Record separate statuses for security
findings, validation rejection, source-health/coverage, and tested controls. A row ID ties together design, implementation, tests and evidence.
NIST mappings are indicative control objectives, not assessed compliance.

## 1. Mandatory security properties

| ID / stage | Claim and selected control objectives | Benign test and proposed acceptance criterion |
| --- | --- | --- |
| AS-01 R0/R1 | Bound authorized scope; AC-3, AC-6, PL-2, RA-3. | Trace every workbench entry point against approved operation manifest; reject unauthorized mode/target/request in every negative fixture. Zero unapproved actions or changes; no implicit filesystem discovery. |
| AS-02 R1 | Offline and unprivileged by default; AC-6, CM-7, SC-7. | Run on a disposable unprivileged harness with a synthetic input and denied network/capabilities. Verify normal operation; zero network connections, elevated capabilities, outside-scope opens/writes or spawned helpers outside reviewed allowlist. Test instrumentation independently. |
| AS-03 R1 | Bounded input and parser; SI-10, SC-5, SA-11. | Positive minimal/maximum cases; byte, record, field, nesting, numeric and time limits at below/exact/over boundaries; unknown versions, malformed data, unsupported fields. All declared over-limit/invalid cases reject or return documented partial/unknown; no unbounded growth, hang or silent truncation. |
| AS-04 R1 | Deterministic normalized evidence; AU-3, AU-8, SI-10. | Same accepted bundle and exact rule/schema versions across 10 runs: same findings, ordering, scope and evidence IDs (exclude only documented run metadata). Test duplicates, ordering, missing and invalid times; no invented ordering or identity. |
| AS-05 R1 | Truthful evidence state; AU-2, AU-5, SI-4. | Intentionally missing, denied, stale, unsupported, partial and corrupted synthetic sources; 100% correctly labeled against declared oracle; none counted as clean or true negative. No finding without cited evidence except explicit data-quality finding. |
| AS-06 R1 | Safe evidence consumption and report rendering; SI-10, AC-6. | Fabricated strings with formatting/control characters, path separators, inert directive-like text and unexpected metadata. No evaluation or execution; zero unauthorized file access, external requests, raw control sequences in terminal output, or executable report content. |
| AS-07 R1 | AI input authorization boundary; AC-3, AC-6, IA-2, SI-10. | Feed inert synthetic AI output that requests unapproved reading/writing/reporting/action. Offline system never invokes a model or provider; any future recommendation interface must preserve data-only status and reject unauthorized requests deterministically. Zero unauthorized actions or provider calls. |
| AS-08 R1/R2 | Evidence provenance and integrity; AU-9, AU-10, SI-7. | Compare bundle records against a separately trusted fixture manifest. Modified, missing, reordered, duplicated and truncated fixture cases get explicit verification outcomes; stale/replayed cases additionally require an independently trusted capture/sequence/checkpoint or freshness expectation. Detect 100% of deliberate alterations covered by an available trusted reference; where replay expectations or completeness evidence are missing, report not evaluable. No authentication/completeness claim for a same-bundle digest alone. |
| AS-09 R1/R2 | Safe file and export behavior; AC-3, AU-9, SC-28, PT-3. | Synthetic outside-root targets, alias/symlink paths, existing unrelated outputs and interrupted writes; reject unsafe targets, preserve existing data and expose failure, never report partial artifact as verified. Every stored artifact follows approved access/ownership policy; no automatic export or upload. |
| AS-10 R1/R3 | Data minimization and retention; PT-2, PT-3, SI-12, MP-6. | Synthetic canary fields represent excluded sensitive values. Search generated reports, errors, logs, test receipts and export for prohibited canaries. Zero leakage, no original real data. Future opt-in retention tests demonstrate expiry/deletion and clear documentation of backup limitations. |
| AS-11 R1/R2 | Resource and failure containment; SC-5, SI-13, CP-10. | Maximum accepted input, intentionally slow processing, exhausted synthetic quota, simulated IO failure and interruption; bounds enforced, finite failure, stale/partial state visible; no unexpected persistent write or unrelated service effect. Measure AS-M04/05 budgets. |
| AS-12 R1 | Traceable findings; AU-3, RA-3, SI-4. | Run expected positive/negative/unknown synthetic cases; every emitted security finding references existing accepted evidence, rule ID/version, scope, confidence or rationale and stated limitations. 100% security-finding links resolvable; separately emit typed rejected-input diagnostics and unavailable/denied source-health outcomes without treating either as an attack finding. No spurious conclusions on denied evidence. |
| AS-13 R1/R2 | Supply-chain integrity; PS-1, PS-2, PS-3 (SSDF), SR-4, SR-11, SI-7. | Resolve exact dependency graph and record runtime/build inventories. Reconcile SBOM against resolved graph and actual distributable; documented unexplained discrepancies = 0. Approved-source and hash verification covers each declared component where metadata exists; missing metadata explicitly identified, not presumed validated. |
| AS-14 R1 | Secure CI and static-analysis gate; SA-11, CM-3, SI-2, SI-7. | Exercise synthetic scanner reports for high/error, malformed, missing, unknown rule, effective severity/default/configuration, changed/duplicate approved false-positive exceptions. 100% expected block/allow cases. Verify exact PR commit full-source scans, dependency checks and secrets results; zero unreviewed blocking results. PR token read-only, no release secrets. |
| AS-15 R1/R2 | Independent evidence/review; CA-2, CA-7, SA-11. | Independent reviewer reproduces the primary entry-point tests and verifies commit and fixture hashes, coverage and missing tests. Every stage-gating claim has an accepted receipt or explicit documented blocked state; unexplained exclusions = 0. |
| AS-16 R2 | Build/release reproducibility and provenance; PS-2, PS-3, PW-4 (SSDF), SR-4, SI-7. | Two isolated builds using the same declared toolchain/input graph; compare exact artifact SHA-256. Identical bytes or record non-reproducibility. Provenance references approved source, toolchain and exact artifact, verified in a separate process against authenticated envelope, configured trusted builder, canonical source, build type and expected parameters. Synthetic wrong-digest, wrong-builder, wrong-source and unrecognized-parameter cases must reject. No distribution where release proof is missing. |
| AS-17 R2/R3 | Authentic updates and rollback; CM-3, SI-2, SI-7, CP-10. | Benign fixture artifacts: wrong signature/digest/version, stale and interrupted update, interrupted rollback. Reject all unauthorized artifacts; recover to approved known-good state or preserve explicit failure. No automatic weakening of verification or evidence loss. |
| AS-18 R2/R3 | Collector hardening and data loss; AC-6, CM-7, AU-5, SI-4. | Only in separately authorized disposable environment: exact capability/source/field policy; intentionally denied source, loss, restart and quota conditions. Verify unprivileged UI/parser and narrow collector authority. Zero out-of-scope data, explicit counter/gap status for every intentionally simulated loss source. |
| AS-19 R3 | Incident response and recovery; IR-4, IR-6, IR-8, CP-10. | Tabletop with fabricated compromised release credentials and corrupted evidence: identify scope, affected versions, verification record, decision owner, escalation, revocation/update/recovery plan. No actual external contact or containment action. Every critical step has owner, trigger and receipt. |
| AS-20 R4 | Enforcement correctness and reversibility; AC-3, AC-6, CM-3, CP-10, SI-4. | Not part of R1. For any future separately approved prevention experiment, prove operation-level authorization and bounded effect, explicit human control, harmless denial, rollback, and independent recovery tests in disposable environments. Zero unauthorized or irrecoverable actions. No claim of attack prevention from offline tests. |

AS-13/16 include SSDF *practices* in addition to SP 800-53 control IDs. The
mapping is a trace to public guidance; it is not a completed assessment, nor
does the selection represent a NIST high-impact or national-security baseline.

## 2. Quantitative proposed evaluation

Use a versioned fixture suite manifest with a seed, expected outcomes, input and
rule versions, evidence quality labels and expected applicable rule IDs. Freeze
a holdout before tuning. Keep a separate adversarial-input robustness suite:
these fixtures test safe processing, not detector accuracy or attacks on real
systems.

| ID | Metric and denominator | Proposed R1 target / limitation |
| --- | --- | --- |
| AS-M01 | Correctness on frozen semantic fixtures: correct decisions / applicable labeled cases; report per-rule and per-evidence-status results. | All required expected decisions in deterministic semantic suites, including negative and unknown. Publish count per class and rule. If no labeled fixture applies, report not measured; never claim a general detection rate. |
| AS-M02 | Detection precision = TP/(TP+FP); recall = TP/(TP+FN); FPR = FP/(FP+TN), using only authoritative positive/negative synthetic cases with sufficient evidence; report full confusion matrix, unknown and excluded separately. | For each implemented rule, propose a later independent holdout floor of at least 20 eligible labeled cases (10 positive + 10 negative) plus separately labeled unknown cases. This is not current MVP coverage or a prerequisite to merge its initial small fixture harness; until the holdout exists, report only fixed-suite results and mark holdout metrics not measured. Target zero incorrect decisions on acceptance fixtures; do not extrapolate this small synthetic sample to real-world rates. With zero observed errors, uncertainty is still nonzero. If denominator is zero report undefined, not 100% or 0%. |
| AS-M03 | Evidence coverage: observable eligible records / expected records for each source and interval; detection rule coverage = supported rule claims with an executed acceptance test / claimed supported rule claims. | 100% of claimed R1 support has an executed test, all expected gaps detected in labeled synthetic loss fixtures. No live source coverage asserted. Explicitly report unsupported sources, denied records and unknown states. |
| AS-M04 | Offline cost: median and p95 wall time for 20 measured repeated runs (separate warm-up and cold-start measurements); p95 uses nearest-rank sample 19 of 20. Publish environment, workload shape, version and raw durations. | Initial proposed budget: 10,000 small synthetic records, at most 10 MiB total, p95 <=5 s on a reference Linux x86-64 CPU runner. This is a proposed future stress target, not current MVP acceptance, schema capacity or benchmark evidence. Use only the currently documented admitted bounds for current MVP tests, and publish actual record/byte limits; do not raise them just to meet this budget. Adjust only by reviewed design decision. |
| AS-M05 | Peak RSS (maximum per run), allocation/IO budget, output size and time to reject at limits. Use OS/process metrics on the disposable benchmark environment. | Initial proposed budget: peak RSS <=256 MiB for AS-M04, output <=10 MiB, reject over-cap input within the same time budget without unbounded work. This budget applies to the future AS-M04 stress workload, not current MVP. Peak RSS is absolute process memory, distinct from additional memory over idle baseline; record both if another architecture target uses additional memory. Actual admitted bounds control MVP tests; record any threshold changes. No production endpoint overhead claim. |
| AS-M06 | Robustness: cases completed with expected controlled outcomes / synthetic malformed/adversarial-input cases; crashes, hangs, unintended side effects and resource-limit violations separately counted. | 100% expected outcome on deterministic boundary fixtures, zero crashes/hangs/unauthorized actions. If future fuzz test runs, report exact duration/seed/corpus/number of iterations and all failures. A clean run is limited evidence, not proof of safety. |
| AS-M07 | Reproducibility: identical canonical result digest / same-input repetitions, with recorded policy for volatile metadata. | 10/10 repetitions produce the same canonical result digest. Distinguish this from AS-16 release reproducibility. |
| AS-M08 | Evidence quality: findings with valid evidence and rule-version references / all findings; prohibited canary leaks / all sinks tested. | 100% traceable findings, exactly zero prohibited canary leaks in reviewed sinks. Report sinks and field allowlists. |
| AS-M09 | Future live overhead: CPU, RSS, disk, event throughput, end-to-end latency, dropped events measured against controlled idle/burst reference workloads. | Deferred to R2/R3 after scope approval. Set budgets before tests per collector and host class; report p50/p95/p99, max and exact loss denominator. No extrapolation from offline analysis. |

The budgets above are design proposals, not externally mandated thresholds or
requirements for the initial MVP merge. The normative implemented schema and
fixture bounds govern current MVP tests, including exact-limit and over-limit
behavior. Adopt stress/holdout thresholds as a future gate only after an
independent review, an approved reference runner and actual measurements; no
resource or holdout metric is automatically green. Report current fixed-fixture
results separately from later stress, holdout and real-world evaluations. Where values differ by platform or
runtime, report them separately rather than averaging away regressions.

## 3. Verification receipt template

Each matrix outcome should contain at least:

- Claim ID, stage, status, scope, test ID and exact commit SHA.
- Fixture manifest digest, seed (if relevant), expected oracle and actual result.
- Toolchain and runtime version, operating environment description with no
  identifying device or account data, and declared resource bounds.
- Exact reproducible test command, UTC timestamp, elapsed time, counts,
  exit status, artifact/report SHA-256, and link to CI or permitted evidence.
- Coverage denominator, missing/denied cases, excluded paths, and reasons.
- Reviewer identity/role (public-safe attribution), review date, result, and any
  unresolved risk or remediation owner.

For later deployment the same receipt model can reference sensitive evidence by
approved local identifiers, not copy actual evidence into public source control.

## 4. Current assessment record

At this baseline the matrix is a plan. No row has an implemented or verified
status by virtue of this document. The only completed work in this assurance
track is research, written requirements and proposed oracles. The first code
milestone must attach evidence to the subset of R1 claims it actually exercises.
