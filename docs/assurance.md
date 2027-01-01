# Security assurance, governance and acceptance

**Research baseline:** 2027-01-01. **Status:** proposed design and test requirements; no runtime control is certified or verified by this document.

The Linux Endpoint Workbench is independent, defensive software for authorized
systems. High assurance means explicit security claims, evidence, review, and
honest limitations. It does not mean an affiliation with NSA, CISA, the US
Government, or a government authorization. The first milestone is an offline
analyst workbench; not antivirus, EDR, a live sensor, or an enforcement engine.

The threat model, architecture, AI defense design and evidence schema are
separate engineering work. This document defines the evidence required to
accept them. The [acceptance matrix](assurance-acceptance.md) is the companion
set of proposed test oracles.

## 1. Assurance boundaries and release stages

| Stage | Authorized scope | Exit decision |
| --- | --- | --- |
| R0: research | Public documentation, threat modeling, synthetic test specifications; no endpoint access. | Independent design review records claims, limitations, owners and acceptance tests. |
| R1: offline prototype | Explicitly selected synthetic evidence bundles; local validation, deterministic analysis and report generation; no live collection, privileges, network services or AI inference. | Tested invariants, observable failure states, reproducible test receipts, strict PR gate. |
| R2: laboratory candidate | Disposable authorized fixtures/environments; approved adapters tested separately with synthetic records and constrained resources. | Review collection/privilege boundaries, containment, failure recovery, measured overhead and coverage. No authorization to use an actual user's endpoint. |
| R3: opt-in live observation | Separately approved endpoint scope, minimized data, least privilege, explicit start/stop; no automated response actions. | Independent authorized evaluation, privacy and retention review, deployment/rollback procedures and a documented operating environment. |
| R4: prevention research | Separate design, authorization and reversible test environment. | Evidence of action correctness, containment, escalation, rollback and fail-safe behavior; independent review before any real deployment. Not part of R1. |

Do not silently expand a completed stage into the next one. Denied, partial,
unsupported, stale, or otherwise unavailable evidence is an unknown security
state, not a negative finding. Never claim a device is safe merely because no
rule fired. An offline prototype cannot establish attack prevention or coverage
against real-world adversaries.

### Claims and evidence

Track each claim with an ID, owner, stage, threat/asset, assumptions, acceptance
test, result, artifact digest, exact commit, test-environment description,
date/time (UTC) and reviewer. Use these states:

- **Proposed:** design or requirement exists, but no relevant test result.
- **Implemented:** code exists; this alone says nothing about correctness.
- **Verified (scoped):** a named test on a known artifact passed; record what it did
  not exercise.
- **Failed:** expectation was not met; retain the failure.
- **Blocked / unknown:** the test or evidence was unavailable or inconclusive.
- **Not applicable:** explicit rationale and approval; not merely skipped.

A control that belongs to a later stage must show **Deferred / not applicable to current stage**, with the triggering stage and rationale, not green or implemented. A current-stage requirement with missing evidence stays blocked or unknown. Only an independently accepted receipt can establish a verified result.

A change to a trust boundary, schema, rule set, dependency, build toolchain,
model, security policy or source invalidates the relevant evidence until it is
rechecked. Public receipts should contain synthetic IDs, hashes, aggregate
results and redacted metadata, not identifying host or account details.

## 2. Threat and authorization assurance

Treat the workbench as a security-sensitive input processor in its own right.
All imported evidence, filenames, tags, descriptions, report text, model inputs
and metadata are untrusted data. Neither a document nor a model output is an
instruction to execute. Model-generated recommendations are advisory and never
grant authority or bypass policy.

| Trust transition | Required control objective |
| --- | --- |
| Operator to workbench | Explicit authorized scope and operation; select inputs deliberately; no implicit local discovery, arbitrary path read, live host access or remote integration. |
| Evidence to parser | Bounded schema, canonical versioning, explicit validation, no evaluation of data as code, dynamic loading or shell interpretation. Every rejected or partial record has an honest status, separate from security findings. |
| Validated evidence to detection/report | Deterministic bounded analysis; no side effects or actions from input fields; findings link rule version, evidence, confidence and limitations. Output is inert, escaped and safe to inspect. |
| Analysis to AI/tool interface (future) | AI inputs and outputs are untrusted; deny by default, narrow allowlists and independently enforced authorization at each tool boundary. No permission expansion or hidden external calls. |
| Collector to local store (future) | Only approved sources and fields, least capability, privilege separated from parser/UI, resource bounds, authenticated channel and explicit loss accounting. |
| Store to export (future) | Operator-selected purpose, scope, redaction, destination and retention; enforce local-only defaults and prohibit automatic upload or sharing. |
| Build/release to operator | Verified source-to-artifact identity, documented dependencies, signed provenance when available, reproducible build evidence, update verification and rollback. |

Threat review must include malicious or malformed input, ordinary operator error,
resource exhaustion, deceptive/partial telemetry, dependencies and build tampering,
output injection, data leakage, compromised upstream AI components and unsafe
delegation. Also consider privileged host compromise as a limitation: a local
collector and local evidence store may be falsified or disabled by a sufficiently
privileged attacker. A signed receipt does not prove the endpoint report is true.

For each boundary record a positive authorized case, denied case, malformed case,
unavailable/partial case, and resource-limit test. Threat modeling is repeated
when boundaries change. Independent review examines both the intended data flow
and the actual entry points used by the operator.

## 3. Privacy and integrity defaults

### Minimize data by design

For R1, all evidence is fabricated and no actual endpoint is interrogated. For
future collection, create an approved manifest of exact permitted source,
fields, purpose, sensitivity, scope, retention, export policy and revocation
behavior. Start from an empty allowlist. Add a field only where it is needed for
a stated detection and has an acceptance test. Exclude payload contents, secrets,
interactive input, personal identifiers, unrelated logs and location information
unless a later, separate authorization explicitly establishes necessity.

Use synthetic correlation identifiers in public artifacts. A hash or pseudonym
of personal information is not necessarily anonymous. At deployment, use local
access restrictions, purpose-specific retention and verified deletion; no
automatic cloud upload, sharing or model training. Redaction must occur before
export, logs and diagnostics, not only in UI rendering. Retention defaults must
be decided and tested in the deployment-specific policy; do not invent a legal
retention period from the guidance.

### Tamper-evident is not tamper-proof

Design for a versioned manifest and record digests over unambiguous serialized
bytes. Preserve verification results and explicit provenance from the producer,
schema version, timestamps, scope, sequence, and loss information. A tested
digest can detect a change against a trusted reference; a digest delivered in the
same untrusted bundle does not authenticate the producer. A local hash chain can
detect some reorder, substitution and discontinuity when checked against a
trusted checkpoint; it does not prove completeness, defeat a privileged host
attacker, or prevent deletion/replay of a whole chain. Replay and whole-chain substitution tests require an independently trusted expectation for the capture/sequence/checkpoint or freshness window; if that expectation does not exist, replay resistance is not evaluable. Do not infer freshness from a signature or digest alone.

Before any live evidence or security-sensitive export, independently assess
signature or authenticated-checkpoint requirements, key custody and trust roots,
key rotation/revocation, rollback protection, clock uncertainty, expected loss
and verification failure handling. Use established cryptographic libraries;
never design a new cryptosystem. Local storage must use restrictive ownership,
safe path handling, quotas and crash-consistent writes. On failure, no partial
artifact may be presented as verified.

### FIPS and validated cryptographic modules

FIPS 140-3 concerns validated cryptographic modules, not the workbench as a
whole. The R1 prototype is not a validated module, does not claim FIPS
compliance, and must not invent a contract requirement. If a future deployment
actually requires a validated module, identify the applicable module certificate,
exact version, security policy, supported operational environment, approved mode,
and key management requirements from the Cryptographic Module Validation Program
(CMVP). Check certificate status and configuration at deployment. Use of an
algorithm or library name alone is insufficient; even a validated module does
not certify the overall product.

## 4. Secure development and supply-chain evidence

Use the four SSDF practice groups as a governance framework: prepare the
organization (PO), protect software (PS), produce well-secured software (PW),
and respond to vulnerabilities (RV). The following are project requirements
derived from that guidance, not a declaration of conformity.

- Define scope, threat model, security requirements and acceptance tests before
  introducing a new trust boundary. Keep a security decision log and identify
  residual risks and accountable reviewers.
- Prefer memory-safe implementation languages for new parsing and analysis where
  feasible. Isolate any unavoidable native boundary and constrain its interface.
  Favor minimal dependencies, documented Linux interfaces and independently
  reviewable logic.
- Pin direct and transitive dependencies through lockfiles; verify supported
  source origins, digests and signatures as appropriate. No silent dependency
  substitution, floating release refs or unreviewed third-party installer.
- Generate an SBOM for each released artifact, recording known runtime and build
  dependencies and uncovered areas. Include package identities, exact versions,
  relationships, hashes where available, producer, license metadata, timestamp
  and generation tool/version/context. Use an interoperable versioned format
  such as SPDX 3.0.1 where the chosen toolchain supports it.
  Compare against the resolved graph and the actual artifact, not a hand-written
  inventory alone. Distinguish SBOM accuracy from vulnerability status.
- Build from a reviewed exact commit with known toolchain and dependencies in an
  isolated environment. Document unresolved inputs (runner OS, native system
  dependencies, compiler or platform details). Generate build provenance tied to
  source commit and artifact digest. Do not use a PR-supplied script with
  publishing privileges. Following SLSA v1.2 verification guidance, a later
  consumer-facing verifier must match the actual artifact digest, authenticated
  provenance, preconfigured trusted builder identity, canonical repository,
  approved build type and parameters. Unknown parameters require review; an
  attestation from an untrusted platform does not establish authenticity. No SLSA
  level is claimed by this research.
- Measure reproducibility by independent repeated builds with the same declared
  inputs and artifact hash comparison. If not byte reproducible, record the
  difference and volatile metadata; do not call the artifact reproducible.
- Separate reviewer, builder and publisher responsibilities where practical.
  Protect default branch and immutable version tags. Use pull requests and
  evidence-bound checks; avoid broad bypass permissions. A reviewed artifact
  must be the artifact delivered, not a fresh unchecked rebuild.
- Separate signing and distribution from untrusted code execution. Use narrow
  release-job permissions, verify expected source, exact artifact digests,
  mandatory checks and version; publish checksums, SBOM, and signed provenance
  when the signing environment is ready. Until then distribute no purportedly
  signed or trusted release.

### Minimum PR security gate (proposed)

| Gate | Failure condition |
| --- | --- |
| Scope and authorization | Unauthorized feature, live collection, privileged installer, new data source or changed boundary without approved design. |
| Read-only execution | Untrusted PR runs with publishing/secrets/privileged access, unsafe fork trust, or unsandboxed live operations. |
| Source and dependency integrity | New unreviewed secret finding; unresolved dependency graph; unreviewed critical/high advisory or malware finding; unknown or failed security scan result. |
| Static analysis | Appropriate full-source analysis missing or failed; unreviewed high/security-severity >=7 or any effective error-level result. Resolve component and rule precisely, including descriptor defaults and applicable configuration; never treat absent output as clean. |
| Synthetic behavior | Failed or missing relevant positive, negative, malformed, resource, privacy or safe-output tests; unverified coverage reported as success. |
| Review and reproducibility | Unexpected diff, missing test evidence, untracked build inputs or artifact mismatch. |
| Release | Missing or mismatched source/CI/artifact proof, missing mandatory SBOM/provenance, unauthorized publisher, failed signature verification where applicable, or mutable version tag. |

Block on confirmed failures and on unavailable or malformed scanner output.
Document lower-severity findings and triage them; do not hide them to produce
a green result. A false-positive review is narrow, source-bound and expires when
the relevant source/rule/artifact changes; preserve original finding and review
rationale. An unpatched high-risk issue blocks release unless a separately
documented, independently approved risk decision and compensating control
explicitly changes that decision. Never accept actual malware, exposed secrets,
authorization bypass or uncontrolled data export. No generic ignore-list or
bypass for convenience.

CI gates and dry-run tests are engineering evidence, not a full security
assessment. Require independent review of sensitive changes and an explicit
record of unavailable checks. Do not use passing CI as an operational protection
claim.

## 5. Benign, bounded validation and metrics

Use synthetic fixtures only. Include normal and deliberately malformed examples,
boundary values, partial/denied data, stale events, duplicates, contradictory
metadata, changed digests, unsafe text and unauthorized requested actions. No
malware, live devices, operational attack recipes, real account data or third-party
network probes. A bounded replay harness should make seeds and fixture
versions reproducible. Fuzzing, if added, uses synthetic data, a resource-limited
isolated runner and locally recorded minimized failure cases. Report test limits;
a crash-free fuzz run does not establish absence of defects.

Keep parser rejection diagnostics and source-health or coverage states separate from security findings. Rejected data must not enter analysis; a failed input check is not itself evidence of a compromised endpoint. Source-health observations may explain why analysis is not evaluable, but must not inflate detector hits.

Measure not only rule hits but the correct handling of evidence quality. Publish
the size and composition of fixture sets, rule and schema versions, per-case
classification, failures and exclusions. Use separate development and held-out
synthetic suites; do not tune on a claimed holdout after seeing the result.
For real-world effectiveness, a separately authorized and independently reviewed
representative study is required.

The [acceptance matrix](assurance-acceptance.md) defines proposed measurement
methods, pass thresholds and stage-specific status. A missing metric is unknown.
Do not count unobserved/denied cases as true negatives or hide them from coverage.
Latency and memory results are tied to an identified synthetic workload,
architecture, runtime and resource limits rather than an unsupported host-wide
overhead claim.

## 6. Hardening, updates and incident readiness

R1 stays offline, unprivileged and non-enforcing. Later components should have
separate identities and capabilities, minimal writable paths, process isolation,
bounded storage and computation, no network access by default, and auditable
operator controls. Test supported environments explicitly. Do not turn off
existing OS protections to make an integration work. Document configuration
drift, supported OS/kernel/runtime versions, and unsupported combinations.

For later release/update infrastructure:

1. Authenticate the source of updates, bind the package and dependency metadata to
   the approved release, and verify before activation.
2. Test compatible migrations, interrupted updates, rollback to an approved
   known-good version, prevention of unintended downgrades, and recovery without
   losing evidence or hiding gaps.
3. Document whether verification worked; reject invalid, expired or revoked
   metadata according to the approved update policy.
4. Provide a disclosure process and triage queue. For suspected compromise,
   prioritize evidence preservation within authorized scope, determine affected
   versions, revoke compromised release credentials if applicable, produce an
   independently reviewed fix, and publish scoped advisories without private
   details. No external communication or containment action without authority.
5. Reevaluate the threat model, update tests, and link the issue to verification
   evidence. Record what remains unknown.

## 7. Public guidance and control cross-reference

These references are selected design inputs, not a control-baseline selection
or evidence of compliance. Version status checked 2027-01-01.

| Guidance | Use in this project |
| --- | --- |
| [NIST SP 800-218, SSDF v1.1 (final, 2022-02-03)](https://csrc.nist.gov/pubs/sp/800/218/final) | PO/PS/PW/RV; secure SDLC and review, source and artifact integrity, vulnerability response. |
| [NIST SP 800-218 Rev. 1, SSDF v1.2 (initial public draft, 2025-12-17)](https://csrc.nist.gov/pubs/sp/800/218/r1/ipd) and [SSDF publications](https://csrc.nist.gov/projects/ssdf/publications) | Track future changes, do not treat draft as final or replace the established reference prematurely. |
| [NIST SP 800-53 Rev. 5 (2020, errata)](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) and [Release 5.2.0 (2025)](https://csrc.nist.gov/news/2025/nist-releases-revision-to-sp-800-53-controls) | Select relevant objectives from AC, AU, CA, CM, IA, IR, RA, SA, SC, SI, SR and PT control families. No federal impact level or complete baseline is selected. |
| [NIST SP 800-53A Rev. 5 (final, 2022-01-25)](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) | Assessment mindset: examine design/records, interview accountable owners as appropriate, test actual mechanisms and record scope and results. |
| [NIST SP 800-218A (final, 2024-07-26)](https://csrc.nist.gov/pubs/sp/800/218/a/final) | AI software-development considerations where model/system components are introduced. Not a claim that this project develops foundation models. |
| [CISA and partners, Secure by Design Software (2023-10)](https://www.cisa.gov/sites/default/files/2023-10/Shifting-the-Balance-of-Cybersecurity-Risk-Principles-and-Approaches-for-Secure-by-Design-Software.pdf) | Secure defaults, product responsibility, transparent limitations, leadership and memory-safe design. |
| [NSA/CISA/ODNI ESF, Securing the Software Supply Chain: Recommended Practices for Developers](https://www.cisa.gov/sites/default/files/2023-12/ESF_SECURING_THE_SOFTWARE_SUPPLY_CHAIN_DEVELOPERS.pdf) | Review build and signing boundaries, protect source, tools and third-party dependencies. |
| [NSA, Recommendations for SBOM Management (v1.1, 2024-01)](https://media.defense.gov/2023/Dec/14/2003359097/-1/-1/1/CSI-SCRM-SBOM-Management-v1.1.PDF) | SBOM generation, provenance, maintenance and correlation; do not equate inventory with security. |
| [SLSA v1.2, approved build provenance and verification](https://slsa.dev/spec/v1.2/verifying-artifacts) | Verify artifact digest, provenance signature, trusted builder and build expectations. Do not assert a SLSA assurance level without assessment. |
| [SPDX 3.0.1 specification](https://spdx.dev/wp-content/uploads/sites/31/2024/12/SPDX-3.0.1-1.pdf) | Interoperable component inventory format, relationships, license and provenance metadata. Format choice is not evidence of inventory completeness. |
| [NSA and partners, Shared Vision of SBOM for Cybersecurity (2025-09)](https://media.defense.gov/2025/Sep/03/2003791481/-1/-1/0/JOINT-GUIDANCE-A-SHARED-VISION-OF-SOFTWARE-BILL-OF-MATERIALS-FOR-CYBERSECURITY.PDF) | Supplier/customer component transparency and lifecycle asset stewardship. |
| [UK NCSC with CISA and international partners, Guidelines for secure AI system development (2023-11-27)](https://www.ncsc.gov.uk/collection/guidelines-secure-ai-system-development) | Separate secure design, development, deployment, operations; evaluate model, prompt, data and tool changes. |
| [NSA public announcement, Deploying AI Systems Securely (2024)](https://www.nsa.gov/serve-from-netstorage/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3741371/nsa-publishes-guidance-for-strengthening-ai-system-security/index.html) | AI infrastructure protection and integrity as distinct from AI-assisted hostile activity. Guidance informs research only; no claim of agency use. |
| [NIST SP 800-61 Rev. 3 (final, 2025-04-03)](https://csrc.nist.gov/pubs/sp/800/61/r3/final) | Integrate preparation, detection, response and recovery into risk management. |
| [FIPS 140-3 (final, 2019-03-22)](https://csrc.nist.gov/pubs/fips/140-3/final); [NIST CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program/fips-140-3-standards) | If applicable, validate the exact cryptographic module and operating conditions rather than claiming overall product validation. |

Control identifiers in the acceptance matrix are illustrative traces into the
SP 800-53 catalog. An assessor must select, tailor and assess controls in the
actual deployment; a matching control identifier alone provides no assurance.

## 8. Decisions and open questions

| Decision | Alternative rejected or deferred | Confidence / open evidence |
| --- | --- | --- |
| Offline first, no privileges or enforcement. | Always-on privileged sensor from the start. | High confidence in staged risk separation; future collection authorization still needed. |
| Fail closed on unsupported inputs and preserve unknown state. | Treat missing/denied telemetry as clean or silently drop it. | High; actual schema/status and public test receipts pending. |
| Treat AI as advisory, use independent authorization. | Model decides and executes its own response. | High; future interface and tool-policy validation pending. |
| Record digests and trusted checkpoints separately. | Claim local hashes prove authenticity/completeness. | High; exact format, key custody and recovery design pending. |
| Measure full-scope security findings and exact reviewed artifact. | Only scan changed lines or trust a green label without evidence. | High; CI implementation/review pending. |
| Propose explicit small benchmark budgets. | Claim operational false-positive rate or CPU cost from synthetic data. | High for methodology; actual limits, workloads and hardware evidence pending. |

Next: align acceptance IDs and fixtures with the architecture, AI and offline
MVP tracks once their exact schema and test boundaries are established. Request
independent review before adopting thresholds as release criteria. The current scope remains research and offline evidence, not production security.
