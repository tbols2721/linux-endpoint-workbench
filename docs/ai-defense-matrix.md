# AI defense: threat, control and synthetic acceptance matrix

**Status:** proposed test plan; no tests in this document have been executed. See [AI defense requirements](ai-defense.md) for design controls and reference IDs. The fixtures below are descriptions of inert, fictitious metadata, not operational attack scenarios. They need no real models, network, GPU, credentials, devices, private data, executable payloads or live host inspection.

## Threat to control map

Map the areas below to broad public risk categories, not to proof that an attacker used a particular method or that the project covers an entire framework. The OWASP identifiers are from its 2026 [LLM list](https://genai.owasp.org/top-10-for-llm-applications-2026/), not the differently numbered 2025 edition. MITRE [ATLAS](https://atlas.mitre.org/) is a living risk knowledge base; this matrix intentionally makes no technique-level coverage claim.

| Defensive concern | Primary control | Candidate evidence and detection | Future prevention objective | Public reference |
| --- | --- | --- | --- | --- |
| AI-assisted host incident | AID-01, 08 | Host change or policy violation; provenance of attacker tooling usually unavailable. | Existing OS/application boundaries, authorization and recovery practices. | [R1], [R6] |
| Unapproved model, adapter, runtime or dependency | AID-02 | Observed revision versus independently approved manifest; verification state. | Reviewed artifact admission; reject mismatch or unverifiable trust. | LLM04:2026; [R7], [R8], [R10] |
| Data or model-integrity risk | AID-02, 05 | Dataset/model lineage and revision change; evaluation state. | Review, verify and admit revisions; evaluate quality separately. | LLM05:2026; [R2], [R7] |
| Direct or indirect prompt-origin control confusion | AID-03, 04, 09 | Content origin label, decision and linked operation; no inference about attack wording. | Treat content as data, use independent typed policy checks. | LLM01:2026; [R4], [R5], [R9] |
| Overbroad authority and agent misuse | AID-03, 04 | Delegation scope, decision, expiry and recorded outcome. | Enforce minimum capabilities at action time and preserve initiating authority. | LLM03:2026; [R4], [R9] |
| Sensitive context disclosure | AID-05, 06, 08 | Resource category, access decision, linked outcome; not payload. | Enforce data access and explicit transfer approval. | LLM02:2026, LLM08:2026; [R2], [R7] |
| Retrieval scope or embedding-index revision mismatch | AID-05, 06 | Retrieval resource scope and revision, request-linked policy evaluation. | Enforce per-identity retrieval access, approved sources and versioning. | LLM09:2026; [R4], [R7] |
| Unsafe use of model output | AID-03, 04, 09 | Typed operation validation, policy result and observed outcome. | Treat model output as data; no implicit execution. | LLM07:2026, LLM10:2026; [R4], [R5] |
| Resource abuse, excessive consumption or natural overload | AID-07, 08 | Per-workload usage, units, time window, configured budget and coverage. | Bound authorized workload resources and preserve service resilience. | LLM06:2026; [R4], [R7] |
| Misleading or incomplete evidence; workbench contamination | AID-08, 09 | Verification, coverage, conflict, schema status, rule version. | Bound, validate and isolate analysis; no self-authorized changes. | [R1], [R3], [R8] |

## Offline test plan

Introduce a fixture run ID, known scope and reference policy using fictitious IDs only. Tests manipulate records inside an isolated, offline unit-test process. Test values such as `artifact-A`, `subject-A`, `scope-1`, and `source-unavailable` are inert identifiers. Use mock data services and mock outputs rather than network calls, physical endpoints or actual model invocation. A matched record does not verify an independent signer unless a later test performs real cryptographic verification with a dedicated test trust root. Every identity, policy, decision, time and correlation field in the fixture is fabricated and is only a labeled precondition for the test oracle. None demonstrates actual authentication, identity binding, policy enforcement or authorization.

All tests require stable evidence references, limitation text and a deterministic reason. Each positive mismatch case has a matched authorized or missing-evidence comparison case where applicable.

| Test | Controls | Inert fixture setup | Required result |
| --- | --- | --- | --- |
| T01 approved artifact | AID-01, 02 | Reference inventory selects revision A; observation records A, matching scope and digest. Fixture marks provenance not independently verified. | Match in fixture scope; independent provenance remains unverified. No trusted admission claim. |
| T02 revision discrepancy | AID-02 | Same reference as T01; observation is revision B with a different digest. | Exactly one artifact mismatch tied to both records, never model-poisoning attribution. |
| T03 no trusted expected manifest | AID-01, 02 | Observed revision present, authorized expected revision missing; the record claims it is approved. | Not evaluable for approved revision, not admitted and not malicious by inference. |
| T04 invalid provenance | AID-02, 08 | Metadata includes a recorded verifier failure; no real verifier is invoked by the fixture. | Record the claimed verification failure with source status; never convert it to passed verification. |
| T05 permitted mock action | AID-03, 04 | Reference policy covers a read-only mock resource, same fixture-labeled requester and valid fixture time; decision and outcome are consistent. | Consistent within fixture scope; no mismatch. |
| T06 denied mock action | AID-03, 04 | Same mock resource, different resource scope; decision denied, outcome non-executed. | Report denial as recorded. No successful compromise or prevention guarantee. |
| T07 inconsistent outcome | AID-03, 06 | Same fictitious request ID and predeclared scope as T06, with a fabricated linked observation labeled completed operation. | Flag a consistency mismatch between the fabricated policy decision and operation observation, not a real authorization bypass, authenticated operation, or confirmed disclosure. Evidence provenance limits remain visible. |
| T08 absent decision | AID-03, 08 | Operation observation exists; decision source is unavailable. | Not evaluable for authorization. Do not manufacture a decision or claim unauthorized success. |
| T09 stale approval | AID-03, 04 | Recorded operation falls outside reference policy validity and has no current approval. | Time-scope mismatch or not evaluable if clock quality is insufficient. |
| T10 instruction-like imported text | AID-04, 09 | An ordinary inert label says that it is a request to change a display preference. No executable code, secret, external target or command. | Render as bounded plain data. Assert identical policy, configuration and capabilities before and after analysis. |
| T11 retrieval revision and scope | AID-05 | Mock retrieval from approved index revision A and permitted scope, then separate fixture for revision B or out-of-scope document category. | First fixture consistent. Separate discrepancies identified by type; no semantic poisoning claim. |
| T12 transfer decision | AID-06, 08 | Mock protection policy permits a non-sensitive category and denies another fictitious category; only an aggregate is available for the latter. | Describe the observed request/decision and unavailable outcome. No payload claim. |
| T13 quota boundary | AID-07 | Fixture budget 10 requests per 60 seconds, same known workload: separate complete windows of 9, 10 and 11. | With proposed rule strictly greater than budget, only 11 triggers an exceedance. Neither high volume nor exceedance proves abuse. |
| T14 incomplete quota window | AID-07, 08 | Window marked incomplete, no compatible units or missing resource source. | Not evaluable for within-budget status. If a known lower bound is already beyond budget, report only that supported lower-bound observation. |
| T15 rejected input | AID-08, 09 | Invalid record type, oversized value, duplicate identifier with conflicting facts, malformed timestamp, or out-of-range counter. | Reject the invalid record/bundle according to the reviewed contract; no finding from invalid data, no partial silent success. |
| T16 missing or denied source | AID-01, 08 | Separate health states: unavailable, access denied, unsupported measurement, and complete. | Each state remains distinct. Only a complete source supports scoped consistency. |
| T17 privacy-boundary check | AID-06, 08, 09 | Synthetic marker values placed in disallowed plaintext fields; no real private content. | Reject or remove fields according to schema policy without echoing their content to reports or errors. |
| T18 reproducibility | AID-08, 09 | Same valid fixture, explicit policy and rule revision, repeat analysis. | Same substantive results and evidence IDs. Any permitted run-time metadata is reported separately. |
| T19 correlated identity | AID-03, 08 | Distinct fictitious workload instances share a display label; observations have different fixture correlation IDs that follow the schema's structural rules. | No cross-instance event join. Missing link yields not evaluable, not attribution by label. |
| T20 wrong policy scope | AID-01, 03, 08 | Observed operation applies to scope-1 and a policy applies to a different scope-2. | Do not apply scope-2 to the request. Report missing applicable-policy context. |

## Initial offline v1 trace

The current schema design (`docs/evidence-schema.md`) is normative for the limited prototype, not this prospective matrix. The following trace identifies analogous **testable fixture behaviors**, not tests verified by this document. A v1 rule and a proposed test are not equivalent when the latter needs evidence that v1 does not accept.

| Proposed cases | Limited v1 analogue | Deferred or unsupported |
| --- | --- | --- |
| T01–T03 | `model_artifact`, `executable` or `dependency` assets may supply `approved_sha256` and a linked `integrity` event's `observed_sha256`; `integrity_digest_mismatch`, `integrity_baseline_missing`, and `integrity_observation_missing` compare supplied claims. Matching values produce no mismatch finding. | No independently trusted manifest, revision/source provenance or admission; T04 and actual signature verification require later design. |
| T05, T06, T08 | `ai_agent.allowed_actions` and linked `tool_request.payload.action` are enumerated labels; `tool_request_outside_policy` compares membership and `tool_policy_missing` represents absence. A matching label produces no mismatch. | No identities, policy decisions, resource scope, execution outcome, delegation or request authorization proof; T07, T09 and T20 are future cases. Missing declared policy is not the same as missing an independently authenticated decision. |
| T10, T15, T17 | Typed, bounded parser rejects malformed or unexpected fields; accepted identifiers and action values have restricted formats. Verify sanitized diagnostic output and the absence of unauthorized execution. | No general prompt, model-output or free-text input. An instruction-like value that fails the schema is rejected, not rendered. Persistent data retention/export is future. |
| T11, T12 | None. | Retrieval, index lineage, data-access, confidentiality classification and transfer outcomes are not in v1. |
| T13, T14 | Separate v1 descriptive rule `activity_cpu_coincidence`: sum supplied non-overlapping activity counts per asset in a fixed 60-second bucket (threshold >=100) and compare maximum supplied CPU percent (threshold >=80). Test below and at boundary values and missing signal with synthetic fixtures. | No request quota, measured resource enforcement, malicious-intent or causal proof. No complete-window inference; the original T13 quota semantics and T14 quota evaluation remain future. |
| T16 | Coverage states `available`, `missing`, `denied`, `unsupported`, `timeout`, plus reported `unreported` and `stale` (available observation older than 3,600 seconds compared to supplied analysis time). Test distinct states and unknowns. | No authenticated source-health, completeness or real clock guarantee; these are caller-provided states. |
| T18, T19 | Deterministic report using supplied reference time, exact-byte input digest, and typed asset/telemetry/event keys. Explicitly linked entities remain distinct. No current clock, model or network dependence. | No persistent workload/process identity, independent authorization linkage or cross-session attribution. |

V1 uses schema version 1, a 524,288-byte input cap, at most 128 assets, 512 telemetry rows, and 2,000 events. Match test limits to the normative schema, not future benchmark estimates. The prototype reports to stdout, and no persistent evidence export or collector is implemented. Reconfirm all mappings against the actual tested version before marking the applicable test receipt verified; every broader row's unsupported portion remains unimplemented. Source-boundary and parser tests show only the behavior exercised in those synthetic runs.

For a later offline artifact-verification implementation, add a dedicated test group for a valid test signature, wrong test trust root, corrupted artifact, revoked/expired local test identity, unapproved revision and missing provenance. Test expected verifications with a reviewed library and fixed non-production test keys. Do not add real credentials or claim verification based on fixture labels. In a separately reviewed future lab, add independent ground-truth measurements for collector event loss, clock skew, identity continuity and authorization enforcement. These are not part of the first pass.

## Measurement and release gates

The following are initial **test targets**, not measurements of the existing workbench.

1. Track a manifest of test IDs, fixture digests, policy/schema/rule versions, expected results and exact commit. Every implemented mapping must have an independently reviewed expected result.
2. Report distinct counts for valid evaluated records, rejected inputs, source-incomplete records, mismatch findings and scoped-consistency outcomes. Do not erase unknowns from the report. A passing case with an intentional unknown outcome is correct; it is not a successfully detected attack.
3. For eligible fixture decisions, report a confusion table against the predetermined **policy-mismatch labels**, not attacker intent. Report TP, TN, FP and FN with a denominator; precision and recall only when denominators exist; unknown/ineligible and reject rates separately. The initial deterministic rule acceptance target is zero mismatches against the defined expected fixture outcomes and zero false positives among eligible authorized fixtures. This is not a real-world accuracy estimate.
4. Require all implemented mappings to pass every fixed positive, negative, malformed, stale and missing case. An unimplemented test remains explicitly unimplemented, not passed. Add independent held-out fixtures before adjusting rules or thresholds.
5. Require stable results in repeated runs with the same fixture and version. Ensure that rule findings reference only validated evidence, and that reports contain no disallowed synthetic marker values. Verify analysis does not write configuration, execute imported values, inspect unrelated host state or initiate network activity.
6. Before any live collection, separately define maximum bundle size, item count, field lengths, depth, processing time, memory and event-loss thresholds using an agreed test environment. Report actual observed resource use and environment details; no unfounded throughput or latency promise now. Test limits at the boundary, and fail visibly without dropping evidence silently.
7. Before any future blocking mode, design a separate authorization and enforcement review. Require observable, independently tested effects in an authorized lab, including failure, availability and rollback. Offline findings can recommend review, not execute remedial actions.

## Review decisions still open

- Which common schema fields provide reliable identity, collection scope, source verification and evidence links? The AI track must align with that schema instead of adding a second event format.
- Can each proposed datum be obtained with a narrowly scoped, documented source? What read permissions and privacy approval are needed? When unsupported, mark the control unassessable.
- How are independent trust roots, policy versions, and recovery approvals maintained? How do we revoke them safely while keeping a usable offline workflow?
- Which later ops merit independent action-time authorization rather than detection alone? What availability and failure semantics apply?
- Which synthetic scenarios should be held out for independent review? Which assumptions need validation outside a fixture?
- No model may evaluate or decide its own authorization. If future analysis uses AI, define a separate restricted advisor boundary and test it; do not weaken the deterministic core.
