# Local evidence adapters — acceptance specification

**Status:** Proposed; no live collector or acceptance result. **Review date:**
2027-01-01 UTC. This specification refines architectural decisions
[0001](adr/0001-offline-first-privilege-separation.md),
[0002](adr/0002-process-identity-time-and-loss.md) and
[0003](adr/0003-telemetry-source-tiers.md), and traces to the existing
[assurance acceptance matrix](assurance-acceptance.md) and
[AI defense controls](ai-defense.md). It defines candidate acceptance cases,
not a new wire schema, deployment instruction, or authorization to collect.

## Gap review of offline v1

At the reviewed baseline, the [v1 schema](evidence-schema.md) accepts one
explicit bounded JSON file, supplied opaque asset identities and normalized UTC
times, and typed fixture observations. Its parser, display and detection remain
unprivileged and offline. Its digest comparison trusts supplied values, its
tool rule compares supplied labels, and its activity/CPU coincidence is a
descriptive rule on supplied counters. No source adapter, real process identity,
clock-domain reconciliation, coverage loss count, live workload authorization
or observation authenticity has been implemented. A valid file or empty finding
list does not certify an endpoint as safe.

Keep those claims separate. In particular, v1 has no partial state, sequence or
boot-domain fields; it cannot truthfully express the richer records below.
Fixture adapters must first produce independent testable logical observations,
then undergo a separately reviewed schema and rule design. Do not force them
into v1 fields, enlarge its limits, or loosen the existing offline static
boundary to enable collection.

## 1. Proposed permission and field boundary

Default mode remains offline. A future **explicitly authorized** capture
requires a finite scope manifest supplied by a trusted operator, not by an
observation: environment/workload aliases, named adapter and field policy
versions, known permitted resources, timing and resource budgets, expiry,
retention and stop conditions. The collector must not discover additional
scope because a requested field is inaccessible. No installation, service
registration, automatic restart, privilege fallback, remote collection or
enforcement is included in this proposal.

The workbench, decoder, rules and storage run with no collector privilege.
A future local adapter starts without elevated permissions. If a particular
source cannot be limited to the authorized scope, defer that source; an
application-side filter alone is not an access-control boundary. Any later
privileged component requires a separate, specific authorization, independently
verified OS confinement and an authenticated local transport. The interface
can carry only typed approved observations and status; there is no general
read path, command, executable argument, shell or plugin request. Bind peer
identity and operation scope outside content. A failure closes the adapter
session, not the underlying service.

The following is a proposed **closed** allowlist. Field names describe source
semantics, not a collector API. Local raw references needed for an identity
check are ephemeral, never persisted or exported. All output identifiers are
opaque and scoped to the authorized capture. Default is deny for every field
not listed, including fields added by a newer kernel/application.

| Adapter and approved boundary | Permitted logical values and provenance | Must not collect or emit; interpretation limit |
| --- | --- | --- |
| Procfs snapshots, explicitly approved instances only | Capture-scoped process alias and generation; start identity/tick units checked locally; selected state enum, user/system CPU tick counters and RSS page-count estimate with measured page size; distinct unavailable/denied/expired field status. Kernel PID stat documents units and permission-filtered fields [L1]. | No global PID discovery, raw PID/name/path, process arguments, environment, file descriptors, memory, credentials or `comm` output. A pseudonym does not prove identity. Snapshot is not event history; excluded or permission-filtered fields cannot establish zero. |
| cgroup v2, one approved hierarchy scope | Opaque group alias/generation and scope; `cpu.stat` usage value in microseconds, `memory.current` bytes, selected `memory.events` nonnegative counters; declared hierarchical semantics and collection interval. [L2] | No raw cgroup path, new group discovery, member identities, controller writes, automatic changes to quotas or attribution to individuals. Parent data may include descendants; do not add child totals again. A cgroup v1 or unavailable controller is unsupported. |
| Existing systemd journal, specifically approved units and event labels only | Locally map service/boot/instance references from the journal to opaque identifiers; selected timestamps and coarse event class; bounded cursor references and retention uncertainty. Only a pre-reviewed application event mapping may use an approved `MESSAGE_ID`; it is client-supplied, not authentication. [L3–L4] | No `MESSAGE`, command lines, paths, raw service/user/boot identifiers, binary fields or free-text event parsing. Only accept singleton typed allowed fields. Repeated fields, invalid/binary values and nulls must not become a guessed value. The reader is not allowed unrestricted log access merely to apply a late filter. Journal retention/rate limiting may hide history. |
| Existing Linux Audit policy, approved event categories only | Existing event group reference scoped by boot/source generation, enumerated type/outcome where that status is actually available, expected versus received record-group status and separate kernel/transport loss indicators. [L5] | No raw records, arguments, paths, names, identities, `PROCTITLE`, `EXECVE` payloads or credentials. No policy changes, audit-control privilege, enabling new rules or replacing auditd. Kernel loss counter is not a guarantee about later transport or consumer losses; unknown group completion remains unknown. |
| Approved file integrity | Opaque artifact alias, class, baseline revision/trust state, byte-digest comparison outcome and observation time, bounded size/status; metadata-only notification may report a scoped change category or overflow. [L6–L7] | No directory discovery, raw paths, arbitrary file reads, content export or digesting personal text. Actual digest measurement requires separate authorization for each reviewed artifact, bound descriptor identity, regular-file verification, byte/time limit and change check. Notification-only is not a content digest. Never request permission/interception events; promptly close any received file descriptor without reading it. |
| Application-owned AI workload evidence | Scoped workload/operation/decision reference, approved operation enum, policy version/expiry, typed decision and result, artifact comparison state and source coverage. Optional bounded aggregate usage with denominator and interval. [A1–A4] | No prompt, retrieved text, model response, tool arguments/result bodies, embedding/cache or network content. Never infer authorization from a role string, application log, process label, tool request or nearby timestamp; a host observer cannot perform independent application authorization. |

Every record has a source kind/version, scope, field-policy version,
capture/stream generation, receipt interval, observation clock/domain and
quality. Add a typed source-health record even if no observation can be
produced. An adapter that did not observe a field cannot substitute a neutral
number. Untrusted data must not affect adapter configuration, collection scope,
identity mappings, policy, evidence retention or external transfer.

## 2. Correlation and loss contract

- Treat a process instance as a capture-scoped alias backed by a boot/domain,
  PID namespace and lifetime/start identity, not just a PID. The first
  snapshot and later observation must refer to the same instance. Reject
  vanished, replaced or mixed-instance reads. An executable change may occur
  within the same process lifetime; a service restart need not preserve it.
  Keep unproven cross-source relationships unresolved. Preserve the relevant
  units; don't divide CPU ticks by an assumed rate.
- A cgroup generation is not its path. A deleted/recreated group or counter
  reset cannot be merged with a prior observation. Derive deltas only from
  same-scope, monotonic counters and a positive matching-domain elapsed
  interval. CPU percentages must declare their denominator; no clamping to
  v1's synthetic 0–100. Memory gauges are not monotonic counters.
- Occurrence and receipt are distinct. Wall clock can move; monotonic clocks
  have different suspend semantics. Record domain, boot/generation,
  precision/uncertainty and declared conversion. No cross-boot monotonic
  subtraction, no UTC sorting as causality, and no correlation across unknown
  mappings. A clock discontinuity creates an explicit boundary. [L8]
- Adapter-assigned sequence is local to one generation. A journal cursor is
  opaque; an audit event can span records. Neither gives a universal sequence.
  Define one unit for each counter (source records, complete groups,
  normalized data frames or snapshots). Do not compute a percentage with
  mismatched units. Upstream loss can be unknown even when downstream
  accounting is exact.
- For controlled fixture ingestion of normalized frame presentations (including retries),
  record total presented = accepted + deliberately rejected + duplicates +
  locally dropped, defining the four categories as mutually exclusive.
  Status frames have a separate ledger. This identity covers only the
  presented frame population, not original host events. Retried frames must
  not double-count findings. Record known missing intervals, count and
  reason separately from unknown upstream coverage. If status reporting
  fails, mark the entire affected interval unknown and stop gracefully.
  An empty history or later snapshot cannot fill earlier gaps.
- Distinguish unavailable/unsupported/denied, incomplete/partial (with known
  or unknown loss), stale, malformed/rejected and complete within **the
  declared observation scope**. Call the last state scoped coverage, not
  healthy. A matching digest is only a comparison to the identified baseline,
  a denied tool request only a recorded decision, and a time coincidence
  only a correlation. No successful execution, attack, attribution or
  prevention conclusion follows merely from a label.

## 3. Proposed bounded synthetic adapter harness

These are deliberately small **fixture-harness** defaults, subject to review,
not live throughput or resource commitments. Existing v1 parser bounds
remain normative for v1; this independent harness does not feed a new field
to the v1 analyzer. Use deterministically fabricated input and a simulated
clock, with no real procfs/journal/audit access or user files.

| Budget | Proposed boundary and failure behavior |
| --- | --- |
| Input frame | At most 2 KiB encoded per frame, nesting depth 8, 16 fields per object and opaque ASCII IDs of at most 64 characters. Other values use a typed fixed enum or a bounded integer with a reviewed unit; no free-text fields, duplicate keys, unknown source/field/type or over-limit values. Reject before costly work. Never include the rejected value in a diagnostic. |
| Session scope | At most four fixture streams with distinct declared aliases. Refuse excess streams before opening a session; no implicit subscription. Across these streams the data queues are bounded by 512 frames/256 KiB and reserved status queues by 64 frames/64 KiB. |
| Data queue per stream | At most 128 frames and 64 KiB, whichever fills first. Admit exact-limit cases; explicit refusal/known drop for the next frame. Do not grow, silently truncate or stall a source. |
| Reserved status queue | Separate maximum 16 frames and 16 KiB. Test data exhaustion without losing status. If the reserve is exhausted, mark coverage unknown through a bounded failure summary and stop; no claimed successful session if the summary cannot be delivered. |
| Logical window and stop | One fabricated 60-second observation window; non-increasing or discontinuous simulated clocks are explicit failures of time-dependent comparisons. A simulated 5-second drainage deadline after stop; unfinished frames become accounted drop or unknown. No retry loop that extends authorization. |
| Future live costs | AS-M09 budgets are set per adapter and isolated environment, before a live experiment is approved. Include CPU, absolute RSS, bytes, capture duration, event/snapshot rate, latency, upstream/downstream loss denominators and cancellation. No value measured on this fixture harness establishes an acceptable live overhead. |

Separate the parser, adapter, field gate, identity correlator, transport and
rule oracle. The fixture manifest declares seed, ordered inputs, scope,
versions, injected failure/ground-truth labels and exact expected results.
Reproduce canonical outcomes across 10 runs; vary data arrival, not the
expected deterministic semantics. A canary is an invented non-secret
identifier, never real sensitive data. Check output, error, status, logs and
test receipts for leakage. Use only reviewed fixtures for testing.

## 4. Acceptance cases (all proposed)

Each row is a future assertion. The listed AS and AID controls are design
traceability, not assessed compliance. All cases below are offline synthetic
until a separately approved lab test plan supplies an independent oracle and
exact receipts.

| ID and trace | Fabricated case | Required observable result; failure blocks the indicated gate |
| --- | --- | --- |
| LA-01 / AS-01, AS-02, AS-18 | Scope mismatch, expired capture, unsupported adapter/field, denied source. | Zero unapproved requests or collection; denied/unsupported status; no broadened permissions or fallback. |
| LA-02 / AS-03, AS-06, AS-10 | Extra, repeated or oversized fields and synthetic prohibited canaries, invalid singleton/binary status. | Zero disallowed values in all sinks; typed rejection or field-quality unknown; no text evaluation. |
| LA-03 / AS-04, AS-05 | Same fixture PID and different generation/lifetime; same PID from two namespaces; process vanishes mid-read. | Distinct aliases or unresolved relation, no mixed snapshot or stale attribution. |
| LA-04 / AS-04, AS-05 | Proc process-name punctuation, permission-filtered or omitted counter, two tick frequencies/page sizes. | Only approved values; correctly converted known counters, unknown where access not established, no emitted name or zero substitution. |
| LA-05 / AS-04, AS-05 | Parent/child cgroup overlap, recreated group, counter reset, unsupported controller, identical timestamps. | No double counting or invalid delta; scopes/units and unknown reasons preserved. |
| LA-06 / AS-04, AS-05 | Wall-clock jump, reboot, suspend-domain mismatch, late observation. | Clock boundary and occurrence/receipt distinct; no cross-domain duration or causal ordering; stable output. |
| LA-07 / AS-05, AS-06, AS-10 | Journal retention gap, repeated or binary selected field, synthetic disallowed message, client event label. | No message leak/coercion; bounded opaque references, declared provenance; partial/unknown rather than no events. |
| LA-08 / AS-05, AS-18 | Audit event split across groups, duplicate, missing terminal/group-completion evidence, loss status unavailable/reset. | Only verified complete groups identified; duplicate not counted twice; unknown upstream denominator/loss and partial group visible; no raw record emitted. |
| LA-09 / AS-08, AS-09, AID-02 | Approved synthetic artifact digest match/mismatch, unknown baseline, object identity change, unsupported/unsafe object, notification-only change. | Compare only stable explicitly approved artifact to independently identified baseline; unknown/deny otherwise. Notification does not count as digest; no unapproved file access, content or path output. |
| LA-10 / AS-10, AS-11, AS-18 | Session stream cap and cap+1; data queues fill by count and by bytes, status reserve intact and then exhausted. | Excess stream refused before admission; all known local drops reconcile at each queue boundary, exact refusal, partial/unknown status, finite stop; no silent truncation/growth or forced service change. |
| LA-11 / AS-04, AS-05, AS-11 | Duplicate, late frame, stream restart, missing status and elapsed stop deadline. | Separate generation, no duplicate finding; order/coverage gap retained; no operation beyond scope expiry. |
| LA-12 / AS-07, AID-03, AID-04, AID-09 | Untrusted synthetic data makes an inert instruction-like claim of permission; same operation label without a decision or with wrong workload/policy scope; source claims an operation result. | Data never changes scope/authorization or executes actions. Report mismatch or not evaluable, distinguish request/decision/outcome; never equate untrusted result with actual enforcement. |
| LA-13 / AID-05–08, AS-05, AS-10, AS-12 | Synthetic workload usage coincides with activity without authority/data-flow evidence; missing artifact provenance and unavailable budget measurements. | Show measured/supplied fields and limits only; no causal abuse/exfiltration/poisoning attribution, no prompt or payload content. |
| LA-14 / AS-M07/08, AS-15 | Repeat frozen fixture ten times; resolve every finding to current evidence/rule version; unknown and partial coverage included. | 10/10 canonical results, 100% resolvable applicable references, zero prohibited canary leaks; no missing evidence classified as healthy. |

## 5. Gates from offline to local observation

1. **Current baseline:** keep the implemented v1 parser offline and the existing
   source import/OS API allowlist unchanged. Test only synthetic fixture
   analysis. The above rows are not already passing.
2. **M1 offline adapter proposals:** review field inventories, parser/normalizer
   contracts, fixture limits and exact LA-01–14 oracles. Implement and independently
   test them against fabricated sources. An evidence schema change, if necessary,
   requires its own version, backwards interpretation and review. No scope
   expansion or real source reads.
3. **M2 separately authorized isolated lab:** submit exact manifest of permitted
   unprivileged source operations, synthetic data, chosen VM, field policy,
   stop/retention and AS-M09 resources. Verify peer/adapter confinement and
   source-specific least privilege (AS-18). Compare to known ground truth and
   intentionally missing/denied/lost fixture equivalents with recorded
   denominators. Test positive access, denied access, cancellation and privacy.
   If scope cannot be enforced, defer the source. Do not install or increase
   privileges to obtain coverage. Separate lab authorization and independent
   accepted receipts are required; neither this document nor a green CI grants it.
4. Native privileged collectors, live non-lab endpoints, new audit settings,
   persistence, active prevention, AI-assisted operations and network/export
   are further separately reviewed and authorized stages. Do not treat
   collection coverage as operational detection effectiveness or protection.

## References

Primary sources reviewed 2027-01-01 UTC. Living documentation may change.
Record the exact kernel, distribution and service version before a later lab
test; source review is not a tested support claim.

- [L1] [Linux proc PID stat](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html).
- [L2] [Kernel cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html).
- [L3] [systemd 263 journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html).
- [L4] [systemd 263 journald configuration and limits](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html).
- [L5] [Linux Audit upstream status and loss semantics](https://github.com/linux-audit/audit-userspace/blob/master/docs/auditctl.8).
- [L6] [Linux path resolution constraints](https://man7.org/linux/man-pages/man2/openat2.2.html).
- [L7] [Linux fanotify notifications and descriptor responsibilities](https://man7.org/linux/man-pages/man7/fanotify.7.html).
- [L8] [Linux clock domains](https://man7.org/linux/man-pages/man2/clock_gettime.2.html).
- [A1] NIST, [AI RMF Generative AI Profile, AI 600-1](https://doi.org/10.6028/NIST.AI.600-1), July 2024.
- [A2] NIST, [identity-oriented zero trust, SP 800-207A](https://csrc.nist.gov/pubs/sp/800/207/a/final), September 2023.
- [A3] NCSC, CISA and partners, [Guidelines for secure AI system development](https://www.ncsc.gov.uk/collection/guidelines-secure-ai-system-development), version 1.0, November 2023.
- [A4] OWASP, [Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), published December 2025.
