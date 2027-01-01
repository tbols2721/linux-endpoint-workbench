# First-party endpoint telemetry architecture

**Status:** Proposed design; offline synthetic work is the only approved initial implementation phase. This is not a deployed security product, prevention system, or government-accredited platform.

**Scope:** Authorized Linux systems, initially x86-64 and ARM64. Independent telemetry, evidence, detection and investigation; no requirement for antivirus, commercial EDR, cloud APIs or a particular vendor. This document sets architectural contracts. The versioned evidence schema and its validation tests are normative for the offline prototype. Process-instance identity, clock-domain metadata, native collection and stream-loss reporting below are prospective requirements for later reviewed adapters, not claims about current v1 fields.

## 1. Design objectives

1. **Evidence before conclusions.** Separate observed facts, inferred findings, sensor health and coverage. Every finding cites its observations and rule version, identifies assumptions and confidence, and states what could not be observed.
2. **Local, authorized scope.** Offline synthetic inputs by default. A future live mode must have separate approval, explicit host/workload scope, time and resource budgets, and stop conditions. No real endpoint collection is part of the initial design.
3. **Least privilege.** The parser, detection engine, storage and workbench do not require elevated privileges. A future native collector is a separate component, not a privileged user interface.
4. **Trust boundaries are visible.** A valid record can still be incomplete or false. Missing sources, loss, permission denial and clock discontinuity remain visible.
5. **Evidence integrity and privacy.** Keep structured, minimized observations local. Exclude sensitive payloads, arbitrary commands, executable evidence, third-party telemetry requirements and automatic transmission.
6. **No enforcement in the first release.** Observability and detection are separate from prevention. Do not block operations, alter firewall, audit or security policy, or remediate a finding automatically.

## 2. Components and trust boundaries

    [synthetic bundle / separately authorized local sources]
                           |
               Untrusted observation boundary
                           v
          [bounded decoder + source status + provenance]
                           |
                 [validation + minimization]
                           v
               [local evidence store / journal]
                           |
               [deterministic detection engine]
                           |
                [findings + evidence references]
                           |
             [CLI / investigation workbench / export]

    Future, separately approved only:
    [kernel / existing OS services]
            | narrowly scoped read-only observations
    [native collector (minimum capabilities)]
            | typed, size-limited local IPC; no arbitrary requests
    [unprivileged validation pipeline above]

| Component | Responsibility | Must not do |
| --- | --- | --- |
| Source adapter | Describe source, scope, data quality and loss; convert allowed observations | Interpret untrusted evidence as a command or alter a source policy |
| Decoder/normalizer | Validate schema, bounds, identity and clock semantics; select approved fields | Load plugins from bundles; silently coerce malformed data |
| Evidence store | Retain validated observations in bounded local storage with provenance and integrity checks | Store uncontrolled raw logs or require network access |
| Detection engine | Apply versioned deterministic rules with coverage requirements and evidence links | Treat missing sources as clean; perform remediation |
| Workbench | Present timeline, coverage, findings, process relationships and resource measurements | Acquire privileges, read arbitrary host files or upload evidence |
| Future collector | Deliver approved observations and report availability, sampling and drops | Execute analyst-supplied commands, accept external programs or change endpoint controls |

The collector and OS supply **claims**, not unquestionable truth. Journal metadata populated by the local service has different provenance from an application-written message; neither proves the claim is accurate on a compromised host. Imported bundles remain untrusted even if they assert kernel provenance. Validation proves structure and internal consistency, not observation authenticity. Local administrator or kernel compromise is outside the first prototype's trust guarantee.

## 3. Source strategy and coverage

Build a provider-neutral observation interface. Adapters should share semantics, not force every Linux machine to expose the same data. Use documented nonmutating interfaces only in a separately approved future live phase. If a feature is missing or denied, report that state rather than changing an OS setting.

| Source (future approved use) | Useful evidence | Cost, limits and trust |
| --- | --- | --- |
| Linux procfs | Process snapshots, visible process identity, CPU counters, RSS estimates and I/O counters where allowed | Snapshot only, not complete event history. Process identity can change between reads. Visibility depends on namespace and permissions. Do not read arbitrary command lines, memory, environments, file contents or credentials. |
| cgroup v2 | Workload grouping and aggregate CPU, memory, I/O and pressure counters | Scope differs by controller and hierarchy; descendants can be included. Membership can change. Do not add parent and child totals, infer individual attribution, or write controller settings. |
| systemd/journal | Existing service state, bounded local events, boot and timestamp provenance | Not present everywhere; journal access, retention and rate limits determine completeness. Select allowed units and needed structured fields. Application messages are untrusted. Absence does not prove no event. |
| Linux Audit | Existing audit records and subsystem status/loss where existing approved policy provides them | Policy-dependent visibility. Events may span multiple records. Overflow, missing fields, rotation or unavailable status require a gap indicator. No new host-wide audit policy or replacement of auditd. |
| File notifications (fanotify; narrower inotify alternative) | Scoped change metadata for explicitly approved artifact locations | Kernel/filesystem support varies; queue overflow and coalescing limit history. Metadata does not prove content integrity. Notification-only if approved; no permission events, content capture or broad inventory. |
| eBPF, later native adapter | Selected structured kernel events and low-overhead aggregation in a separately reviewed design | Higher privilege and assurance cost. Kernel config, attach-point availability, BTF and security policy affect support. Ring-buffer reservation failure must be counted. No arbitrary BPF programs, payload capture, enforcement or broader-privilege fallback. |
| perf events, later optional | Scoped aggregate performance measurements | Can expose sensitive process context and needs separate approval. Counter availability differs by architecture. No instruction/register/memory sampling in the initial design. |

References: [procfs][proc], [cgroup v2][cgroup], [journal fields][journal-fields], [journal limits][journald], [Linux Audit upstream][audit], [audit status and loss][audit-status], [fanotify][fanotify], [inotify][inotify], [BPF ring buffer][ringbuf], [CO-RE][core], [perf security][perf].

See [ADR 0001](adr/0001-offline-first-privilege-separation.md), [ADR 0002](adr/0002-process-identity-time-and-loss.md) and [ADR 0003](adr/0003-telemetry-source-tiers.md).

A staged first-party design is preferable to mandatory live eBPF. Existing sources provide bounded evidence at lower privilege but cannot reconstruct all events. A later native adapter may improve coverage of short-lived changes; supported event types must be independently tested. See the [proposed local adapter acceptance specification](adapter-acceptance.md) for source field allowlists, bounded fixture oracles and the opt-in lab gate. Kernel tracepoints and BTF relocation do not guarantee the same hook semantics, fields or features on every kernel.

### Source-specific normalization and resource safety

- **Procfs access and numeric values.** The kernel returns zero for fields marked [PT] in proc PID stat when its ptrace access check denies them. The adapter must explicitly omit sensitive/unneeded fields and must not interpret a [PT] zero as a measured zero. When an approved field cannot be verified, return unavailable/unknown with field-level provenance. Distinguish actual counter zero, inaccessible field, missing process and unsupported counter. Do not broaden access to resolve ambiguity.
- **Journal field values.** Journal JSON permits repeated native fields, represented as arrays. Binary/non-UTF-8 values are represented as arrays of unsigned bytes; oversized fields can appear as null. A future adapter validates only approved singleton typed fields, preserving field-quality/partial status for arrays, null or invalid values; never pick the first/last item, decode binary as text, or treat missing values as valid defaults. Reject duplicate JSON object keys as malformed input, independently of valid repeated journal fields encoded as arrays. Avoid unrestricted oversized field output. See [journal JSON representation][journalctl].
- **File notifications.** Any future fanotify adapter uses notification-only capability; never request permission events or access-decision modes. The kernel can supply file descriptors with a notification. Close each received descriptor promptly on every handling/error path without reading, passing to analytics, or reopening the object. If identity-only events are available, do not open the paths to reconstruct contents. Track overflow and close the notification-group handle on stop. An event is evidence of a notification, not verified file contents.

### Coverage is a first-class record

For each future expanded source/window, capture requested and observed scope, source version, availability, sampling policy, interval, and loss or why loss could not be measured. Useful outcomes include available, partial, missing, unsupported, denied, timed out, invalid and unknown (the exact encoding is defined by the schema). A successful read is not synonymous with complete coverage.

Source loss, policy mismatch, stale evidence, broken sequence, unknown namespace and unavailable clocks must reach the analyst. A rule may require particular streams and a coverage window. When required observations are absent, report insufficient evidence or a limited finding, not a definitive negative. Offline v1 is designed to represent per-asset telemetry availability and explicit unknowns; broader source health remains a later contract.

## 4. Identity and time (future source adapter contract)

A numeric Linux PID is transient within a PID namespace, not a durable identity. A future local observation adapter should use a capture-scoped process instance based on observed boot scope, PID namespace, PID/TGID and lifetime/start time. Procfs process start time is in clock ticks after boot. Record conversions using the actual platform frequency rather than an architecture assumption.

- Separate process instance from executable instance, thread, parent/child relationship, service and cgroup membership. Exec can change executable identity while preserving PID. A service can restart with a new process.
- A pidfd, where available, helps hold a live process reference; it is not a persistent cross-host identity. Check start identity around later scoped procfs reads and reject mixed or expired snapshots. Never correlate solely on PID, name or pathname.
- If two sources cannot establish the same boot/namespace/process instance, maintain an unresolved relationship. Do not guess.
- Record occurrence time (declared clock and unit), receipt time and uncertainty. Use a monotonic clock within a declared boot/session for durations; UTC is for display and qualified correlation. Wall clock can jump. A reboot or generation change starts a new clock/sequence domain. Do not sort across boots by unqualified monotonic value.
- Do not persist raw boot IDs, hostnames, hardware identifiers or external account IDs by default. Use random opaque capture IDs and a scoped local mapping where necessary. Cross-session re-identification requires a separate policy decision.

For performance comparisons, use explicit units and scope: proc CPU ticks converted with the recorded frequency; RSS page counts converted with actual page size if this source is used (still estimates); cgroup CPU usage in microseconds, memory in bytes, I/O counters in bytes per device where provided. Derive deltas only for the same process/cgroup instance with nondecreasing counters over a measured positive elapsed interval. CPU utilization expressed as percent of one logical CPU can exceed 100% for multithreaded/cgroup workloads. Do not mix one-CPU normalization with percent of machine capacity; label the denominator. Pressure is a stall measurement rather than individual attribution. Missing access or unsupported counters remain null/unknown, never zero-filled.

Linux details: [proc PID stat][pid-stat], [procfs][proc], [pidfd][pidfd], [journal metadata and addressing][journal-fields]. Planned offline v1 uses pseudonymous fixture asset IDs and normalized UTC observations; it does not infer real process identity.

## 5. Ordering, loss and backpressure (future source adapter contract)

Sources do not share one reliable global order. Within a collector stream/generation, assign a monotonic ingestion sequence and record source order if present. A journal cursor is opaque, not a global numeric sequence. Linux Audit multi-record events need scoped grouping. Fanotify and audit have loss indicators. Ring-buffer order depends on topology and reservation/commit behavior, not an absolute cross-source chronology.

- Each generation declares start/end, coverage and counters when available. Use bounded queues/reorder windows. Retried or duplicate observations must not inflate findings.
- Enforce admission limits before expensive parsing or correlation. Reject over-limit input under the documented transaction boundary. Never silently truncate and claim completeness.
- At queue pressure, count rejected/dropped records, preserve gap intervals and reason, and mark coverage partial. A sequence gap proves a gap in that stream, not which events occurred. Unknown upstream loss remains unknown.
- Detection must not block a source indefinitely. A future authorized live source may stop under sustained pressure; it must not change kernel audit settings, disable protections or increase scope/buffers automatically. Reserve bounded status capacity for source health/loss; if that path fails, mark the interval uncertain.
- A recovery snapshot may describe present state but cannot reconstruct lost history. Mark boundaries after restart, clock discontinuity, invalid evidence or unavailable status.

## 6. Evidence, privacy and findings

The offline parser consumes versioned bounded typed data. Observations are data, not executable instructions. Source records should encode provenance, pseudonymous scope and identity references, typed time and minimally necessary category/value. Coverage and findings remain distinct. Exact v1 field names, parser bounds and supported signals belong to the evidence-schema track.

Default reports and public fixtures use only synthetic identifiers, necessary typed counters and sanitized timestamps. Exclude raw command arguments, environment, raw journal text, usernames, tenant IDs, network addresses, credentials, personal paths, prompts, file contents, network payloads and process memory. For AI workloads, normalize minimum approved artifact integrity, dependency, workload and tool-policy evidence. No prompt, response or model content by default.

A future local evidence store may use SQLite or bounded append-only segments behind a storage interface. Set restrictive permissions before persistence, prevent path escapes/links, keep raw input out of default errors/logs, verify exported artifact digests, and specify retention and deletion. A digest can detect accidental modification but alone proves neither who produced an observation nor that a compromised host did not falsify it. Authenticated export/signing is a separate review; no chain-of-custody or immutable-evidence claim until tested end to end.

The detection engine emits reproducible findings with rule ID/version, observed values, evidence references, time/scope, severity and coverage limits. Distinguish synthetic cases, imported claims and separately authorized local observations. Offline comparisons and resource/activity coincidence show correlation, not causation. No finding executes tools, alters policy or triggers enforcement.

## 7. Prospective privilege separation and portability

No privileged process is part of the offline implementation. In a future authorized phase:

- Start with an unprivileged reader and workbench. A collector uses only documented nonmutating operations, without arbitrary shell, environment-controlled executable paths or general file access. Restrict binary and policy provenance. Authenticate expected local IPC peers and validate message type, size and rate; do not expose general execute/read requests.
- If a capability is needed, justify it per adapter/kernel. Linux documents distinct audit-read, BPF and performance capabilities, but these can expose sensitive data; privileges and policy vary. Do not grant broad administration, audit control, tracing of arbitrary processes or privilege escalation as fallback. Denied/unsupported is expected. See [capabilities][caps] and [perf security][perf].
- A deployed service needs separate security review of identity, capability bounds, privilege-drop behavior, filesystem access, syscall restrictions and IPC. systemd sandbox controls require verification on the specific system; configuration alone is not proof of confinement. See [systemd.exec][systemd-exec].
- Build and test offline tools for x86-64 and ARM64 with fixed-width typed values, endianness-independent schema and no dependence on native struct layout. Test tick conversions, page size and counter availability in fixtures. Native eBPF objects would require target-specific feature/build validation. CO-RE does not guarantee support.
- Plan Debian/Ubuntu plus an enterprise Linux family. Non-systemd, cgroup v1, unavailable BTF/tracepoints, lockdown or inaccessible procfs are explicit limitations. Never change kernel config, packages, ownership or access controls to make a capture work.

## 8. Acceptance gates and budgets

These are design targets, not measured guarantees. The normative schema determines exact byte, record, nesting and field limits; never enlarge them based on an untrusted bundle. Bytes means octets; KiB and MiB mean 1,024 and 1,048,576 bytes. Report absolute process peak resident set size (RSS), not incremental allocation. Times are wall-clock seconds measured with a monotonic elapsed clock; record the environment, architecture and workload. The assurance track owns benchmark protocol and acceptance targets (AS-M04/05); this document adopts those rather than introducing a conflicting threshold.

| Concern | Proposed acceptance gate |
| --- | --- |
| Offline parser | Before full decode enforce schema byte/depth/token/row limits. Tests at exact limit and +1, malformed values, duplicate keys, invalid types/encodings, nonfinite values and unsafe input file types. No archive extraction or source execution. |
| Event correctness | Future process fixtures: same PID/different lifetime, namespace collision, reboot and late records must not merge distinct instances. Repeated analyses give deterministic findings and stable evidence links. |
| Loss | Future stream fixtures: inject known gaps and duplicate rows, require explicit partial/unknown coverage and no duplicate finding. Upstream unavailable counters stay unknown. |
| Privacy | Forbidden synthetic data must not appear in normal report, export or errors outside the approved surface. Preserve references and typed diagnostic codes, not payload. |
| Local storage | Future quota and interrupted-write fixtures: existing valid evidence remains readable; no extra file created by untrusted input; no network transfer. |
| Performance | Follow assurance AS-M04/05: proposed 20 measured repetitions (separate warm-up and cold runs) on declared reference Linux x86-64 CPU; input up to 10,000 small records and 10 MiB or stricter schema limits, nearest-rank p95 elapsed wall time at most 5 s, absolute peak RSS at most 256 MiB, output at most 10 MiB and bounded over-cap rejection. Record durations, RSS, architecture/runtime, actual enforced schema caps and results; do not claim these targets are measured. Future live VM budgets are separately set and reviewed under AS-M09: calibrated load, exact loss denominator, CPU/RSS/disk and latency/stop measurements. |
| Portability | Same synthetic report semantics on x86-64 and ARM64. Missing/denied/unsupported fixture sources remain structured unknown. Any later real hardware or VM claim requires tests on that system. |

## 9. Phased roadmap

| Milestone | Deliverable | Exit gate |
| --- | --- | --- |
| M0 (offline baseline) | Versioned evidence schema, synthetic bundles, bounded parser, deterministic findings and CLI report | Independent review and synthetic acceptance tests; no live sources. |
| M1 | Benign fixture adapters for process identity, service/timing, audit-like and workload metadata | Document source semantics; verify loss/identity/coverage behavior. |
| M2 (separate approval) | First minimal unprivileged local reader in isolated authorized VM; explicit capture scope, no automatic start, finite stop conditions | Review data inventory, resources, permissions, privacy and source provenance. Record exact platform and unknowns. |
| M3 (separate approval) | Optional native notification/event collector and privilege-separated local transport | Threat and capability review, synthetic overload/loss, isolated VM integration and confinement checks, support matrix; no enforcement. |
| M4 | Investigation workbench and local workload correlation, evidence comparison/export | CLI and GUI share schema/findings. Preserve privacy and coverage; independent usability and regression review. |

Later mitigation proposals require separate decisions. No mandatory AV vendor, blanket exclusions, automated enforcement, surveillance of nonconsenting people, or promise of attack prevention.

## Sources

Official Linux kernel documentation, upstream tooling and systemd manuals reviewed on **2027-01-01 UTC**. Linux man-pages describe the user-space API; distribution changes and runtime feature checks remain necessary. For baseline comparison, consult the [Linux 6.12 procfs documentation](https://docs.kernel.org/6.12/filesystems/proc.html), [Linux 6.1 cgroup v2 documentation](https://docs.kernel.org/6.1/admin-guide/cgroup-v2.html) and [systemd 257 journal fields](https://www.freedesktop.org/software/systemd/man/257/systemd.journal-fields.html). These are documentation references, not tested support claims.

[proc]: https://docs.kernel.org/filesystems/proc.html
[pid-stat]: https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html
[pidfd]: https://man7.org/linux/man-pages/man2/pidfd_open.2.html
[cgroup]: https://docs.kernel.org/admin-guide/cgroup-v2.html
[journal-fields]: https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html
[journalctl]: https://www.freedesktop.org/software/systemd/man/latest/journalctl.html
[journald]: https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html
[audit]: https://github.com/linux-audit/audit-userspace
[audit-status]: https://github.com/linux-audit/audit-userspace/blob/master/docs/auditctl.8
[fanotify]: https://man7.org/linux/man-pages/man7/fanotify.7.html
[inotify]: https://man7.org/linux/man-pages/man7/inotify.7.html
[ringbuf]: https://docs.kernel.org/bpf/ringbuf.html
[core]: https://docs.kernel.org/bpf/libbpf/libbpf_overview.html
[perf]: https://docs.kernel.org/admin-guide/perf-security.html
[caps]: https://man7.org/linux/man-pages/man7/capabilities.7.html
[systemd-exec]: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
