# ADR 0002 — Scoped process identity, clock domains and observable loss

**Status:** Proposed; future adapter contract
**Date:** 2027-01-01 UTC

## Decision

Evidence correlation uses capture-scoped process instances rather than numeric PID alone. Record identity/provenance appropriate to source (boot/session, namespace, lifetime/start-time units). A pidfd may establish a live instance in a later authorized adapter; it is not a portable or persistent identifier. Where a link cannot be proven, leave records unresolved. Planned offline v1 uses pseudonymous fixture asset IDs; this contract does not require new v1 fields.

Every stream declares generation and local order. Preserve occurrence/receipt time and clock domain/precision. Use bounded ordering windows and explicit loss/coverage records. Never fabricate gap history, equate UTC sorting with causality, or infer absence from a missing stream.

## Alternatives

- PID/name/path joins: simple, can relate unrelated processes.
- A single global timestamp: unreliable across discontinuities, source latency or reboot.
- Unlimited buffers/silent drops: either unbounded memory or misleading results.

## Tradeoffs and checks

- Identity and coverage metadata consumes space but supports precise, reviewable conclusions.
- Unresolved relationships are expected and must remain visible.
- Future synthetic tests: PID reuse, namespace collision, exec vs process identity, reboot, clock change, source restart, late/duplicate/missing records, permission-filtered [PT] zero, counter reset and mismatched unit conversion. Require known adapter sequence gaps to be marked and unavailable upstream loss to remain unknown.
- Minimize source cursors/raw identities before export; an opaque reference does not establish authenticity.

Primary references: [procfs](https://docs.kernel.org/filesystems/proc.html), [PID stat](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html), [pidfd](https://man7.org/linux/man-pages/man2/pidfd_open.2.html), [journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html), [BPF ring buffer](https://docs.kernel.org/bpf/ringbuf.html). Reviewed 2027-01-01 UTC.
