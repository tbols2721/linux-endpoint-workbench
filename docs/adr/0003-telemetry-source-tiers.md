# ADR 0003 — Source tiers and explicit coverage instead of a universal sensor

**Status:** Proposed; no live collection
**Date:** 2027-01-01 UTC

## Decision

Model procfs/cgroup snapshots, systemd and Linux Audit records, file notifications and future optional eBPF events as adapters with distinct provenance, cost and coverage. Validate semantics first with fixtures. Where separately approved live reading is justified, prefer nonprivileged documented read-only sources before proposing a native privileged collector. Use notification-only file evidence; eBPF and perf are optional and require separate capability, privacy, compatibility and overload review.

Do not require an antivirus, change audit configuration, control execution, grant broad privileges or automatically fall back to unrestricted collection. Maintain a feature matrix by kernel, architecture, distro, namespace and permission scope. A missing feature is an unavailable observation.

## Alternatives

- Mandatory eBPF sensor: may capture short-lived events well but adds privilege and does not cover all workload/semantic evidence alone.
- Journal/audit alone: useful context where enabled, but policy, retention and losses limit coverage.
- Snapshot-only: portable and lower-cost but cannot reconstruct past events.

## Tradeoffs and checks

- Maintain source-specific provenance and bounds; convert only reviewed fields to normalized evidence.
- Source success means read succeeded, not full coverage. Preserve source health, interval, scope and loss/uncertainty.
- Use fixture capability/permission tests on x86-64 and ARM64. Cover repeated/binary journal arrays and null values as unavailable rather than guessing; omit [PT] zeros of uncertain procfs provenance; future fanotify tests verify all received descriptors are closed without content reads and overflow is explicit. Future live testing separately authorized in disposable VMs, records support/overhead per source and stops under sustained pressure. No raw log, memory, packet, prompt or artifact contents in the proposed initial mode.

Primary references: [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html), [journald limits](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html), [Linux Audit](https://github.com/linux-audit/audit-userspace), [fanotify](https://man7.org/linux/man-pages/man7/fanotify.7.html), [libbpf CO-RE](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html), [perf security](https://docs.kernel.org/admin-guide/perf-security.html). Reviewed 2027-01-01 UTC.
