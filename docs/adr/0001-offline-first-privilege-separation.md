# ADR 0001 — Offline first; separate the collector and the workbench

**Status:** Proposed
**Date:** 2027-01-01 UTC

## Decision

Build a provider-neutral architecture with a synthetic, offline decoder, validator, evidence store, deterministic detection engine and CLI first. Future live readers and native collectors are separate opt-in components. Current execution must not access real host data, install privileged software, run a privileged daemon, or provide an enforcement path.

Use typed, bounded local transport between separately authorized collector and unprivileged consumer. The UI/rule engine may request only declared approved observation types and cannot send arbitrary commands to a collector. A collector failure must not interrupt operating-system protections or cause privilege escalation.

## Alternatives

- Build around commercial antivirus/EDR: convenient for one product, vendor-dependent and insufficient for first-party evidence.
- Start with privileged native kernel-event collector: visibility potential, but highest assurance/permission burden before an evidence contract exists.
- Embed collector in GUI: simpler early code but wrong trust boundary and larger privileged attack surface.

## Consequences and checks

- Offline schema and synthetic tests can advance before choosing a native stack.
- Source availability and limits remain first-class; no real-host visibility or prevention claim from offline tests.
- Separate source permission review, transport authentication and resource budgets before live implementation.
- Acceptance: offline input cannot invoke shell/network/host-collector operations; reject executable evidence and malformed data. Future collector cannot execute arbitrary reader instructions. Missing source means unknown.

Primary references: [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html), [systemd confinement](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html), [perf security](https://docs.kernel.org/admin-guide/perf-security.html). Reviewed 2027-01-01 UTC.
