# Research charter and first 24 hours

## Objective
Design and begin a first-party Linux endpoint security and observability workbench. It should help an authorized analyst understand host and AI workload behavior, provide defensible evidence and make detection decisions understandable.

The initial release boundary is offline analysis with synthetic data. Future live collectors must be opt-in, tightly scoped, privilege-separated, bounded and independently reviewed. A future prevention engine is a distinct, later milestone.

## Parallel research
1. Architecture and Linux telemetry: documented kernel/user interfaces, process identity and event correlation; privilege, resource and failure boundaries.
2. AI defense: AI-assisted endpoint threats and threats to AI assets/workloads (model artifacts, dependency and update integrity, sensitive data flows, prompt/agent input and tool authorization). Identify defensive control objectives and benign synthetic evaluation scenarios.
3. Assurance: public secure-development guidance, adversarial input and supply-chain threat model, reproducible artifacts, integrity, auditability, privacy, and explicit accuracy/coverage metrics.
4. Offline MVP: typed evidence schema, bounded validated synthetic bundle, deterministic correlation and local report, tests for malformed, missing, partial and denied data. No live host collection or operational threat claims.

Each track records source citations, decisions, alternatives, confidence and unresolved issues. Refine after independent reviews. Publish only public-safe documents and synthetic artifacts. Stop the first 24-hour pass with a reviewed architecture, prioritized implementation backlog, exact repository status and verified tests, not a claim of complete production security.

## Origin
Inspired by the publicly announced Swiftfender diagnostic workbench, but an independent clean-room Linux design rather than a port or reuse of unavailable code: https://github.com/SwiftOnSecurity/Swiftfender.
