# Agent instructions

## Scope
Build an independent Linux defensive security workbench for authorized systems. Treat high-assurance government-style engineering as a design bar, not an affiliation, accreditation, or classified requirement. Focus on defensive observability, analysis, detection, and AI workload integrity.

- Work first on offline, synthetic fixtures and a versioned, bounded evidence schema. Never collect real endpoint information, scan a host, run malware, alter OS/security settings, install privileged software, or contact arbitrary endpoints without separately approved scope.
- No exploit operationalization, evasion, disabling protections, credential extraction, hostile code, or surveillance of nonconsenting people. Do not include sensitive logs, keys, machine IDs, hostnames or personal data in this public repo.
- Keep provider-independent, first-party logic and documented Linux interfaces. Separate future privileged collection into a narrow capability-limited design; do not add a privileged daemon to the first offline prototype.
- Design explicit trust boundaries, data minimization, restrictive local storage, bounded parsing, fail-closed validation, and evidence-backed findings. Missing or denied data is unknown, never a clean bill of health.
- Research only public, credible, primary sources. Cite versions and dates. Do not claim government certification, classification, FIPS validation, successful prevention, or production readiness unless independently demonstrated.
- For AI defense, distinguish host attacks assisted by AI from attacks on AI assets, model supply chains, retrieval, inference, agents and tools. Use benign synthetic cases and defensive control/test descriptions, not operational attack recipes.

## Work and verification
Use small isolated branches and pull requests, keep main clean, use pinned Actions, read-only CI where practical, dependency and secret checks, strict full-source static analysis when appropriate, and independent review. Never fabricate passing CI; report exact checks and untested paths. Prefer minimal reproducible dependencies and explicit tests. Protect default branch and release tags. Do not use live accounts or external inference for tests unless separately authorized.
