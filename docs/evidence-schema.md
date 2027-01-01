# Offline evidence schema v1

This document is normative for the initial **offline, unprivileged prototype**.
See [synthetic fixture](../fixtures/synthetic.json). The schema describes supplied
observations, not authenticated operating-system telemetry. Do not include
actual hostnames, paths, user identities, process arguments, messages, model
inputs/outputs, prompts, credentials, API responses, or executable content.
Use synthetic or explicitly approved, pseudonymized and minimized evidence only.

## Input and bounds

Use UTF-8 JSON, with exactly the documented keys and integer numbers only.
The analyzer rejects the entire bundle on schema or I/O failure, emits no
partial report, and gives a sanitized error (exit 1). Bad CLI arguments exit 2.
It rejects unknown fields, duplicate object keys (including equivalent escaped
names), non-integer/nonfinite numbers, malformed JSON and invalid Unicode in
identifiers. A digest is a canonical lowercase SHA-256 hex string.

| Resource | Limit |
|---|---:|
| Bytes read | 524,288 |
| JSON nesting depth | 8 |
| Fields per object | 16 |
| Assets | 1–128 |
| Telemetry rows | 0–512 |
| Events | 0–2,000 |
| ID length | 1–64 ASCII characters |
| UTC epoch seconds | 0–4,102,444,799 |

IDs match `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`. They are opaque pseudonyms,
not real identities. Uniqueness is per entity type; reports prefix references
with `asset:`, `telemetry:` and `event:`. Timestamps are integer UTC Unix seconds,
with a supplied analysis reference time, not the analyzer's clock.

The Linux CLI reads only one explicit regular `.json` file. It rejects parent
traversal, symlink path components, direct `/proc`, `/sys`, and `/dev` paths,
empty/oversized files, directories, pipes and devices. It traverses directories
with no-follow relative descriptors and obtains the final file's identity with
`O_PATH` before opening for reading. It reopens that exact regular file through
`/proc/self/fd` (the process's own descriptor, not endpoint telemetry).
A missing procfs interface fails closed. Size and identity metadata are compared
before and after reading to reject observed changes. This is not proof of
authenticity against a privileged adversary or arbitrary mounted filesystems.
No directory enumeration, process discovery or automatic collection occurs.

## Bundle

Required root object fields:

- `schema_version`: integer 1.
- `bundle_id`: ID.
- `analysis_at`: UTC epoch seconds.
- `assets`: array, at least one asset.
- `telemetry`: array.
- `events`: array.

### Assets

Required fields: `id`, `kind`. Supported asset types and expected synthetic
signals:

| kind | expected signals |
|---|---|
| `host` | activity, performance |
| `executable` | integrity |
| `dependency` | integrity |
| `model_artifact` | integrity |
| `ai_agent` | tool_request, activity, performance |

Optional fields: `approved_sha256` for integrity-bearing assets;
`allowed_actions` for ai_agent only. A missing baseline means unavailable, not
matching. The allowed-actions list is unique and contains only
`read_workspace`, `write_workspace`, `network_request`, `exec_local`,
`read_config`. Empty means no actions declared allowed. Omitted means policy
unknown. These are labels on supplied observations, not executable commands or
capabilities that this CLI can activate.

### Telemetry coverage

Required fields: `id`, `asset_id`, `signal`, `state`. Each asset/signal pair
may appear once, and must match the asset's expected synthetic signals above.
States: `available`, `missing`, `denied`, `unsupported`, `timeout`.
`observed_at` is required only with available and must be no later than
analysis_at. Other states must omit it. An absent asset/signal record appears
as `unreported` in a report. Available signals older than 3,600 seconds relative
to analysis_at become `stale` in reports. Unavailable, stale and unreported
are unknown, never healthy. Available with zero events is not a health assertion.

### Events

Required fields: `id`, `asset_id`, `telemetry_id`, `kind`, `observed_at`,
`payload`. Kind matches the linked asset's available telemetry signal.
The referenced asset and telemetry must exist and belong together. An event
timestamp must be no later than the linked telemetry's observation timestamp.
No event can reference unavailable telemetry. The payload is an object of
exactly one field:

| kind | payload field | bounds |
|---|---|---|
| integrity | observed_sha256 | lowercase 64-hex SHA-256 |
| tool_request | action | one of the action labels above |
| activity | count | integer 0–1,000,000 |
| performance | cpu_percent | integer 0–100 |

An activity count is a normalized synthetic observation supplied by the caller;
assume its counts are non-overlapping. CPU percent is a normalized sample, not
raw host CPU counters. The schema rejects duplicate activity or performance
samples for the same asset/signal/timestamp. Tool requests may share a timestamp
if their IDs are distinct; a request is not evidence of execution.

## Deterministic rule/report semantics

The JSON report includes schema/report versions, bundle ID, SHA-256 of exact
input bytes, analysis_at, coverage rows, findings, counts and limitations.
A report does not contain the original observed/approved digest values or the
input path. Input fingerprinting detects byte changes; it is not authentication.
Each finding includes nullable `observed_at`: the event timestamp for a supplied
observation, the telemetry timestamp for a stale signal, or the latest contributing
sample timestamp for a correlation. Unknowns without an observation use null.
Markdown displays the observation reference time for coverage and findings; an old
mismatch is not an assertion of current compromise.
Finding IDs are deterministic SHA-256 of canonical finding fields, sorted
evidence references and measurements. Findings are sorted by asset/rule/ID.
No current clock, randomness, inference API or external data affects results.

- **Unknown**: unreported/unavailable/stale telemetry, missing digest baseline,
  available integrity signal without observation, or missing tool policy.
- **Observation**: mismatch relative to a supplied approved digest, or supplied
  tool request outside declared action policy. Neither proves compromise,
  execution, enforcement or prevention. A match is not a safety finding.
- **Correlation**: sum supplied activity counts in a fixed 60-second UTC bucket
  (threshold 100), compare maximum supplied CPU sample in the same asset/bucket
  (threshold 80%). Both thresholds must be met. The window and measurements
  are reported, with all contributing evidence references. No causal inference,
  attacker attribution, statistical calibration or threat verdict.

The fixed thresholds are synthetic teaching rules, not validated operational
baselines. Reports from historical/stale evidence may still describe old
observations; check coverage and observation scope. Empty findings mean only that
no rule matched the supplied observations, not that the endpoint is healthy.

## Evidence-quality view v1

The separate `quality` command accepts the same validated schema v1 inputs
and does not modify, replace or add health conclusions to the analyzer's
report. It has an independent `quality_report_version: 1`; it includes the
exact input SHA-256, bundle ID, analysis reference time, evidence schema
version, illustrative freshness threshold and per-asset/signal rows.

Each expected signal has a row, in stable asset ID/signal order:

- `source_state` is the supplied telemetry state, `unreported` if absent,
  or `stale` when the source age exceeds 3,600 seconds. The source timestamp
  and age are null if not supplied.
- `observation_class` distinguishes `event_driven` tool requests from
  supplied `sample` observations (activity, performance, integrity). The
  classification does not assume a periodic collection schedule.
- `observation_state` is `not_supplied` if there are no linked events,
  `stale` if the latest event age exceeds 3,600 seconds or
  `within_threshold` otherwise. It is based on the latest observation,
  not the timestamp of the telemetry declaration. An available source can
  contain no observation or only stale observations. Neither source state
  nor event recency demonstrates complete collection.
- `latest_observed_at` is the greatest supplied event timestamp;
  `latest_age_seconds` is analysis_at minus that timestamp.
  `source_to_latest_gap_seconds` is the source timestamp minus the latest
  event timestamp. All three are null without a supplied event;
  zero remains a valid and distinct measured value.
- `observation_count` counts supplied events; `latest_timestamp_count`
  counts events tied at the latest timestamp. Evidence references include
  the asset and linked telemetry when present, plus exactly one
  representative event: the lexicographically smallest event ID at the
  latest timestamp. That representative is not the only event in a tie
  and does not imply ordering or causation.
- The same fixed threshold serves as a teaching measure, not a guarantee
  of freshness, expected collection cadence, completeness, loss, or
  evidence of operational safety. For an event-driven tool request,
  `not_supplied` does not establish that no request occurred.

The view has at most 384 rows and three evidence references per row,
regardless of how many events share a timestamp. It performs one bounded
pass through the supplied events. It does not copy event payloads, free text,
raw approved/observed digests, action labels, policies or input paths. The
report does contain supplied bundle, asset, telemetry and representative event
IDs, timestamps and the SHA-256 of the exact input bytes. IDs can encode real
identities if the caller fails to pseudonymize them. Pseudonymize before
supplying evidence and treat reports as potentially sensitive. The report is
deterministic for identical bytes; if event order changes, row semantics are
unchanged but the input fingerprint changes.
Output remains local stdout only; whole-bundle validation failures yield no
partial report.

## Use

```sh
python3 -B -m endpoint_workbench analyze --input fixtures/synthetic.json --format json
python3 -B -m endpoint_workbench analyze --input fixtures/synthetic.json --format markdown
python3 -B -m endpoint_workbench quality --input fixtures/synthetic.json --format json
python3 -B -m endpoint_workbench quality --input fixtures/synthetic.json --format markdown
```

Reports go to stdout only. No state file, credential store, network request,
privileged service or model inference exists. For an explicitly approved local
report outside the checkout, set `umask 077` and redirect stdout to a
user-controlled private file. Public repo/CI fixtures are synthetic only.
Do not put raw logs or sensitive data into the repository.

The CLI and source-boundary static checks use only the Python standard library.
Read-only CI uses pinned checkout/CodeQL actions and a checksum-pinned redacted
Gitleaks scan; these are supplementary gates, not evidence of real detection
accuracy, availability, assurance certification or prevention.


## Comparison explanation view v1

The optional `explain` command uses the same validated evidence v1 bundle and
fixed freshness threshold as `analyze` and `quality`. It introduces neither new
input fields nor new security findings. Existing analysis and quality report
contracts remain unchanged. The separate JSON report uses
`explanation_report_version: 1`, `evidence_schema_version: 1`, the exact-byte
input SHA-256 fingerprint, supplied bundle ID and time, and
`assessment: "offline_supplied_comparison_only"`.

There is at most one row per applicable asset (128 rows maximum):
`integrity` for executable, dependency or model artifact, and
`tool_request` for an AI-agent asset. Host activity and performance do not
have a corresponding reference comparison. A row includes the reference
state, mismatch rule ID, source state and supplied timestamp, observation
state and latest supplied timestamp, total event count, count per outcome,
representative events and typed evidence references.

| Field | Meaning |
| --- | --- |
| `reference_state` | `declared` if digest or allowed-actions list is present; `missing` otherwise. An empty policy is declared, not missing. |
| `comparison_state` | `reference_missing` takes precedence; otherwise `source_unavailable` if no observations and the source is unavailable/unreported, `no_observation_supplied` if no observations and source is available/stale, or `compared_supplied_observations` if observations exist. |
| `source_state`, `observation_state` | Independent availability/recency states consistent with the quality view; never a health verdict. |
| `outcome_counts.matching` | Supplied digest equals supplied approved digest, or supplied tool label belongs to supplied list. |
| `outcome_counts.mismatching` | Different supplied digest or outside-list tool label, corresponding to the current analyzer's two mismatch rules. |
| `outcome_counts.unevaluated` | Supplied observation with missing reference. It is not implicitly matching or mismatching. |
| `representative_events` | Latest supplied time per outcome and the lexicographically smallest event ID on a tie, or null when no outcome of that type exists. |

The three outcome counts sum to the row's observation count. A row with no
observations has zero counts, not an affirmative comparison or a claim that
no action occurred. A newer matching observation does not erase a historical
mismatch. A stale observation can be compared within its supplied time
context, but does not establish present integrity or authorization.

There are at most five typed evidence references per row: asset, source when
declared and at most one representative event per outcome. Counts cover all
supplied events; representative IDs are not an exhaustive review list. The
report intentionally omits raw digests, tool-action labels and reference
values. The evidence fingerprint is the digest of the input bytes, not a
digest of a model or a signature. IDs and timestamps remain supplied data:
use pseudonyms and treat output as potentially sensitive.

This is a deterministic explanation of equality/list membership and missing
inputs, not a trusted manifest or policy-decision verifier. It does not
establish action-time authorization, execution, enforcement, actual artifact
provenance, compromise or prevention. The synthetic tests compare outcome
counts with the existing analyzer, including declared-empty/missing policy,
stale evidence, newer match plus older mismatch, deterministic tie handling,
malformed input, no observation, omitted source, maximum row/event counts,
and absence of raw reference values.
