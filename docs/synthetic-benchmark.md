# Synthetic evidence and bounded analyzer benchmark

This is an offline correctness and performance harness for the supplied-evidence
analyzer. All generated strings are inert labels, pseudonyms, synthetic digests,
counts and reference timestamps. It does not collect telemetry, scan a host,
run tools or agents, emulate attacks, enforce policy, or establish detection
effectiveness on real systems. Missing evidence is unknown.

## Reproduce

Run from the repository root on Linux with Python 3.11 or newer. The generator
writes JSON only to stdout. No generated artifact needs to be saved; if you
want a fixture, use a private temporary directory. Do not place real logs or
endpoint records here.

```sh
umask 077
scratch=$(mktemp -d)
python3 -B -m endpoint_workbench.synthetic --seed 17 --groups 8 --windows 30 > "$scratch/synthetic.json"
python3 -B -m endpoint_workbench.synthetic --seed 17 --groups 8 --windows 30 --format truth > "$scratch/truth.json"
python3 -B -m endpoint_workbench analyze --input "$scratch/synthetic.json" --format json > "$scratch/report.json"
python3 -B -m tools.synthetic_benchmark --seed 17 --groups 8 --windows 30 --iterations 3 --warmups 1
# Remove only your generated temporary files when done.
rm -f "$scratch/synthetic.json" "$scratch/truth.json" "$scratch/report.json"
rmdir "$scratch"
```

The default generator emits the valid [v1 evidence schema](evidence-schema.md).
The `--format truth` output is a separate verification artifact, not a valid
evidence input. Use the same parameters for both commands. The fixture digest
covers exact compact UTF-8 JSON bytes, including a trailing newline. It is an
identity check, not proof of authenticated telemetry.

## Scenario grid and bounds

Each group contains 16 explicitly chosen asset recipes, repeated independently.
Seed is an unsigned 32-bit integer that deterministically varies synthetic
digests, reference times and input row order; the scenario coverage is fixed.
No clock or random host state enters the fixtures or expected results.

| Case (suffix) | Supplied state | Expected rule semantics |
|---|---|---|
| c00 | Matching digest | No rule match; not a health assertion |
| c01 | Different digest | Historical mismatch observation |
| c02 | Digest without approved baseline | Unknown baseline |
| c03 | Available integrity without observation | Unknown integrity observation |
| c04 | Stale source, old mismatch | Stale and historical mismatch, separate findings |
| c05 | Missing activity, denied performance | Both unknown |
| c06 | Unsupported activity, timeout performance | Both unknown |
| c07 | Unreported activity, available empty performance | Unknown unreported signal |
| c08 | Tool request, no declared policy | Unknown policy, no execution inference |
| c09 | One allowed and one outside-policy action label | One outside-policy observation |
| c10 | Counts 60+40, CPU 79/80 within one bucket | One correlation, exact aggregate and contributing refs per window |
| c11 | Count 99 / CPU 80 or count 100 / CPU 79 | No correlation |
| c12 | Count 100 and CPU 80 in adjacent buckets | No correlation |
| c13 | Stale tool request, no declared policy | Unknown stale source and unknown policy |
| c14 | Available empty sources, one at exact freshness boundary | No finding, not evidence of health |
| c15 | Denied integrity with approved baseline | Unknown source |

The c07 gap models an absent supplied signal, not measured event loss or an
assertion that an event occurred. Actual sequence gaps/drop counters require a
future versioned telemetry adapter. The c08/c09/c13 action labels are inert and
are never executed. The thresholds are already defined by v1; their use here
is a regression oracle, not an empirically calibrated policy.

Groups: 1–8; windows per relevant recipe: 1–30; seed: 0–4294967295.
The largest fixture has 128 assets, 224 telemetry rows and 1,984 events
(under v1's 2,000-event and 524,288-byte ceilings). Every generated input is
checked against row and byte limits; the actual analyzer still validates its
strict schema. There are no user-provided data paths in either generator or
benchmark.

The expected result is specified as recipes construct the evidence, not by
calling the analyzer. Verification compares exact report metadata, input hash,
coverage and counts, category summary, finding rules, asset/signal, complete
sorted evidence references, observation time, measurements and finding order.
Canonical JSON byte comparisons distinguish booleans, integers and floats;
nonfinite JSON numbers and unexpected report/finding fields reject. It
recalculates each report's finding ID over its canonical fields and checks
its scope. Prose is not an independent text-comparison oracle, and
ground-truth agreement only establishes these synthetic rule semantics. Each
run checks the complete report digest for determinism across warmup and
measured iterations.

## Benchmark interpretation

The benchmark generates its fixture in memory, then measures `parse` +
`analyze` (not fixture generation, ground-truth comparison, file I/O or
formatting) with `perf_counter_ns` and Python allocation tracing enabled.
Report fields contain fixture parameters, exact input and report digests,
ground-truth verdict, expected finding summary, minimum/median/maximum and
individual latency samples, and peak traced Python allocation bytes.
Traced allocations are not process RSS, allocator-resident RAM or kernel
memory. Timing includes tracing overhead and depends on hardware/runtime
and concurrent workloads.

The CLI process enforces a 30-second wall timer and 256 MiB address-space
ceiling (or stricter inherited soft limit); 1–8 measured iterations and
0–2 warmups. It does not raise inherited limits, change system settings, or
launch external programs. Failure emits a sanitized error, not a partial
successful result. The timer is a process-local exception, not a claim of
hard real-time scheduling. Bounded schema size and iteration limits remain
in effect.

### Recorded example: synthetic stress fixture

One local x86_64 Linux run, Python 3.13.5, seed 17, 8 groups, 30 windows,
one warmup and three measured samples:

- 370,930 fixture bytes; 128 assets, 224 telemetry records, 1,984 events.
- Ground truth matched: 96 unknown, 24 observation, 240 correlation findings.
- Input SHA-256:
  `abd62cd9c0ef593f2e578219d80bc3ea23cc15d9b75ab0f6ef2477e94938cb65`
- Report SHA-256:
  `de381ed8d235ab7a2357753d332fb65ef710fd93b7c99534a78a747e8e98f92e`
- Parse/analyze samples 64.308, 64.109, 66.214 ms; median 64.308 ms.
- Maximum traced Python allocations: 2,254,580 bytes.

These are measured only over generated evidence on that run, not assurance
against real attacks, a sensor throughput estimate, an operational latency
guarantee, or endpoint protection efficacy. Re-run for another environment.
