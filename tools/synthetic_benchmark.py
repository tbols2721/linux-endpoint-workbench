"""Bounded local benchmark of synthetic JSON parse/analyze, not live telemetry."""
import hashlib
import json
import resource
import signal
import sys
import time
import tracemalloc

from endpoint_workbench.__main__ import SafeParser
from endpoint_workbench.analysis import analyze
from endpoint_workbench.evidence import EvidenceError, parse
from endpoint_workbench.synthetic import (
    MAX_GROUPS, MAX_SEED, MAX_WINDOWS, SyntheticError, add_parameters, bounded, encode, generate, integer, verify_report,
)

MAX_ITERATIONS = 8
MAX_WARMUPS = 2
MAX_SECONDS = 30
MAX_ADDRESS_SPACE = 256 * 1024 * 1024


def deadline(_signum, _frame):
    raise TimeoutError("Synthetic benchmark time bound reached.")


def benchmark(seed=17, groups=1, windows=3, iterations=3, warmups=1):
    """Compute timings and allocation peaks over one generated fixture."""
    bounded("iterations", iterations, 1, MAX_ITERATIONS)
    bounded("warmups", warmups, 0, MAX_WARMUPS)
    data, truth = generate(seed, groups, windows)
    samples, peaks = [], []
    report_digest = None
    for index in range(warmups + iterations):
        # Measure parse + analyze only; generator and expectation check are
        # separate, tracked allocations are not process RSS or kernel memory.
        tracemalloc.start()
        try:
            start = time.perf_counter_ns()
            result = analyze(*parse(data))
            duration = time.perf_counter_ns() - start
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        verify_report(result, truth)
        current = hashlib.sha256(encode(result)).hexdigest()
        if report_digest is not None and current != report_digest:
            raise SyntheticError("Synthetic report was not deterministic.")
        report_digest = current
        if index >= warmups:
            samples.append(duration)
            peaks.append(peak)
        del result
    ordered = sorted(samples)
    middle = len(ordered) // 2
    median = ordered[middle] if len(ordered) % 2 else (ordered[middle-1] + ordered[middle]) // 2
    return {"kind": "synthetic-offline-analysis-benchmark-v1",
            "fixture_parameters": truth["fixture_parameters"], "fixture_counts": truth["fixture_counts"],
            "input_sha256": truth["input_sha256"], "report_sha256": report_digest,
            "expected_summary": truth["summary"], "ground_truth_verified": True,
            "warmups": warmups, "iterations": iterations,
            "parse_analyze_latency_ns": {"samples": samples, "min": min(samples),
                                         "median": median, "max": max(samples)},
            "peak_traced_python_allocation_bytes": {"samples": peaks, "max": max(peaks)},
            "limits": {"wall_seconds": MAX_SECONDS, "address_space_bytes": MAX_ADDRESS_SPACE,
                       "max_iterations": MAX_ITERATIONS, "max_warmups": MAX_WARMUPS},
            "limitations": ["Only inert generated evidence; no live collection or attack execution.",
                            "Latency includes Python tracing overhead; not a throughput SLA.",
                            "Traced Python allocations are not process RSS or host memory.",
                            "Ground-truth agreement checks rule semantics, not operational detection accuracy."]}


def main(argv=None):
    parser = SafeParser(description="Bounded synthetic offline analyzer benchmark (no inputs from host).")
    add_parameters(parser)
    parser.add_argument("--iterations", type=integer, default=3)
    parser.add_argument("--warmups", type=integer, default=1)
    try:
        args = parser.parse_args(argv)
        bounded("iterations", args.iterations, 1, MAX_ITERATIONS)
        bounded("warmups", args.warmups, 0, MAX_WARMUPS)
        bounded("seed", args.seed, 0, MAX_SEED)
        bounded("groups", args.groups, 1, MAX_GROUPS)
        bounded("windows", args.windows, 1, MAX_WINDOWS)
    except SyntheticError:
        print("Synthetic benchmark arguments rejected. Use --help.", file=sys.stderr)
        return 2
    try:
        # Process-local resource ceilings; never raise an inherited limit.
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        cap = MAX_ADDRESS_SPACE if soft == resource.RLIM_INFINITY else min(soft, MAX_ADDRESS_SPACE)
        resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
        signal.signal(signal.SIGALRM, deadline)
        signal.setitimer(signal.ITIMER_REAL, MAX_SECONDS)
        try:
            result = benchmark(args.seed, args.groups, args.windows, args.iterations, args.warmups)
            print(json.dumps(result, sort_keys=True, indent=2))
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    except (EvidenceError, SyntheticError, TimeoutError, MemoryError, OSError, ValueError, KeyError, TypeError):
        print("Synthetic benchmark failed or exceeded a resource limit; no result established.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
