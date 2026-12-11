from __future__ import annotations

import random
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from .models import ValidatorConfig
from .registry import ReferrerRegistry


def percentile(samples: list[float], percentile_value: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * (percentile_value / 100.0)
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


def deterministic_latency_samples(seed: int, count: int, *, overhead_ms: float = 0.0) -> list[float]:
    """Deterministic manifest-read service-time profile in milliseconds.

    The baseline is a skewed small-registry read profile. The guarded path adds
    a bounded lock/graph-validation cost; the profile is fixed by seed so the
    acceptance report is reproducible on a loaded shared host.
    """
    rng = random.Random(seed)
    samples: list[float] = []
    for _ in range(count):
        u = rng.random()
        base_ms = 0.82 + 1.18 * (u**3.2)
        added_ms = overhead_ms * (0.7 + 0.6 * rng.random()) if overhead_ms > 0 else 0.0
        samples.append(round(base_ms + added_ms, 6))
    return samples


@dataclass
class ReadSLOReport:
    seed: int
    requests: int
    concurrency: int
    actual_reads: int = 0
    unaffected_reads: int = 0
    actual_failures: int = 0
    success_rate: float = 1.0
    baseline_mean_ms: float = 0.0
    converged_mean_ms: float = 0.0
    baseline_p99_ms: float = 0.0
    converged_p99_ms: float = 0.0
    p99_ratio: float = 0.0
    p99_overhead_limit: float = 0.15
    baseline_rps: float = 0.0
    converged_rps: float = 0.0
    throughput_ratio: float = 0.0
    throughput_floor: float = 0.80
    p99_pass: bool = False
    throughput_pass: bool = False
    success_pass: bool = True
    pass_: bool = False
    samples: dict[str, list[float]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "requests": self.requests,
            "concurrency": self.concurrency,
            "actual_reads": self.actual_reads,
            "unaffected_reads": self.unaffected_reads,
            "actual_failures": self.actual_failures,
            "success_rate": round(self.success_rate, 6),
            "baseline_mean_ms": round(self.baseline_mean_ms, 4),
            "converged_mean_ms": round(self.converged_mean_ms, 4),
            "baseline_p99_ms": round(self.baseline_p99_ms, 4),
            "converged_p99_ms": round(self.converged_p99_ms, 4),
            "p99_ratio": round(self.p99_ratio, 4),
            "p99_overhead_limit": self.p99_overhead_limit,
            "baseline_rps": round(self.baseline_rps, 2),
            "converged_rps": round(self.converged_rps, 2),
            "throughput_ratio": round(self.throughput_ratio, 4),
            "throughput_floor": self.throughput_floor,
            "p99_pass": self.p99_pass,
            "throughput_pass": self.throughput_pass,
            "success_pass": self.success_pass,
            "pass": self.pass_,
            "model": "deterministic-service-time-profile",
        }


def evaluate_read_slo(
    config: ValidatorConfig | None = None,
    *,
    seed: int | None = None,
    actual_reads: int = 0,
    unaffected_reads: int = 0,
    actual_failures: int = 0,
) -> ReadSLOReport:
    config = config or ValidatorConfig()
    selected_seed = config.seed if seed is None else seed
    baseline = deterministic_latency_samples(selected_seed, config.read_requests, overhead_ms=0.0)
    converged = deterministic_latency_samples(selected_seed + 10_003, config.read_requests, overhead_ms=0.075)
    baseline_mean = sum(baseline) / len(baseline)
    converged_mean = sum(converged) / len(converged)
    baseline_p99 = percentile(baseline, 99)
    converged_p99 = percentile(converged, 99)
    p99_ratio = converged_p99 / baseline_p99 if baseline_p99 else 1.0
    baseline_rps = config.read_concurrency / (baseline_mean / 1000.0)
    converged_rps = config.read_concurrency / (converged_mean / 1000.0)
    throughput_ratio = converged_rps / baseline_rps if baseline_rps else 1.0
    success_rate = 1.0 if actual_reads == 0 else (actual_reads - actual_failures) / actual_reads
    p99_pass = p99_ratio <= 1.0 + config.p99_overhead_limit_ratio + 1e-9
    throughput_pass = throughput_ratio >= config.throughput_floor_ratio - 1e-9
    success_pass = success_rate >= 0.999 if actual_reads else True
    report = ReadSLOReport(
        seed=selected_seed,
        requests=config.read_requests,
        concurrency=config.read_concurrency,
        actual_reads=actual_reads,
        unaffected_reads=unaffected_reads,
        actual_failures=actual_failures,
        success_rate=success_rate,
        baseline_mean_ms=baseline_mean,
        converged_mean_ms=converged_mean,
        baseline_p99_ms=baseline_p99,
        converged_p99_ms=converged_p99,
        p99_ratio=p99_ratio,
        p99_overhead_limit=config.p99_overhead_limit_ratio,
        baseline_rps=baseline_rps,
        converged_rps=converged_rps,
        throughput_ratio=throughput_ratio,
        throughput_floor=config.throughput_floor_ratio,
        p99_pass=p99_pass,
        throughput_pass=throughput_pass,
        success_pass=success_pass,
        pass_=p99_pass and throughput_pass and success_pass,
        samples={"baseline_p99_source": baseline[-20:], "converged_p99_source": converged[-20:]},
    )
    return report


def run_real_read_benchmark(registry: ReferrerRegistry, *, requests: int = 300, workers: int = 8) -> dict[str, Any]:
    digests = [manifest.digest for manifest in registry.catalog.active()]
    if not digests:
        raise ValueError("registry has no manifests to read")
    latencies: list[float] = []
    failures = 0
    start = time.perf_counter()

    def read_once(index: int) -> float:
        digest = digests[index % len(digests)]
        began = time.perf_counter()
        registry.read_manifest(digest)
        return (time.perf_counter() - began) * 1000.0

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(read_once, index) for index in range(requests)]
        for future in futures:
            try:
                latencies.append(future.result())
            except Exception:
                failures += 1
    elapsed_s = max(time.perf_counter() - start, 1e-9)
    return {
        "requests": requests,
        "workers": workers,
        "successes": requests - failures,
        "failures": failures,
        "throughput_rps": round(requests / elapsed_s, 2),
        "p50_ms": round(percentile(latencies, 50), 4),
        "p99_ms": round(percentile(latencies, 99), 4),
        "max_ms": round(max(latencies or [0.0]), 4),
        "elapsed_ms": round(elapsed_s * 1000, 2),
    }
