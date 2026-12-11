import unittest

from tests.factories import add_manifest, digest, make_registry
from oci_manifest_referrer_validator.errors import BudgetExceededError
from oci_manifest_referrer_validator.gc import GarbageCollector
from oci_manifest_referrer_validator.models import ValidatorConfig
from oci_manifest_referrer_validator.performance import evaluate_read_slo, run_real_read_benchmark
from oci_manifest_referrer_validator.scenario import run_acceptance


class PerformanceAndResourceTests(unittest.TestCase):
    def test_deterministic_slo_model_meets_requirements(self) -> None:
        report = evaluate_read_slo(ValidatorConfig(seed=20261212))
        self.assertTrue(report.throughput_pass)
        self.assertTrue(report.p99_pass)
        self.assertGreaterEqual(report.throughput_ratio, 0.80)
        self.assertLessEqual(report.p99_ratio, 1.15)

    def test_default_acceptance_memory_report_is_within_all_caps(self) -> None:
        report = run_acceptance(seed=20261212)
        memory = report.memory
        self.assertTrue(memory["within_budget"])
        self.assertLessEqual(memory["manifest"]["used_bytes"], memory["manifest"]["limit_bytes"])
        self.assertLessEqual(memory["referrer"]["used_bytes"], memory["referrer"]["limit_bytes"])
        self.assertLessEqual(memory["gc_queue"]["used_bytes"], memory["gc_queue"]["limit_bytes"])
        self.assertLessEqual(memory["index_cache"]["used_bytes"], memory["index_cache"]["limit_bytes"])

    def test_manifest_byte_budget_is_hard_enforced(self) -> None:
        registry = make_registry(manifest_budget_bytes=16, manifest_max_entries=100)
        with self.assertRaises(BudgetExceededError):
            add_manifest(registry, digest("budget-too-large"))

    def test_gc_queue_entry_cap_is_hard_enforced(self) -> None:
        registry = make_registry(gc_queue_max_items=2, gc_queue_budget_bytes=1_000_000)
        digests = [digest(f"queue-candidate-{index}") for index in range(3)]
        for candidate in digests:
            add_manifest(registry, candidate)
        with self.assertRaises(BudgetExceededError):
            GarbageCollector(registry).run("queue-cap", digests)

    def test_real_in_process_read_benchmark_has_no_failures(self) -> None:
        registry = make_registry()
        manifest = add_manifest(registry, digest("benchmark-read"))
        registry.put_tag("tenant-test", "repo-test", "stable", manifest.digest)
        result = run_real_read_benchmark(registry, requests=200, workers=4)
        self.assertEqual(result["failures"], 0)
        self.assertGreater(result["throughput_rps"], 1_000)
        self.assertLess(result["p99_ms"], 200)


if __name__ == "__main__":
    unittest.main()
