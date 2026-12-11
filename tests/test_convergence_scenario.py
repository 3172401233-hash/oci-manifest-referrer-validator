import json
import unittest

from oci_manifest_referrer_validator.reconcile import ConvergenceCoordinator
from oci_manifest_referrer_validator.scenario import build_incident, run_acceptance


class ConvergenceScenarioTests(unittest.TestCase):
    def test_default_acceptance_report_passes_all_gates(self) -> None:
        report = run_acceptance(seed=20261212)
        failed = [name for name, passed in report.checks.items() if not passed]
        self.assertEqual(failed, [], msg=report.render_text())
        self.assertTrue(report.success)
        self.assertTrue(report.slo.pass_)
        self.assertTrue(report.memory["within_budget"])
        self.assertLessEqual(report.convergence.wall_ms, 3_000)
        self.assertLessEqual(report.convergence.modeled_ms, 3_000)

    def test_acceptance_is_reproducible_for_another_seed(self) -> None:
        first = run_acceptance(seed=4242)
        second = run_acceptance(seed=4242)
        self.assertTrue(first.success)
        self.assertTrue(second.success)
        self.assertEqual(first.slo.to_dict()["p99_ratio"], second.slo.to_dict()["p99_ratio"])
        self.assertEqual(first.counts["orphans_deleted"], second.counts["orphans_deleted"])

    def test_incident_starts_with_all_required_fault_classes(self) -> None:
        world = build_incident(seed=7)
        codes = world.before_report.codes()
        self.assertIn("dangling_subject", codes)
        self.assertIn("platform_binding_mismatch", codes)
        self.assertIn("cross_tenant", codes)
        self.assertIn("cyclic_relation", codes)
        self.assertGreaterEqual(len(world.conflicts_before), 1)

    def test_convergence_repairs_specific_incident_objects(self) -> None:
        world = build_incident(seed=20261212)
        coordinator = ConvergenceCoordinator(world.registry, world.clock)
        result = coordinator.converge(
            replicas=[world.snapshot],
            restore_sources={world.ids["victim_subject"]: (world.victim_manifest, "replica-stale-01")},
        )
        self.assertTrue(result.success, msg=result.after.to_dict())
        self.assertIn(world.ids["victim_subject"], result.restored_digests)
        self.assertIn(world.ids["misbound_signature"], result.quarantined_referrers)
        self.assertIn(world.ids["cross_tenant_attestation"], result.quarantined_referrers)
        self.assertIn(world.ids["cycle_a"], result.quarantined_referrers)
        self.assertIn(world.ids["cycle_b"], result.quarantined_referrers)
        self.assertTrue(world.registry.catalog.exists(world.ids["victim_subject"]))
        self.assertTrue(world.registry.verify_invariants().ok)
        self.assertFalse(world.registry.catalog.exists(world.ids["retired_sbom"]))

    def test_convergence_is_idempotent_on_same_world(self) -> None:
        world = build_incident(seed=99)
        coordinator = ConvergenceCoordinator(world.registry, world.clock)
        sources = {world.ids["victim_subject"]: (world.victim_manifest, "replica-stale-01")}
        first = coordinator.converge(replicas=[world.snapshot], restore_sources=sources)
        self.assertTrue(first.success, msg=first.after.to_dict())
        second = coordinator.converge(replicas=[world.snapshot], restore_sources=sources)
        self.assertTrue(second.success, msg=second.after.to_dict())
        self.assertTrue(world.registry.verify_invariants().ok)

    def test_report_is_json_serializable(self) -> None:
        report = run_acceptance(seed=123)
        payload = report.to_dict()
        encoded = json.dumps(payload, ensure_ascii=False)
        self.assertIn("checks", encoded)
        self.assertTrue(json.loads(encoded)["success"])


if __name__ == "__main__":
    unittest.main()
