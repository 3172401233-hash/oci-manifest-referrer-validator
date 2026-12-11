import unittest

from tests.factories import REPOSITORY, TENANT, add_manifest, add_multiarch_index, digest, make_registry
from oci_manifest_referrer_validator.errors import (
    CyclicReferenceError,
    ManifestTombstoned,
    PlatformBindingError,
    StaleIndexError,
    TenantIsolationError,
)
from oci_manifest_referrer_validator.gc import GarbageCollector
from oci_manifest_referrer_validator.models import AttachmentKind, ManifestKind, ReferrerRelation, RelationStatus


class ReferrerSafetyTests(unittest.TestCase):
    def test_referrer_makes_subject_gc_protected(self) -> None:
        registry = make_registry()
        subject = digest("protected-subject")
        referrer = digest("signature")
        add_manifest(registry, subject)
        registry.attach_referrer(
            digest=referrer,
            tenant_id=TENANT,
            repository=REPOSITORY,
            artifact_type=AttachmentKind.SIGNATURE.value,
            subject_digest=subject,
        )
        result = GarbageCollector(registry).run("gc-protected", [subject])
        self.assertEqual(result.deleted, 0)
        self.assertEqual(result.skipped_protected, 1)
        self.assertTrue(registry.catalog.exists(subject))
        self.assertTrue(registry.verify_invariants().ok)

    def test_unreferenced_manifest_is_deleted_and_tombstoned(self) -> None:
        registry = make_registry()
        orphan = digest("orphan")
        add_manifest(registry, orphan)
        result = GarbageCollector(registry).run("gc-orphan", [orphan])
        self.assertEqual(result.deleted, 1)
        self.assertTrue(registry.catalog.is_tombstoned(orphan))
        with self.assertRaises(ManifestTombstoned):
            add_manifest(registry, orphan)

    def test_tag_move_preserves_historical_digest_identity(self) -> None:
        registry = make_registry()
        old_digest = digest("tag-old")
        new_digest = digest("tag-new")
        add_manifest(registry, old_digest)
        add_manifest(registry, new_digest)
        registry.put_tag(TENANT, REPOSITORY, "latest", old_digest)
        registry.put_tag(TENANT, REPOSITORY, "latest", new_digest, reason="move-latest")
        tag = registry.tags.get(TENANT, REPOSITORY, "latest")
        history = [entry for entry in registry.tags.history_list() if entry.tag == "latest"]
        self.assertEqual(tag.target_digest, new_digest)
        self.assertEqual(history[-1].from_digest, old_digest)
        self.assertEqual(history[-1].to_digest, new_digest)
        self.assertEqual(registry.read_manifest(old_digest).digest, old_digest)

    def test_platform_attachment_resolves_current_index_child(self) -> None:
        registry = make_registry()
        old_amd = digest("old-amd")
        new_amd = digest("new-amd")
        old_index = digest("old-index")
        new_index = digest("new-index")
        add_multiarch_index(registry, old_index, [("linux/amd64", old_amd)])
        add_multiarch_index(registry, new_index, [("linux/amd64", new_amd)])
        registry.put_tag(TENANT, REPOSITORY, "latest", old_index)
        registry.put_tag(TENANT, REPOSITORY, "latest", new_index)
        _, relation = registry.attach_platform_referrer(
            digest=digest("current-amd-signature"),
            tenant_id=TENANT,
            repository=REPOSITORY,
            tag="latest",
            platform="linux/amd64",
            artifact_type=AttachmentKind.SIGNATURE.value,
        )
        self.assertEqual(relation.subject_digest, new_amd)
        self.assertEqual(relation.routing_index_digest, new_index)
        self.assertEqual(relation.routing_platform, "linux/amd64")
        self.assertTrue(registry.verify_invariants().ok)

    def test_platform_attachment_rejects_missing_platform(self) -> None:
        registry = make_registry()
        arm = digest("arm-only")
        index = digest("arm-index")
        add_multiarch_index(registry, index, [("linux/arm64", arm)])
        registry.put_tag(TENANT, REPOSITORY, "latest", index)
        with self.assertRaises(PlatformBindingError):
            registry.attach_platform_referrer(
                digest=digest("wrong-amd"),
                tenant_id=TENANT,
                repository=REPOSITORY,
                tag="latest",
                platform="linux/amd64",
                artifact_type=AttachmentKind.SIGNATURE.value,
            )

    def test_platform_misbinding_is_reported(self) -> None:
        registry = make_registry()
        actual_child = digest("actual-current-amd")
        wrong_subject = digest("old-amd")
        index = digest("current-index")
        add_multiarch_index(registry, index, [("linux/amd64", actual_child)])
        add_manifest(registry, wrong_subject)
        wrong_referrer = digest("misbound")
        add_manifest(
            registry,
            wrong_referrer,
            kind=ManifestKind.ARTIFACT,
            subject_digest=wrong_subject,
            artifact_type=AttachmentKind.SIGNATURE.value,
        )
        registry.referrers.put(
            ReferrerRelation(
                referrer_digest=wrong_referrer,
                subject_digest=wrong_subject,
                tenant_id=TENANT,
                repository=REPOSITORY,
                artifact_type=AttachmentKind.SIGNATURE.value,
                revision=1,
                routing_index_digest=index,
                routing_platform="linux/amd64",
            )
        )
        report = registry.verify_invariants()
        self.assertIn("platform_binding_mismatch", report.codes())

    def test_cross_tenant_relation_is_reported(self) -> None:
        registry = make_registry()
        subject = digest("acme-subject")
        cross_referrer = digest("globex-referrer")
        add_manifest(registry, subject, tenant_id="tenant-acme", repository="app")
        add_manifest(
            registry,
            cross_referrer,
            tenant_id="tenant-globex",
            repository="secret",
            kind=ManifestKind.ARTIFACT,
            subject_digest=subject,
            artifact_type=AttachmentKind.ATTESTATION.value,
        )
        registry.referrers.put(
            ReferrerRelation(
                referrer_digest=cross_referrer,
                subject_digest=subject,
                tenant_id="tenant-globex",
                repository="secret",
                artifact_type=AttachmentKind.ATTESTATION.value,
                revision=1,
            )
        )
        self.assertIn("cross_tenant", registry.verify_invariants().codes())

    def test_cyclic_relation_chain_is_reported(self) -> None:
        registry = make_registry()
        cycle_a = digest("cycle-a")
        cycle_b = digest("cycle-b")
        add_manifest(registry, cycle_a, kind=ManifestKind.ARTIFACT, subject_digest=cycle_b)
        add_manifest(registry, cycle_b, kind=ManifestKind.ARTIFACT, subject_digest=cycle_a)
        for referrer, subject in [(cycle_a, cycle_b), (cycle_b, cycle_a)]:
            registry.referrers.put(
                ReferrerRelation(
                    referrer_digest=referrer,
                    subject_digest=subject,
                    tenant_id=TENANT,
                    repository=REPOSITORY,
                    artifact_type=AttachmentKind.GENERIC.value,
                    revision=1,
                )
            )
        report = registry.verify_invariants()
        self.assertIn("cyclic_relation", report.codes())

    def test_safe_attachment_write_rejects_cycle_before_mutation(self) -> None:
        registry = make_registry()
        cycle_a = digest("safe-cycle-a")
        cycle_b = digest("safe-cycle-b")
        add_manifest(registry, cycle_a, kind=ManifestKind.ARTIFACT, subject_digest=cycle_b)
        add_manifest(registry, cycle_b, kind=ManifestKind.ARTIFACT, subject_digest=cycle_a)
        registry.referrers.put(
            ReferrerRelation(
                referrer_digest=cycle_a,
                subject_digest=cycle_b,
                tenant_id=TENANT,
                repository=REPOSITORY,
                artifact_type=AttachmentKind.GENERIC.value,
                revision=1,
            )
        )
        with self.assertRaises(CyclicReferenceError):
            registry.attach_referrer(
                digest=cycle_b,
                tenant_id=TENANT,
                repository=REPOSITORY,
                artifact_type=AttachmentKind.GENERIC.value,
                subject_digest=cycle_a,
            )
        self.assertIsNone(registry.referrers.find(cycle_b))

    def test_cross_repository_attachment_is_rejected_at_write_time(self) -> None:
        registry = make_registry()
        subject = digest("subject-in-app")
        add_manifest(registry, subject, repository="app")
        with self.assertRaises(TenantIsolationError):
            registry.attach_referrer(
                digest=digest("cross-repo-att"),
                tenant_id=TENANT,
                repository="other-repo",
                artifact_type=AttachmentKind.SBOM.value,
                subject_digest=subject,
            )

    def test_tombstoned_relation_blocks_stale_index_replay(self) -> None:
        registry = make_registry()
        subject = digest("revoked-subject")
        referrer = digest("revoked-referrer")
        add_manifest(registry, subject)
        registry.attach_referrer(
            digest=referrer,
            tenant_id=TENANT,
            repository=REPOSITORY,
            artifact_type=AttachmentKind.SBOM.value,
            subject_digest=subject,
        )
        registry.remove_attachment(referrer, reason="revoke")
        stale = ReferrerRelation(
            referrer_digest=referrer,
            subject_digest=subject,
            tenant_id=TENANT,
            repository=REPOSITORY,
            artifact_type=AttachmentKind.SBOM.value,
            revision=1,
        )
        with self.assertRaises(StaleIndexError):
            registry.referrers.put(stale)

    def test_referrer_index_cache_is_bounded(self) -> None:
        registry = make_registry(index_cache_max_subjects=2, index_cache_budget_bytes=10_000_000)
        for index in range(3):
            subject = digest(f"cache-subject-{index}")
            referrer = digest(f"cache-referrer-{index}")
            add_manifest(registry, subject)
            registry.attach_referrer(
                digest=referrer,
                tenant_id=TENANT,
                repository=REPOSITORY,
                artifact_type=AttachmentKind.SIGNATURE.value,
                subject_digest=subject,
            )
        registry.rebuild_indexes()
        self.assertLessEqual(len(registry.referrers.cache), 2)
        self.assertGreaterEqual(registry.referrers.cache.evictions, 1)
        self.assertTrue(registry.referrers.cache.stats()["within_budget"])


if __name__ == "__main__":
    unittest.main()
