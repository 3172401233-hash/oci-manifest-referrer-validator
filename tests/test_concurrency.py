import unittest
from concurrent.futures import ThreadPoolExecutor

from tests.factories import REPOSITORY, TENANT, add_manifest, digest, make_registry
from oci_manifest_referrer_validator.gc import GarbageCollector
from oci_manifest_referrer_validator.models import AttachmentKind


class ConcurrencyTests(unittest.TestCase):
    def test_threaded_reads_and_attachments_keep_graph_consistent(self) -> None:
        registry = make_registry()
        base = add_manifest(registry, digest("concurrent-base"), size_bytes=4096)
        registry.put_tag(TENANT, REPOSITORY, "stable", base.digest)
        errors: list[BaseException] = []

        def read_worker(_index: int) -> None:
            try:
                for _ in range(40):
                    manifest = registry.read_manifest(base.digest)
                    self.assertEqual(manifest.digest, base.digest)
            except BaseException as exc:  # pragma: no cover - collected for assertion
                errors.append(exc)

        def write_worker(index: int) -> None:
            try:
                registry.attach_referrer(
                    digest=digest(f"concurrent-signature-{index}"),
                    tenant_id=TENANT,
                    repository=REPOSITORY,
                    artifact_type=AttachmentKind.SIGNATURE.value,
                    subject_digest=base.digest,
                )
            except BaseException as exc:  # pragma: no cover - collected for assertion
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=16) as executor:
            futures = [executor.submit(read_worker, index) for index in range(12)]
            futures.extend(executor.submit(write_worker, index) for index in range(8))
            for future in futures:
                future.result()

        self.assertEqual(errors, [])
        report = registry.verify_invariants()
        self.assertTrue(report.ok, msg=report.to_dict())

        gc_result = GarbageCollector(registry).run("concurrent-gc")
        self.assertEqual(gc_result.deleted, 0)
        self.assertEqual(gc_result.skipped_protected, 9)
        self.assertTrue(registry.verify_invariants().ok)


if __name__ == "__main__":
    unittest.main()
