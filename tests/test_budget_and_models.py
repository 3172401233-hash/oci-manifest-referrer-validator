import unittest

from oci_manifest_referrer_validator.budget import BoundedLRUCache, MemoryBudget
from oci_manifest_referrer_validator.errors import BudgetExceededError, DigestError
from oci_manifest_referrer_validator.models import Platform, digest_for_text, validate_digest


class ModelAndBudgetTests(unittest.TestCase):
    def test_digest_is_content_shaped_and_deterministic(self) -> None:
        first = digest_for_text("tenant", "repo", "manifest")
        second = digest_for_text("tenant", "repo", "manifest")
        self.assertEqual(first, second)
        self.assertTrue(first.startswith("sha256:"))
        self.assertEqual(len(first), len("sha256:") + 64)
        self.assertEqual(validate_digest(first), first)

    def test_invalid_digest_is_rejected(self) -> None:
        for bad in ["not-a-digest", "sha256:ABC", "sha256:" + "0" * 63, "md5:" + "a" * 32]:
            with self.subTest(bad=bad):
                with self.assertRaises(DigestError):
                    validate_digest(bad)

    def test_platform_variant_key(self) -> None:
        self.assertEqual(Platform.parse("linux/arm/v7").key, "linux/arm/v7")
        self.assertEqual(Platform.parse(Platform.parse("linux/amd64")).key, "linux/amd64")

    def test_memory_budget_enforces_entries_and_bytes(self) -> None:
        budget = MemoryBudget("test", limit_bytes=100, max_entries=2)
        budget.reserve(60)
        budget.reserve(40)
        self.assertEqual(budget.used_bytes, 100)
        with self.assertRaises(BudgetExceededError):
            budget.reserve(1)
        budget.release(40)
        budget.reserve(10)
        self.assertEqual(budget.entries, 2)
        with self.assertRaises(BudgetExceededError):
            budget.reserve(1, entries=1)
        self.assertTrue(budget.snapshot()["within_budget"])

    def test_lru_cache_evicts_by_entries(self) -> None:
        cache = BoundedLRUCache[str]("cache", max_entries=2, max_bytes=10_000)
        cache.set("a", "alpha")
        cache.set("b", "beta")
        cache.set("c", "gamma")
        self.assertIsNone(cache.get("a"))
        self.assertIsNotNone(cache.get("b"))
        self.assertEqual(len(cache), 2)
        self.assertGreaterEqual(cache.evictions, 1)

    def test_lru_cache_enforces_byte_limit(self) -> None:
        cache = BoundedLRUCache[str]("cache", max_entries=10, max_bytes=32)
        with self.assertRaises(BudgetExceededError):
            cache.set("huge", "x" * 100)
        cache.set("a", "x")
        cache.set("b", "y")
        self.assertLessEqual(cache.used_bytes, cache.max_bytes)
        self.assertTrue(cache.stats()["within_budget"])


if __name__ == "__main__":
    unittest.main()
