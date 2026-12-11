from __future__ import annotations

import json
from collections import OrderedDict
from typing import Any, Generic, TypeVar

from .errors import BudgetExceededError

T = TypeVar("T")


def json_byte_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8"))


class MemoryBudget:
    """Hard entry-count and serialized-byte cap for one registry structure."""

    def __init__(self, name: str, limit_bytes: int, max_entries: int | None = None) -> None:
        if limit_bytes <= 0:
            raise ValueError("limit_bytes must be positive")
        if max_entries is not None and max_entries <= 0:
            raise ValueError("max_entries must be positive")
        self.name = name
        self.limit_bytes = int(limit_bytes)
        self.max_entries = max_entries
        self.used_bytes = 0
        self.peak_bytes = 0
        self.entries = 0
        self.peak_entries = 0

    def reserve(self, size_bytes: int, entries: int = 1) -> None:
        size_bytes = max(0, int(size_bytes))
        if self.max_entries is not None and self.entries + entries > self.max_entries:
            raise BudgetExceededError(
                f"{self.name} entry limit exceeded",
                code="memory_entry_limit",
                details={
                    "name": self.name,
                    "entries": self.entries,
                    "requested": entries,
                    "max_entries": self.max_entries,
                },
            )
        if self.used_bytes + size_bytes > self.limit_bytes:
            raise BudgetExceededError(
                f"{self.name} byte limit exceeded",
                code="memory_byte_limit",
                details={
                    "name": self.name,
                    "used_bytes": self.used_bytes,
                    "requested_bytes": size_bytes,
                    "limit_bytes": self.limit_bytes,
                },
            )
        self.entries += entries
        self.used_bytes += size_bytes
        self.peak_entries = max(self.peak_entries, self.entries)
        self.peak_bytes = max(self.peak_bytes, self.used_bytes)

    def release(self, size_bytes: int, entries: int = 1) -> None:
        self.entries = max(0, self.entries - entries)
        self.used_bytes = max(0, self.used_bytes - max(0, int(size_bytes)))

    def snapshot(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "used_bytes": self.used_bytes,
            "peak_bytes": self.peak_bytes,
            "limit_bytes": self.limit_bytes,
            "entries": self.entries,
            "peak_entries": self.peak_entries,
            "max_entries": self.max_entries,
            "within_budget": self.used_bytes <= self.limit_bytes
            and (self.max_entries is None or self.entries <= self.max_entries),
        }


class BoundedLRUCache(Generic[T]):
    """LRU cache with both an entry cap and a byte cap; eviction is real."""

    def __init__(self, name: str, max_entries: int, max_bytes: int) -> None:
        if max_entries <= 0 or max_bytes <= 0:
            raise ValueError("cache limits must be positive")
        self.name = name
        self.max_entries = int(max_entries)
        self.max_bytes = int(max_bytes)
        self._items: OrderedDict[str, T] = OrderedDict()
        self._weights: dict[str, int] = {}
        self.used_bytes = 0
        self.peak_bytes = 0
        self.evictions = 0
        self.hits = 0
        self.misses = 0

    @staticmethod
    def weight(key: str, value: Any) -> int:
        value_size = getattr(value, "byte_size", None)
        if callable(value_size):
            payload_size = int(value_size())
        else:
            payload_size = json_byte_size(value)
        return len(key.encode("utf-8")) + payload_size

    def get(self, key: str) -> T | None:
        if key not in self._items:
            self.misses += 1
            return None
        self.hits += 1
        self._items.move_to_end(key)
        return self._items[key]

    def set(self, key: str, value: T) -> None:
        weight = self.weight(key, value)
        if weight > self.max_bytes:
            raise BudgetExceededError(
                f"{self.name} entry is larger than cache byte limit",
                details={"name": self.name, "weight_bytes": weight, "max_bytes": self.max_bytes},
            )
        if key in self._items:
            old_weight = self._weights[key]
            self.used_bytes = max(0, self.used_bytes - old_weight)
            self._items[key] = value
            self._items.move_to_end(key)
            self._weights[key] = weight
            self.used_bytes += weight
        else:
            self._items[key] = value
            self._weights[key] = weight
            self.used_bytes += weight
        while len(self._items) > self.max_entries or self.used_bytes > self.max_bytes:
            evicted_key, _ = self._items.popitem(last=False)
            self.used_bytes = max(0, self.used_bytes - self._weights.pop(evicted_key, 0))
            self.evictions += 1
        self.peak_bytes = max(self.peak_bytes, self.used_bytes)

    def pop(self, key: str) -> None:
        if key in self._items:
            self._items.pop(key)
            self.used_bytes = max(0, self.used_bytes - self._weights.pop(key, 0))

    def clear(self) -> None:
        self._items.clear()
        self._weights.clear()
        self.used_bytes = 0

    def __contains__(self, key: object) -> bool:
        return key in self._items

    def __len__(self) -> int:
        return len(self._items)

    def keys(self) -> list[str]:
        return list(self._items.keys())

    def stats(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "used_bytes": self.used_bytes,
            "peak_bytes": self.peak_bytes,
            "limit_bytes": self.max_bytes,
            "entries": len(self._items),
            "max_entries": self.max_entries,
            "evictions": self.evictions,
            "hits": self.hits,
            "misses": self.misses,
            "within_budget": self.used_bytes <= self.max_bytes and len(self._items) <= self.max_entries,
        }
