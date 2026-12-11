from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from .budget import BoundedLRUCache, MemoryBudget
from .clock import Clock
from .errors import ManifestNotFound, ManifestTombstoned, RelationNotFound, StaleIndexError
from .models import (
    GCItem,
    GCRunRecord,
    IndexEntry,
    Manifest,
    ReferrerIndexView,
    ReferrerRelation,
    RelationStatus,
    Tag,
    TagHistoryEntry,
    ValidatorConfig,
    validate_digest,
)


class ManifestCatalog:
    """Active content-addressed manifests plus terminal deletion tombstones."""

    def __init__(self, budget: MemoryBudget, clock: Clock) -> None:
        self.budget = budget
        self.clock = clock
        self._manifests: dict[str, Manifest] = {}
        self._tombstones: dict[str, dict[str, Any]] = {}
        self.deletion_audit: deque[dict[str, Any]] = deque(maxlen=256)
        self.restore_audit: deque[dict[str, Any]] = deque(maxlen=256)

    def add(self, manifest: Manifest) -> Manifest:
        validate_digest(manifest.digest)
        existing = self._manifests.get(manifest.digest)
        if existing is not None:
            if existing.to_dict() == manifest.to_dict():
                return existing
            raise ValueError(f"digest collision with different manifest content: {manifest.digest}")
        if manifest.digest in self._tombstones:
            raise ManifestTombstoned(
                f"manifest {manifest.digest} is tombstoned and cannot be republished",
                details={"digest": manifest.digest, "tombstone": self._tombstones[manifest.digest]},
            )
        self.budget.reserve(manifest.byte_size())
        self._manifests[manifest.digest] = manifest
        return manifest

    def get(self, digest: str) -> Manifest:
        validate_digest(digest)
        manifest = self._manifests.get(digest)
        if manifest is None:
            if digest in self._tombstones:
                raise ManifestTombstoned(
                    f"manifest {digest} was deleted",
                    details={"digest": digest, "tombstone": self._tombstones[digest]},
                )
            raise ManifestNotFound(f"manifest {digest} does not exist", details={"digest": digest})
        return manifest

    def find(self, digest: str) -> Manifest | None:
        return self._manifests.get(digest)

    def exists(self, digest: str) -> bool:
        return digest in self._manifests

    def is_tombstoned(self, digest: str) -> bool:
        return digest in self._tombstones

    def tombstone(self, digest: str) -> dict[str, Any] | None:
        return self._tombstones.get(digest)

    def active(self) -> list[Manifest]:
        return list(self._manifests.values())

    def mark_deleted(self, digest: str, *, reason: str, run_id: str | None = None, seq: int | None = None) -> dict[str, Any]:
        manifest = self.get(digest)
        size = manifest.byte_size()
        self.budget.release(size)
        del self._manifests[digest]
        record = {
            "digest": digest,
            "tenant_id": manifest.tenant_id,
            "repository": manifest.repository,
            "reason": reason,
            "run_id": run_id,
            "seq": seq,
            "deleted_at_ms": self.clock.now_ms(),
        }
        self._tombstones[digest] = record
        self.deletion_audit.append(record)
        return record

    def restore(self, manifest: Manifest, *, source_replica: str | None = None) -> Manifest:
        validate_digest(manifest.digest)
        if manifest.digest in self._manifests:
            return self._manifests[manifest.digest]
        tombstone = self._tombstones.pop(manifest.digest, None)
        manifest.deleted = False
        manifest.quarantined = False
        manifest.restore_count += 1
        manifest.restored_from = source_replica
        self.budget.reserve(manifest.byte_size())
        self._manifests[manifest.digest] = manifest
        self.restore_audit.append(
            {
                "digest": manifest.digest,
                "source_replica": source_replica,
                "restored_at_ms": self.clock.now_ms(),
                "previous_tombstone": tombstone,
            }
        )
        return manifest

    def mark_quarantined(self, digest: str) -> Manifest:
        manifest = self.get(digest)
        manifest.quarantined = True
        return manifest


class TagStore:
    def __init__(self, budget: MemoryBudget, config: ValidatorConfig, clock: Clock) -> None:
        self.budget = budget
        self.clock = clock
        self.max_history = config.tag_history_max_entries
        self._tags: dict[str, Tag] = {}
        self.history: deque[TagHistoryEntry] = deque(maxlen=self.max_history)

    def put(self, tag: Tag) -> Tag:
        key = tag.key.value
        old = self._tags.get(key)
        if old is not None:
            self.budget.release(old.byte_size())
        self.budget.reserve(tag.byte_size())
        self._tags[key] = tag
        self.history.append(
            TagHistoryEntry(
                tenant_id=tag.tenant_id,
                repository=tag.repository,
                tag=tag.name,
                from_digest=old.target_digest if old else None,
                to_digest=tag.target_digest,
                revision=tag.revision,
                at_ms=tag.updated_at_ms,
                reason="tag_update",
            )
        )
        return tag

    def get(self, tenant_id: str, repository: str, name: str) -> Tag:
        key = f"{tenant_id}/{repository}/{name}"
        if key not in self._tags:
            raise ManifestNotFound(f"tag {key} not found", details={"tag": key})
        return self._tags[key]

    def find(self, tenant_id: str, repository: str, name: str) -> Tag | None:
        return self._tags.get(f"{tenant_id}/{repository}/{name}")

    def list_tags(self) -> list[Tag]:
        return list(self._tags.values())

    def history_list(self) -> list[TagHistoryEntry]:
        return list(self.history)


class IndexCatalog:
    """Platform entries inside multi-architecture OCI indexes."""

    def __init__(self, budget: MemoryBudget) -> None:
        self.budget = budget
        self._entries: dict[tuple[str, str], IndexEntry] = {}
        self._by_index: dict[str, set[str]] = defaultdict(set)

    def add_entry(self, entry: IndexEntry) -> IndexEntry:
        key = entry.key
        if key in self._entries:
            existing = self._entries[key]
            if existing == entry:
                return existing
            raise ValueError(f"platform entry collision: {key}")
        self.budget.reserve(entry.byte_size())
        self._entries[key] = entry
        self._by_index[entry.index_digest].add(entry.platform.key)
        return entry

    def get_entry(self, index_digest: str, platform: str) -> IndexEntry | None:
        platform_key = PlatformKey(platform)
        return self._entries.get((index_digest, platform_key))

    def entries_for_index(self, index_digest: str) -> list[IndexEntry]:
        return [self._entries[(index_digest, platform_key)] for platform_key in sorted(self._by_index.get(index_digest, set()))]


def PlatformKey(platform: str) -> str:
    from .models import Platform

    parsed = Platform.parse(platform)
    return parsed.key if parsed is not None else platform


class ReferrerStore:
    """Canonical active relation records, fencing blocks and derived index cache."""

    def __init__(self, config: ValidatorConfig, clock: Clock) -> None:
        self.config = config
        self.clock = clock
        self.budget = MemoryBudget(
            "referrer_store",
            config.referrer_budget_bytes,
            config.referrer_max_relations,
        )
        self.cache = BoundedLRUCache(
            "referrer_index_cache",
            config.index_cache_max_subjects,
            config.index_cache_budget_bytes,
        )
        self._relations: dict[str, ReferrerRelation] = {}
        self._by_subject: dict[str, set[str]] = defaultdict(set)
        self._blocks: dict[str, dict[str, Any]] = {}

    def blocked_claim(self, relation: ReferrerRelation) -> dict[str, Any] | None:
        block = self._blocks.get(relation.relation_id)
        if block is not None and relation.revision <= int(block["revision"]):
            return block
        return None

    def put(self, relation: ReferrerRelation, *, force: bool = False) -> ReferrerRelation:
        validate_digest(relation.referrer_digest)
        validate_digest(relation.subject_digest)
        block = self.blocked_claim(relation)
        if block is not None and not force:
            raise StaleIndexError(
                f"relation {relation.relation_id} is fenced by {block['kind']}",
                details={"relation": relation.to_dict(), "block": block},
            )
        old = self._relations.get(relation.relation_id)
        if old is not None:
            self.budget.release(old.byte_size())
            self._by_subject[old.subject_digest].discard(relation.relation_id)
            self.cache.pop(old.subject_digest)
        self.budget.reserve(relation.byte_size())
        if relation.updated_at_ms == 0:
            relation.updated_at_ms = self.clock.now_ms()
        self._relations[relation.relation_id] = relation
        if relation.is_active:
            self._by_subject[relation.subject_digest].add(relation.relation_id)
        self.cache.pop(relation.subject_digest)
        return relation

    def get(self, referrer_digest: str) -> ReferrerRelation:
        relation = self._relations.get(referrer_digest)
        if relation is None:
            raise RelationNotFound(f"referrer relation {referrer_digest} not found")
        return relation

    def find(self, referrer_digest: str) -> ReferrerRelation | None:
        return self._relations.get(referrer_digest)

    def active_relations(self) -> list[ReferrerRelation]:
        return [relation for relation in self._relations.values() if relation.is_active]

    def relations_for_subject(self, subject_digest: str) -> list[ReferrerRelation]:
        ids = self._by_subject.get(subject_digest, set())
        return [self._relations[relation_id] for relation_id in sorted(ids) if relation_id in self._relations]

    def tombstone(self, referrer_digest: str, *, revision: int, reason: str) -> None:
        relation = self._relations.pop(referrer_digest, None)
        if relation is not None:
            self.budget.release(relation.byte_size())
            self._by_subject[relation.subject_digest].discard(referrer_digest)
            self.cache.pop(relation.subject_digest)
        self._blocks[referrer_digest] = {
            "kind": RelationStatus.TOMBSTONED.value,
            "revision": int(revision),
            "reason": reason,
            "at_ms": self.clock.now_ms(),
        }

    def quarantine(self, referrer_digest: str, reason: str) -> ReferrerRelation:
        relation = self.get(referrer_digest)
        relation.status = RelationStatus.QUARANTINED
        relation.reason = reason
        relation.updated_at_ms = self.clock.now_ms()
        self._by_subject[relation.subject_digest].discard(referrer_digest)
        self.cache.pop(relation.subject_digest)
        self._blocks[referrer_digest] = {
            "kind": RelationStatus.QUARANTINED.value,
            "revision": relation.revision,
            "reason": reason,
            "at_ms": self.clock.now_ms(),
        }
        return relation

    def rebuild_cache(self, *, cached_at_ms: int | None = None) -> BoundedLRUCache[ReferrerIndexView]:
        self.cache.clear()
        groups: dict[str, list[ReferrerRelation]] = defaultdict(list)
        for relation in self.active_relations():
            groups[relation.subject_digest].append(relation)
        timestamp = self.clock.now_ms() if cached_at_ms is None else cached_at_ms
        for subject_digest, relations in groups.items():
            ordered = sorted(relations, key=lambda item: (item.artifact_type, item.referrer_digest))
            view = ReferrerIndexView(
                subject_digest=subject_digest,
                revision=max(item.revision for item in ordered),
                entries=ordered,
                cached_at_ms=timestamp,
            )
            self.cache.set(subject_digest, view)
        return self.cache

    def index_view(self, subject_digest: str) -> ReferrerIndexView | None:
        return self.cache.get(subject_digest)

    def memory_snapshot(self) -> dict[str, Any]:
        return {
            "relations": self.budget.snapshot(),
            "index_cache": self.cache.stats(),
            "blocked_relations": len(self._blocks),
        }


class GCQueueManager:
    def __init__(self, config: ValidatorConfig, clock: Clock) -> None:
        self.config = config
        self.clock = clock
        self.budget = MemoryBudget(
            "gc_queue",
            config.gc_queue_budget_bytes,
            config.gc_queue_max_items,
        )
        self._items: dict[str, GCItem] = {}
        self._queue: deque[str] = deque()
        self._runs: dict[str, GCRunRecord] = {}
        self.history: deque[GCRunRecord] = deque(maxlen=config.gc_history_max_runs)

    @staticmethod
    def item_key(run_id: str, digest: str) -> str:
        return f"{run_id}:{digest}"

    def enqueue(self, item: GCItem) -> GCItem:
        key = self.item_key(item.run_id, item.digest)
        if key in self._items:
            return self._items[key]
        self.budget.reserve(item.byte_size())
        self._items[key] = item
        self._queue.append(key)
        return item

    def claim_next(self, run_id: str | None = None) -> GCItem | None:
        while self._queue:
            key = self._queue.popleft()
            item = self._items.get(key)
            if item is None:
                continue
            if run_id is not None and item.run_id != run_id:
                self._queue.append(key)
                continue
            item.status = item.status.CLAIMED
            item.claimed_at_ms = self.clock.now_ms()
            item.attempts += 1
            return item
        return None

    def get_item(self, run_id: str, digest: str) -> GCItem | None:
        return self._items.get(self.item_key(run_id, digest))

    def record_run(self, run: GCRunRecord) -> None:
        self._runs[run.run_id] = run
        self.history.append(run)

    def get_run(self, run_id: str) -> GCRunRecord | None:
        return self._runs.get(run_id)

    def queue_depth(self) -> int:
        return len(self._queue)

    def memory_snapshot(self) -> dict[str, Any]:
        history_bytes = sum(run.byte_size() for run in self.history)
        budget_snapshot = self.budget.snapshot()
        return {
            "queue": budget_snapshot,
            "history_runs": len(self.history),
            "history_bytes": history_bytes,
            "total_used_bytes": budget_snapshot["used_bytes"] + history_bytes,
            "limit_bytes": self.config.gc_queue_budget_bytes,
            "within_budget": budget_snapshot["within_budget"]
            and history_bytes <= self.config.gc_queue_budget_bytes,
        }
