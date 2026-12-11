from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .graph import protected_digests
from .models import GCItem, GCItemStatus, GCRunRecord, GCRunStatus
from .registry import ReferrerRegistry


@dataclass
class GCExecutionResult:
    run_id: str
    status: str
    candidates: int
    processed: int
    deleted: int
    skipped_protected: int
    deleted_digests: list[str] = field(default_factory=list)
    skipped_digests: list[dict[str, str]] = field(default_factory=list)
    remaining_queue: int = 0
    elapsed_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "status": self.status,
            "candidates": self.candidates,
            "processed": self.processed,
            "deleted": self.deleted,
            "skipped_protected": self.skipped_protected,
            "deleted_digests": self.deleted_digests,
            "skipped_digests": self.skipped_digests,
            "remaining_queue": self.remaining_queue,
            "elapsed_ms": self.elapsed_ms,
        }


class GarbageCollector:
    """GC planner/executor whose deletion set is the complement of the full reference closure."""

    def __init__(self, registry: ReferrerRegistry) -> None:
        self.registry = registry

    def run(
        self,
        run_id: str,
        candidate_digests: list[str] | None = None,
        *,
        batch_size: int | None = None,
    ) -> GCExecutionResult:
        registry = self.registry
        config = registry.config
        batch_limit = config.gc_batch_size if batch_size is None else max(1, int(batch_size))
        started_perf = time.perf_counter()

        with registry.lock:
            started_at = registry.now_ms()
            if candidate_digests is None:
                candidates = [manifest.digest for manifest in registry.catalog.active()]
            else:
                candidates = list(dict.fromkeys(candidate_digests))

            run_record = GCRunRecord(
                run_id=run_id,
                started_at_ms=started_at,
                status=GCRunStatus.RUNNING,
                candidates=len(candidates),
                batch_size=batch_limit,
            )

            for digest in candidates:
                manifest = registry.catalog.find(digest)
                item = GCItem(
                    run_id=run_id,
                    digest=digest,
                    tenant_id=manifest.tenant_id if manifest else "unknown",
                    repository=manifest.repository if manifest else "unknown",
                    enqueued_at_ms=registry.now_ms(),
                    reason="gc_reference_closure_candidate",
                )
                registry.gc_queue.enqueue(item)

            # The registry lock is held for the whole batch. Every tag, index and
            # referrer mutation takes the same lock, so this closure is linearizable
            # with the deletions performed below.
            protected = protected_digests(registry)
            deleted_digests: list[str] = []
            skipped_digests: list[dict[str, str]] = []
            processed = 0
            deleted = 0
            skipped_protected = 0
            paused = False

            while True:
                if processed >= batch_limit:
                    paused = True
                    break
                item = registry.gc_queue.claim_next(run_id)
                if item is None:
                    break
                processed += 1
                manifest = registry.catalog.find(item.digest)
                if manifest is None:
                    item.status = GCItemStatus.DELETED
                    item.finished_at_ms = registry.now_ms()
                    continue
                if item.digest in protected:
                    item.status = GCItemStatus.SKIPPED_PROTECTED
                    item.finished_at_ms = registry.now_ms()
                    item.protected_reason = "reachable_from_tag_multiarch_index_or_referrer"
                    skipped_protected += 1
                    skipped_digests.append({"digest": item.digest, "reason": item.protected_reason})
                    continue
                registry.catalog.mark_deleted(
                    item.digest,
                    reason="safe_gc_unreachable_after_full_referrer_closure",
                    run_id=run_id,
                )
                item.status = GCItemStatus.DELETED
                item.finished_at_ms = registry.now_ms()
                deleted += 1
                deleted_digests.append(item.digest)

            elapsed_ms = max(1, int((time.perf_counter() - started_perf) * 1000))
            remaining = registry.gc_queue.queue_depth()
            status = GCRunStatus.PAUSED if paused or remaining > 0 else GCRunStatus.COMPLETED
            run_record.status = status
            run_record.finished_at_ms = registry.now_ms()
            run_record.deleted = deleted
            run_record.skipped_protected = skipped_protected
            run_record.elapsed_ms = elapsed_ms
            registry.gc_queue.record_run(run_record)
            return GCExecutionResult(
                run_id=run_id,
                status=status.value,
                candidates=len(candidates),
                processed=processed,
                deleted=deleted,
                skipped_protected=skipped_protected,
                deleted_digests=deleted_digests,
                skipped_digests=skipped_digests,
                remaining_queue=remaining,
                elapsed_ms=elapsed_ms,
            )

    def resume(self, run_id: str, *, batch_size: int | None = None) -> GCExecutionResult:
        return self.run(run_id, candidate_digests=[], batch_size=batch_size)
