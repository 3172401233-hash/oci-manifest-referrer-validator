from __future__ import annotations

import threading
from typing import Any

from .budget import MemoryBudget
from .clock import Clock, SystemClock
from .errors import CyclicReferenceError, TenantIsolationError
from .graph import protected_digests, validate_registry, would_create_relation_cycle
from .models import (
    AttachmentKind,
    IndexEntry,
    Manifest,
    ManifestKind,
    ReferrerIndexView,
    ReferrerRelation,
    ReplicaIndexSnapshot,
    Tag,
    ValidatorConfig,
    validate_digest,
)
from .stores import GCQueueManager, IndexCatalog, ManifestCatalog, ReferrerStore, TagStore


MEDIA_TYPES = {
    AttachmentKind.SIGNATURE.value: "application/vnd.oci.image.manifest.v1+json",
    AttachmentKind.SBOM.value: "application/vnd.oci.image.manifest.v1+json",
    AttachmentKind.ATTESTATION.value: "application/vnd.oci.image.manifest.v1+json",
    AttachmentKind.GENERIC.value: "application/vnd.oci.artifact.manifest.v1+json",
}


class ReferrerRegistry:
    """Thread-safe in-process OCI registry/referrer index reference model."""

    def __init__(self, config: ValidatorConfig | None = None, clock: Clock | None = None) -> None:
        self.config = config or ValidatorConfig()
        self.clock = clock or SystemClock()
        self.lock = threading.RLock()
        self._sequence = 0
        self.manifest_budget = MemoryBudget(
            "manifest_store",
            self.config.manifest_budget_bytes,
            self.config.manifest_max_entries,
        )
        self.catalog = ManifestCatalog(self.manifest_budget, self.clock)
        self.tags = TagStore(self.manifest_budget, self.config, self.clock)
        self.indexes = IndexCatalog(self.manifest_budget)
        self.referrers = ReferrerStore(self.config, self.clock)
        self.gc_queue = GCQueueManager(self.config, self.clock)
        self.replica_snapshots: dict[str, ReplicaIndexSnapshot] = {}

    def next_sequence(self) -> int:
        self._sequence += 1
        return self._sequence

    def now_ms(self) -> int:
        return self.clock.now_ms()

    def add_manifest(self, manifest: Manifest) -> Manifest:
        with self.lock:
            return self.catalog.add(manifest)

    def read_manifest(self, digest: str, *, tenant_id: str | None = None, repository: str | None = None) -> Manifest:
        with self.lock:
            manifest = self.catalog.get(digest)
            if tenant_id is not None and manifest.tenant_id != tenant_id:
                raise TenantIsolationError(
                    "manifest read crosses tenant boundary",
                    details={"digest": digest, "expected_tenant": tenant_id, "actual_tenant": manifest.tenant_id},
                )
            if repository is not None and manifest.repository != repository:
                raise TenantIsolationError(
                    "manifest read crosses repository boundary",
                    details={"digest": digest, "expected_repository": repository, "actual_repository": manifest.repository},
                )
            return manifest

    def put_tag(
        self,
        tenant_id: str,
        repository: str,
        name: str,
        target_digest: str,
        *,
        reason: str = "tag_update",
        updated_at_ms: int | None = None,
    ) -> Tag:
        with self.lock:
            target = self.catalog.get(target_digest)
            if target.tenant_id != tenant_id or target.repository != repository:
                raise TenantIsolationError(
                    "tag target must belong to the same tenant and repository",
                    details={
                        "tag": f"{tenant_id}/{repository}/{name}",
                        "target": target_digest,
                        "target_tenant": target.tenant_id,
                        "target_repository": target.repository,
                    },
                )
            tag = Tag(
                tenant_id=tenant_id,
                repository=repository,
                name=name,
                target_digest=target_digest,
                revision=self.next_sequence(),
                updated_at_ms=self.now_ms() if updated_at_ms is None else updated_at_ms,
            )
            self.tags.put(tag)
            return tag

    def add_index_entry(self, entry: IndexEntry) -> IndexEntry:
        with self.lock:
            return self.indexes.add_entry(entry)

    def attach_referrer(
        self,
        *,
        digest: str,
        tenant_id: str,
        repository: str,
        artifact_type: str,
        subject_digest: str,
        size_bytes: int = 2048,
        created_at_ms: int | None = None,
        labels: dict[str, str] | None = None,
        routing_index_digest: str | None = None,
        routing_platform: str | None = None,
        revision: int | None = None,
    ) -> tuple[Manifest, ReferrerRelation]:
        with self.lock:
            validate_digest(digest)
            subject = self.catalog.get(subject_digest)
            if subject.tenant_id != tenant_id or subject.repository != repository:
                raise TenantIsolationError(
                    "referrer subject must belong to the same tenant and repository",
                    details={"referrer": digest, "subject": subject_digest},
                )
            if would_create_relation_cycle(self, digest, subject_digest):
                raise CyclicReferenceError(
                    f"attachment {digest} -> subject {subject_digest} would create a referrer cycle",
                    details={"referrer_digest": digest, "subject_digest": subject_digest},
                )
            merged_labels = dict(labels or {})
            if routing_index_digest is not None:
                merged_labels["routing.index_digest"] = routing_index_digest
            if routing_platform is not None:
                merged_labels["routing.platform"] = routing_platform
            manifest = Manifest(
                digest=digest,
                tenant_id=tenant_id,
                repository=repository,
                media_type=MEDIA_TYPES.get(artifact_type, MEDIA_TYPES[AttachmentKind.GENERIC.value]),
                kind=ManifestKind.ARTIFACT,
                size_bytes=size_bytes,
                subject_digest=subject_digest,
                artifact_type=artifact_type,
                created_at_ms=self.now_ms() if created_at_ms is None else created_at_ms,
                labels=merged_labels,
            )
            self.catalog.add(manifest)
            relation = ReferrerRelation(
                referrer_digest=digest,
                subject_digest=subject_digest,
                tenant_id=tenant_id,
                repository=repository,
                artifact_type=artifact_type,
                revision=self.next_sequence() if revision is None else revision,
                created_at_ms=manifest.created_at_ms,
                updated_at_ms=self.now_ms(),
                routing_index_digest=routing_index_digest,
                routing_platform=routing_platform,
            )
            self.referrers.put(relation)
            return manifest, relation

    def attach_platform_referrer(
        self,
        *,
        digest: str,
        tenant_id: str,
        repository: str,
        tag: str,
        platform: str,
        artifact_type: str,
        size_bytes: int = 2048,
        created_at_ms: int | None = None,
    ) -> tuple[Manifest, ReferrerRelation]:
        with self.lock:
            tag_record = self.tags.get(tenant_id, repository, tag)
            target = self.catalog.get(tag_record.target_digest)
            platform_key = platform.strip()
            if target.kind is ManifestKind.INDEX:
                entry = self.indexes.get_entry(target.digest, platform_key)
                if entry is None:
                    from .errors import PlatformBindingError

                    raise PlatformBindingError(
                        f"platform {platform_key} is not present in index {target.digest}",
                        details={"index": target.digest, "platform": platform_key},
                    )
                subject_digest = entry.manifest_digest
                routing_index = target.digest
                routing_platform = entry.platform.key
            else:
                from .models import Platform

                expected = Platform.parse(platform_key)
                if target.platform is None or expected is None or target.platform.key != expected.key:
                    from .errors import PlatformBindingError

                    raise PlatformBindingError(
                        f"tag {tag} does not resolve to platform {platform_key}",
                        details={"tag_target": target.digest, "target_platform": target.platform.key if target.platform else None},
                    )
                subject_digest = target.digest
                routing_index = None
                routing_platform = target.platform.key
            return self.attach_referrer(
                digest=digest,
                tenant_id=tenant_id,
                repository=repository,
                artifact_type=artifact_type,
                subject_digest=subject_digest,
                size_bytes=size_bytes,
                created_at_ms=created_at_ms,
                routing_index_digest=routing_index,
                routing_platform=routing_platform,
            )

    def remove_attachment(self, referrer_digest: str, *, reason: str) -> int:
        with self.lock:
            relation = self.referrers.get(referrer_digest)
            sequence = self.next_sequence()
            self.referrers.tombstone(referrer_digest, revision=sequence, reason=reason)
            self.catalog.mark_deleted(
                referrer_digest,
                reason=reason,
                run_id="attachment-removal",
                seq=sequence,
            )
            return sequence

    def restore_replica_index(self, snapshot: ReplicaIndexSnapshot) -> ReplicaIndexSnapshot:
        with self.lock:
            self.replica_snapshots[snapshot.replica_id] = snapshot
            groups: dict[str, list[ReferrerRelation]] = {}
            for relation in snapshot.relations:
                groups.setdefault(relation.subject_digest, []).append(relation)
            for subject_digest, relations in groups.items():
                view = ReferrerIndexView(
                    subject_digest=subject_digest,
                    revision=snapshot.revision,
                    entries=list(relations),
                    cached_at_ms=snapshot.generated_at_ms,
                )
                self.referrers.cache.set(subject_digest, view)
            return snapshot

    def rebuild_relations_from_manifests(self) -> list[ReferrerRelation]:
        created: list[ReferrerRelation] = []
        with self.lock:
            for manifest in self.catalog.active():
                if not manifest.subject_digest or manifest.quarantined:
                    continue
                existing = self.referrers.find(manifest.digest)
                if existing is not None:
                    continue
                relation = ReferrerRelation(
                    referrer_digest=manifest.digest,
                    subject_digest=manifest.subject_digest,
                    tenant_id=manifest.tenant_id,
                    repository=manifest.repository,
                    artifact_type=manifest.artifact_type or AttachmentKind.GENERIC.value,
                    revision=self.next_sequence(),
                    created_at_ms=manifest.created_at_ms or self.now_ms(),
                    updated_at_ms=self.now_ms(),
                    routing_index_digest=manifest.labels.get("routing.index_digest"),
                    routing_platform=manifest.labels.get("routing.platform"),
                )
                self.referrers.put(relation)
                created.append(relation)
            return created

    def rebuild_indexes(self):
        with self.lock:
            return self.referrers.rebuild_cache()

    def verify_invariants(self):
        with self.lock:
            return validate_registry(self)

    def protected_digests(self) -> set[str]:
        with self.lock:
            return protected_digests(self)

    def memory_report(self) -> dict[str, Any]:
        with self.lock:
            manifest = self.manifest_budget.snapshot()
            referrer = self.referrers.budget.snapshot()
            gc_queue = self.gc_queue.budget.snapshot()
            gc_history_bytes = sum(run.byte_size() for run in self.gc_queue.history)
            index_cache = self.referrers.cache.stats()
            total_used = (
                manifest["used_bytes"]
                + referrer["used_bytes"]
                + gc_queue["used_bytes"]
                + gc_history_bytes
                + index_cache["used_bytes"]
            )
            total_limit = (
                self.config.manifest_budget_bytes
                + self.config.referrer_budget_bytes
                + self.config.gc_queue_budget_bytes
                + self.config.index_cache_budget_bytes
            )
            within = (
                manifest["within_budget"]
                and referrer["within_budget"]
                and gc_queue["within_budget"]
                and index_cache["within_budget"]
            )
            return {
                "within_budget": within,
                "total_used_bytes": total_used,
                "total_limit_bytes": total_limit,
                "manifest": manifest,
                "referrer": referrer,
                "gc_queue": {
                    **gc_queue,
                    "history_runs": len(self.gc_queue.history),
                    "history_bytes": gc_history_bytes,
                },
                "index_cache": index_cache,
            }
