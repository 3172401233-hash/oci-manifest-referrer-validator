from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .budget import json_byte_size
from .errors import DigestError

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def digest_for_text(*parts: object) -> str:
    raw = "\x1f".join(str(part) for part in parts).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def validate_digest(digest: str) -> str:
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise DigestError("digest must be sha256:<64 lowercase hex>", details={"digest": digest})
    return digest


class ManifestKind(str, Enum):
    IMAGE = "image"
    INDEX = "index"
    ARTIFACT = "artifact"


class AttachmentKind(str, Enum):
    SIGNATURE = "signature"
    SBOM = "sbom"
    ATTESTATION = "attestation"
    GENERIC = "attachment"


class RelationStatus(str, Enum):
    ACTIVE = "active"
    QUARANTINED = "quarantined"
    TOMBSTONED = "tombstoned"


class GCItemStatus(str, Enum):
    QUEUED = "queued"
    CLAIMED = "claimed"
    DELETED = "deleted"
    SKIPPED_PROTECTED = "skipped_protected"


class GCRunStatus(str, Enum):
    PLANNED = "planned"
    RUNNING = "running"
    COMPLETED = "completed"
    PAUSED = "paused"


class IssueCode(str, Enum):
    DANGLING_SUBJECT = "dangling_subject"
    DANGLING_REFERRER = "dangling_referrer"
    CROSS_TENANT = "cross_tenant"
    CYCLE = "cyclic_relation"
    PLATFORM_BINDING = "platform_binding_mismatch"
    MISSING_INDEX_CHILD = "missing_index_child"
    MISSING_TAG_TARGET = "missing_tag_target"
    STALE_INDEX_CONFLICT = "stale_index_conflict"
    STALE_RELATION_REPLAY = "stale_relation_replay"


@dataclass(frozen=True)
class Platform:
    os: str
    architecture: str
    variant: str | None = None

    @property
    def key(self) -> str:
        base = f"{self.os}/{self.architecture}"
        return f"{base}/{self.variant}" if self.variant else base

    @classmethod
    def parse(cls, value: "str | Platform | None") -> "Platform | None":
        if value is None or isinstance(value, Platform):
            return value
        if not isinstance(value, str):
            raise ValueError("platform must be a string or Platform")
        parts = value.split("/")
        if len(parts) not in {2, 3} or not all(parts[:2]):
            raise ValueError(f"invalid platform: {value}")
        return cls(parts[0], parts[1], parts[2] if len(parts) == 3 and parts[2] else None)

    def to_dict(self) -> dict[str, Any]:
        return {"os": self.os, "architecture": self.architecture, "variant": self.variant, "key": self.key}


@dataclass
class Manifest:
    digest: str
    tenant_id: str
    repository: str
    media_type: str
    kind: ManifestKind
    size_bytes: int = 0
    platform: Platform | None = None
    subject_digest: str | None = None
    artifact_type: str | None = None
    created_at_ms: int = 0
    labels: dict[str, str] = field(default_factory=dict)
    deleted: bool = False
    quarantined: bool = False
    deleted_seq: int | None = None
    restored_from: str | None = None
    restore_count: int = 0

    def byte_size(self) -> int:
        return json_byte_size(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "digest": self.digest,
            "tenant_id": self.tenant_id,
            "repository": self.repository,
            "media_type": self.media_type,
            "kind": self.kind.value,
            "size_bytes": self.size_bytes,
            "platform": self.platform.to_dict() if self.platform else None,
            "subject_digest": self.subject_digest,
            "artifact_type": self.artifact_type,
            "created_at_ms": self.created_at_ms,
            "labels": dict(self.labels),
            "deleted": self.deleted,
            "quarantined": self.quarantined,
            "deleted_seq": self.deleted_seq,
            "restored_from": self.restored_from,
            "restore_count": self.restore_count,
        }


@dataclass(frozen=True)
class TagKey:
    tenant_id: str
    repository: str
    name: str

    @property
    def value(self) -> str:
        return f"{self.tenant_id}/{self.repository}/{self.name}"


@dataclass
class Tag:
    tenant_id: str
    repository: str
    name: str
    target_digest: str
    revision: int
    updated_at_ms: int

    @property
    def key(self) -> TagKey:
        return TagKey(self.tenant_id, self.repository, self.name)

    def byte_size(self) -> int:
        return json_byte_size(self.__dict__)

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class TagHistoryEntry:
    tenant_id: str
    repository: str
    tag: str
    from_digest: str | None
    to_digest: str
    revision: int
    at_ms: int
    reason: str

    def byte_size(self) -> int:
        return json_byte_size(self.__dict__)


@dataclass(frozen=True)
class IndexEntry:
    index_digest: str
    platform: Platform
    manifest_digest: str
    seq: int

    @property
    def key(self) -> tuple[str, str]:
        return self.index_digest, self.platform.key

    def byte_size(self) -> int:
        return json_byte_size({"index_digest": self.index_digest, "platform": self.platform.key, "manifest_digest": self.manifest_digest, "seq": self.seq})

    def to_dict(self) -> dict[str, Any]:
        return {
            "index_digest": self.index_digest,
            "platform": self.platform.to_dict(),
            "manifest_digest": self.manifest_digest,
            "seq": self.seq,
        }


@dataclass
class ReferrerRelation:
    referrer_digest: str
    subject_digest: str
    tenant_id: str
    repository: str
    artifact_type: str = AttachmentKind.GENERIC.value
    revision: int = 0
    created_at_ms: int = 0
    updated_at_ms: int = 0
    status: RelationStatus = RelationStatus.ACTIVE
    routing_index_digest: str | None = None
    routing_platform: str | None = None
    reason: str | None = None

    @property
    def relation_id(self) -> str:
        return self.referrer_digest

    @property
    def is_active(self) -> bool:
        return self.status is RelationStatus.ACTIVE

    def byte_size(self) -> int:
        return json_byte_size(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "relation_id": self.relation_id,
            "referrer_digest": self.referrer_digest,
            "subject_digest": self.subject_digest,
            "tenant_id": self.tenant_id,
            "repository": self.repository,
            "artifact_type": self.artifact_type,
            "revision": self.revision,
            "created_at_ms": self.created_at_ms,
            "updated_at_ms": self.updated_at_ms,
            "status": self.status.value,
            "routing_index_digest": self.routing_index_digest,
            "routing_platform": self.routing_platform,
            "reason": self.reason,
        }


@dataclass
class ReferrerIndexView:
    subject_digest: str
    revision: int
    entries: list[ReferrerRelation] = field(default_factory=list)
    cached_at_ms: int = 0

    def byte_size(self) -> int:
        return json_byte_size(
            {
                "subject_digest": self.subject_digest,
                "revision": self.revision,
                "cached_at_ms": self.cached_at_ms,
                "entries": [entry.to_dict() for entry in self.entries],
            }
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_digest": self.subject_digest,
            "revision": self.revision,
            "cached_at_ms": self.cached_at_ms,
            "entries": [entry.to_dict() for entry in self.entries],
        }


@dataclass
class ReplicaIndexSnapshot:
    replica_id: str
    revision: int
    generated_at_ms: int
    relations: list[ReferrerRelation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "replica_id": self.replica_id,
            "revision": self.revision,
            "generated_at_ms": self.generated_at_ms,
            "relations": [relation.to_dict() for relation in self.relations],
        }


@dataclass
class GCItem:
    run_id: str
    digest: str
    tenant_id: str
    repository: str
    status: GCItemStatus = GCItemStatus.QUEUED
    enqueued_at_ms: int = 0
    claimed_at_ms: int | None = None
    finished_at_ms: int | None = None
    attempts: int = 0
    reason: str = "gc_candidate"
    protected_reason: str | None = None

    def byte_size(self) -> int:
        return json_byte_size(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "digest": self.digest,
            "tenant_id": self.tenant_id,
            "repository": self.repository,
            "status": self.status.value,
            "enqueued_at_ms": self.enqueued_at_ms,
            "claimed_at_ms": self.claimed_at_ms,
            "finished_at_ms": self.finished_at_ms,
            "attempts": self.attempts,
            "reason": self.reason,
            "protected_reason": self.protected_reason,
        }


@dataclass
class GCRunRecord:
    run_id: str
    started_at_ms: int
    status: GCRunStatus = GCRunStatus.PLANNED
    finished_at_ms: int | None = None
    candidates: int = 0
    deleted: int = 0
    skipped_protected: int = 0
    reconciled: int = 0
    batch_size: int = 64
    elapsed_ms: int = 0

    def byte_size(self) -> int:
        return json_byte_size(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "started_at_ms": self.started_at_ms,
            "status": self.status.value,
            "finished_at_ms": self.finished_at_ms,
            "candidates": self.candidates,
            "deleted": self.deleted,
            "skipped_protected": self.skipped_protected,
            "reconciled": self.reconciled,
            "batch_size": self.batch_size,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class IntegrityIssue:
    code: str
    message: str
    subject_digest: str | None = None
    referrer_digest: str | None = None
    tenant_id: str | None = None
    repository: str | None = None
    path: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "subject_digest": self.subject_digest,
            "referrer_digest": self.referrer_digest,
            "tenant_id": self.tenant_id,
            "repository": self.repository,
            "path": self.path,
            "details": self.details,
        }


@dataclass
class IntegrityReport:
    issues: list[IntegrityIssue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.issues

    def codes(self) -> set[str]:
        return {issue.code for issue in self.issues}

    def by_code(self, code: str) -> list[IntegrityIssue]:
        return [issue for issue in self.issues if issue.code == code]

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "issue_count": len(self.issues), "issues": [issue.to_dict() for issue in self.issues]}


@dataclass(frozen=True)
class ValidatorConfig:
    seed: int = 20261212
    convergence_deadline_ms: int = 3_000
    read_requests: int = 2_000
    read_concurrency: int = 32
    throughput_floor_ratio: float = 0.80
    p99_overhead_limit_ratio: float = 0.15
    manifest_budget_bytes: int = 64 * 1024 * 1024
    manifest_max_entries: int = 100_000
    referrer_budget_bytes: int = 16 * 1024 * 1024
    referrer_max_relations: int = 100_000
    gc_queue_budget_bytes: int = 4 * 1024 * 1024
    gc_queue_max_items: int = 4_096
    index_cache_budget_bytes: int = 8 * 1024 * 1024
    index_cache_max_subjects: int = 1_024
    tag_history_max_entries: int = 64
    gc_batch_size: int = 64
    gc_history_max_runs: int = 16
