from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .clock import Clock, VirtualClock
from .graph import validate_registry
from .models import IntegrityReport, IssueCode, ReplicaIndexSnapshot
from .registry import ReferrerRegistry


@dataclass
class ReconcileDecision:
    replica_id: str
    referrer_digest: str
    subject_digest: str
    action: str
    accepted: bool
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "replica_id": self.replica_id,
            "referrer_digest": self.referrer_digest,
            "subject_digest": self.subject_digest,
            "action": self.action,
            "accepted": self.accepted,
            "reason": self.reason,
            "details": self.details,
        }


@dataclass
class ConvergenceResult:
    success: bool
    wall_ms: int
    modeled_ms: int
    before: IntegrityReport
    after: IntegrityReport
    decisions: list[ReconcileDecision]
    restored_digests: list[str]
    quarantined_referrers: list[str]
    adopted_relations: list[str]
    conflicts_before: list[dict[str, Any]]
    conflicts_after: list[dict[str, Any]]
    stage_costs_ms: dict[str, int]
    deadline_ms: int = 3_000

    @property
    def within_deadline(self) -> bool:
        return self.wall_ms <= self.deadline_ms and self.modeled_ms <= self.deadline_ms

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "wall_ms": self.wall_ms,
            "modeled_ms": self.modeled_ms,
            "deadline_ms": self.deadline_ms,
            "within_deadline": self.within_deadline,
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "decisions": [decision.to_dict() for decision in self.decisions],
            "restored_digests": self.restored_digests,
            "quarantined_referrers": self.quarantined_referrers,
            "adopted_relations": self.adopted_relations,
            "conflicts_before": self.conflicts_before,
            "conflicts_after": self.conflicts_after,
            "stage_costs_ms": self.stage_costs_ms,
        }


def analyze_replica_conflicts(registry: ReferrerRegistry, snapshot: ReplicaIndexSnapshot) -> list[dict[str, Any]]:
    canonical: dict[str, set[str]] = {}
    for relation in registry.referrers.active_relations():
        canonical.setdefault(relation.subject_digest, set()).add(relation.referrer_digest)
    claimed: dict[str, list[Any]] = {}
    for relation in snapshot.relations:
        claimed.setdefault(relation.subject_digest, []).append(relation)
    conflicts: list[dict[str, Any]] = []
    for subject_digest, claims in claimed.items():
        snapshot_refs = {claim.referrer_digest for claim in claims}
        canonical_refs = set(canonical.get(subject_digest, set()))
        if snapshot_refs == canonical_refs:
            continue
        classifications = []
        for claim in claims:
            block = registry.referrers.blocked_claim(claim)
            referrer = registry.catalog.find(claim.referrer_digest)
            if block is not None:
                status = "fenced_by_tombstone_or_quarantine"
            elif referrer is None:
                status = "referrer_manifest_missing"
            elif referrer.subject_digest != claim.subject_digest:
                status = "index_subject_mismatch"
            elif registry.catalog.find(claim.subject_digest) is None:
                status = "subject_missing"
            else:
                status = "valid_claim"
            classifications.append(
                {
                    "referrer_digest": claim.referrer_digest,
                    "claim_revision": claim.revision,
                    "classification": status,
                }
            )
        conflicts.append(
            {
                "replica_id": snapshot.replica_id,
                "snapshot_revision": snapshot.revision,
                "subject_digest": subject_digest,
                "canonical_referrers": sorted(canonical_refs),
                "snapshot_referrers": sorted(snapshot_refs),
                "only_canonical": sorted(canonical_refs - snapshot_refs),
                "only_snapshot": sorted(snapshot_refs - canonical_refs),
                "claim_classifications": classifications,
            }
        )
    return conflicts


class ConvergenceCoordinator:
    def __init__(self, registry: ReferrerRegistry, clock: Clock | None = None) -> None:
        self.registry = registry
        self.clock = clock
        self.stage_costs_ms: dict[str, int] = {}

    def _tick(self, stage: str, cost_ms: int) -> None:
        self.stage_costs_ms[stage] = cost_ms
        if isinstance(self.clock, VirtualClock):
            self.clock.advance(cost_ms)

    def reconcile_snapshot(self, snapshot: ReplicaIndexSnapshot) -> list[ReconcileDecision]:
        decisions: list[ReconcileDecision] = []
        registry = self.registry
        with registry.lock:
            for claim in snapshot.relations:
                base = {
                    "replica_id": snapshot.replica_id,
                    "referrer_digest": claim.referrer_digest,
                    "subject_digest": claim.subject_digest,
                }
                block = registry.referrers.blocked_claim(claim)
                if block is not None:
                    decisions.append(
                        ReconcileDecision(
                            **base,
                            action="reject_delayed_index_claim",
                            accepted=False,
                            reason=f"relation is fenced by {block['kind']} at revision {block['revision']}",
                            details={"block": block, "claim_revision": claim.revision},
                        )
                    )
                    continue
                referrer = registry.catalog.find(claim.referrer_digest)
                if referrer is None:
                    decisions.append(
                        ReconcileDecision(
                            **base,
                            action="reject_missing_referrer",
                            accepted=False,
                            reason="snapshot references a referrer manifest absent from authoritative catalog",
                        )
                    )
                    continue
                if referrer.subject_digest and referrer.subject_digest != claim.subject_digest:
                    decisions.append(
                        ReconcileDecision(
                            **base,
                            action="reject_index_subject_mismatch",
                            accepted=False,
                            reason="index claim does not match immutable subject in referrer manifest",
                            details={
                                "manifest_subject": referrer.subject_digest,
                                "index_subject": claim.subject_digest,
                            },
                        )
                    )
                    continue
                subject = registry.catalog.find(claim.subject_digest)
                if subject is None:
                    decisions.append(
                        ReconcileDecision(
                            **base,
                            action="defer_missing_subject",
                            accepted=False,
                            reason="claimed subject is absent; restoration must happen before adoption",
                        )
                    )
                    continue
                owners_match = (
                    referrer.tenant_id == claim.tenant_id
                    and referrer.repository == claim.repository
                    and subject.tenant_id == claim.tenant_id
                    and subject.repository == claim.repository
                    and referrer.tenant_id == subject.tenant_id
                    and referrer.repository == subject.repository
                )
                if not owners_match:
                    decisions.append(
                        ReconcileDecision(
                            **base,
                            action="reject_cross_tenant_claim",
                            accepted=False,
                            reason="snapshot relation crosses tenant or repository boundary",
                            details={
                                "claim_owner": [claim.tenant_id, claim.repository],
                                "referrer_owner": [referrer.tenant_id, referrer.repository],
                                "subject_owner": [subject.tenant_id, subject.repository],
                            },
                        )
                    )
                    continue
                existing = registry.referrers.find(claim.referrer_digest)
                if existing is None:
                    registry.referrers.put(claim)
                    decisions.append(
                        ReconcileDecision(**base, action="adopt_valid_snapshot_claim", accepted=True, reason="claim matches immutable manifest and current ownership")
                    )
                elif claim.revision > existing.revision:
                    registry.referrers.put(claim)
                    decisions.append(
                        ReconcileDecision(**base, action="replace_with_newer_claim", accepted=True, reason="snapshot claim has a newer relation revision")
                    )
                else:
                    decisions.append(
                        ReconcileDecision(**base, action="keep_canonical_relation", accepted=True, reason="authoritative relation is equal or newer")
                    )
        return decisions

    def converge(
        self,
        *,
        replicas: list[ReplicaIndexSnapshot] | tuple[ReplicaIndexSnapshot, ...] = (),
        restore_sources: dict[str, Any] | None = None,
    ) -> ConvergenceResult:
        registry = self.registry
        restore_sources = restore_sources or {}
        started_perf = time.perf_counter()
        clock_start = self.clock.now_ms() if self.clock is not None else 0
        all_decisions: list[ReconcileDecision] = []
        restored: list[str] = []
        quarantined: list[str] = []
        adopted: list[str] = []

        with registry.lock:
            before = validate_registry(registry)
            self._tick("diagnose", 80)
            conflicts_before = [conflict for snapshot in replicas for conflict in analyze_replica_conflicts(registry, snapshot)]

            self._tick("reconcile_replicas", 220)
            for snapshot in replicas:
                all_decisions.extend(self.reconcile_snapshot(snapshot))

            self._tick("restore_subjects", 180)
            for issue in before.by_code(IssueCode.DANGLING_SUBJECT.value):
                digest = issue.subject_digest
                if not digest or registry.catalog.find(digest) is not None:
                    continue
                source = restore_sources.get(digest)
                if source is None:
                    continue
                if isinstance(source, tuple):
                    manifest, source_replica = source
                else:
                    manifest = source
                    source_replica = getattr(manifest, "restored_from", None) or "healthy-replica"
                registry.catalog.restore(manifest, source_replica=source_replica)
                restored.append(digest)

            self._tick("quarantine_invalid_edges", 140)
            repairable = validate_registry(registry)
            relation_ids: set[str] = set()
            for issue in repairable.issues:
                if issue.referrer_digest:
                    relation_ids.add(issue.referrer_digest)
                if issue.code == IssueCode.CYCLE.value:
                    relation_ids.update(digest for digest in issue.path[:-1] if digest != issue.path[-1] or len(issue.path) <= 2)
            for relation_id in sorted(relation_ids):
                relation = registry.referrers.find(relation_id)
                if relation is None or not relation.is_active:
                    continue
                codes = [issue.code for issue in repairable.issues if issue.referrer_digest == relation_id or relation_id in issue.path]
                reason = ",".join(sorted(set(codes))) or "invalid_relation"
                registry.referrers.quarantine(relation_id, reason=reason)
                if registry.catalog.find(relation_id) is not None:
                    registry.catalog.mark_quarantined(relation_id)
                quarantined.append(relation_id)

            self._tick("rebuild_canonical_index", 200)
            created = registry.rebuild_relations_from_manifests()
            adopted.extend(relation.referrer_digest for relation in created)
            registry.rebuild_indexes()

            self._tick("verify_convergence", 120)
            after = validate_registry(registry)
            conflicts_after = [conflict for snapshot in replicas for conflict in analyze_replica_conflicts(registry, snapshot)]

        wall_ms = max(1, int((time.perf_counter() - started_perf) * 1000))
        modeled_ms = (self.clock.now_ms() - clock_start) if self.clock is not None else wall_ms
        success = after.ok and wall_ms <= registry.config.convergence_deadline_ms and modeled_ms <= registry.config.convergence_deadline_ms
        return ConvergenceResult(
            success=success,
            wall_ms=wall_ms,
            modeled_ms=modeled_ms,
            before=before,
            after=after,
            decisions=all_decisions,
            restored_digests=restored,
            quarantined_referrers=quarantined,
            adopted_relations=adopted,
            conflicts_before=conflicts_before,
            conflicts_after=conflicts_after,
            stage_costs_ms=dict(self.stage_costs_ms),
            deadline_ms=registry.config.convergence_deadline_ms,
        )


def converge_registry(registry: ReferrerRegistry, **kwargs: Any) -> ConvergenceResult:
    return ConvergenceCoordinator(registry).converge(**kwargs)
