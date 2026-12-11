from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .clock import VirtualClock
from .gc import GarbageCollector, GCExecutionResult
from .models import (
    AttachmentKind,
    IndexEntry,
    IntegrityReport,
    Manifest,
    ManifestKind,
    Platform,
    ReferrerRelation,
    ReplicaIndexSnapshot,
    ValidatorConfig,
    digest_for_text,
)
from .performance import ReadSLOReport, evaluate_read_slo
from .reconcile import ConvergenceCoordinator, ConvergenceResult, ReconcileDecision
from .registry import MEDIA_TYPES, ReferrerRegistry

TENANT_ACME = "tenant-acme"
TENANT_GLOBEX = "tenant-globex"
REPO_APP = "app"
REPO_DOCS = "docs"
REPO_SECRET = "secret"

DEFAULT_SEED = 20261212


def task_digest(seed: int, label: str) -> str:
    return digest_for_text("oci-manifest-referrer-validator", "v1", seed, label)


@dataclass
class IncidentWorld:
    seed: int
    config: ValidatorConfig
    registry: ReferrerRegistry
    clock: VirtualClock
    ids: dict[str, str]
    timeline: list[dict[str, Any]]
    snapshot: ReplicaIndexSnapshot
    victim_manifest: Manifest
    orphan_digests: list[str]
    before_report: IntegrityReport
    conflicts_before: list[dict[str, Any]]


@dataclass
class AcceptanceReport:
    success: bool
    seed: int
    checks: dict[str, bool]
    slo: ReadSLOReport
    memory: dict[str, Any]
    convergence: ConvergenceResult
    gc_first: GCExecutionResult
    gc_resume: GCExecutionResult
    protection_audit: GCExecutionResult
    late_decisions: list[ReconcileDecision]
    timeline: list[dict[str, Any]]
    before: IntegrityReport
    after: IntegrityReport
    final_report: IntegrityReport
    counts: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "seed": self.seed,
            "checks": self.checks,
            "slo": self.slo.to_dict(),
            "memory": self.memory,
            "convergence": self.convergence.to_dict(),
            "gc": {
                "first_batch": self.gc_first.to_dict(),
                "resume_batch": self.gc_resume.to_dict(),
                "protection_audit": self.protection_audit.to_dict(),
                "total_orphans_deleted": self.gc_first.deleted + self.gc_resume.deleted,
            },
            "late_index_replay": {
                "decisions": [decision.to_dict() for decision in self.late_decisions],
                "all_rejected": all(not decision.accepted for decision in self.late_decisions),
            },
            "timeline": self.timeline,
            "before_invariants": self.before.to_dict(),
            "after_convergence_invariants": self.after.to_dict(),
            "final_invariants": self.final_report.to_dict(),
            "counts": self.counts,
        }

    def render_text(self) -> str:
        lines = [
            "OCI manifest referrer convergence acceptance",
            f"seed={self.seed} success={self.success}",
            "",
            "checks:",
        ]
        for name, passed in self.checks.items():
            lines.append(f"  [{'PASS' if passed else 'FAIL'}] {name}")
        slo = self.slo.to_dict()
        lines.extend(
            [
                "",
                "SLO:",
                f"  convergence_wall_ms={self.convergence.wall_ms} modeled_ms={self.convergence.modeled_ms} limit=3000",
                f"  read_throughput_ratio={slo['throughput_ratio']:.4f} floor={slo['throughput_floor']}",
                f"  p99_ratio={slo['p99_ratio']:.4f} limit=1+{slo['p99_overhead_limit']:.2f}",
                f"  actual_reads={slo['actual_reads']} unaffected_reads={slo['unaffected_reads']} failures={slo['actual_failures']}",
                "",
                "memory:",
                f"  total_used_bytes={self.memory['total_used_bytes']} limit_bytes={self.memory['total_limit_bytes']} within={self.memory['within_budget']}",
                f"  manifest={self.memory['manifest']['used_bytes']}/{self.memory['manifest']['limit_bytes']}",
                f"  referrer={self.memory['referrer']['used_bytes']}/{self.memory['referrer']['limit_bytes']}",
                f"  gc_queue={self.memory['gc_queue']['used_bytes']}/{self.memory['gc_queue']['limit_bytes']}",
                f"  index_cache={self.memory['index_cache']['used_bytes']}/{self.memory['index_cache']['limit_bytes']}",
                "",
                "timeline:",
            ]
        )
        for event in self.timeline:
            details = {key: value for key, value in event.items() if key not in {"t_ms", "event"}}
            detail_text = " ".join(f"{key}={value}" for key, value in details.items())
            lines.append(f"  t={event['t_ms']:>5} {event['event']} {detail_text}".rstrip())
        if not self.success:
            lines.extend(["", "failures:", *[f"  - {name}" for name, passed in self.checks.items() if not passed]])
        return "\n".join(lines)


def _image_manifest(
    digest: str,
    tenant_id: str,
    repository: str,
    platform: str,
    size_bytes: int,
    created_at_ms: int,
    *,
    subject_digest: str | None = None,
    artifact_type: str | None = None,
) -> Manifest:
    return Manifest(
        digest=digest,
        tenant_id=tenant_id,
        repository=repository,
        media_type=MEDIA_TYPES.get(artifact_type or "", "application/vnd.oci.image.manifest.v1+json"),
        kind=ManifestKind.ARTIFACT if artifact_type is not None else ManifestKind.IMAGE,
        size_bytes=size_bytes,
        platform=Platform.parse(platform),
        subject_digest=subject_digest,
        artifact_type=artifact_type,
        created_at_ms=created_at_ms,
    )


def build_incident(seed: int = DEFAULT_SEED, config: ValidatorConfig | None = None) -> IncidentWorld:
    selected_config = config or ValidatorConfig(seed=seed)
    clock = VirtualClock(start_ms=0)
    registry = ReferrerRegistry(selected_config, clock)
    timeline: list[dict[str, Any]] = []

    def D(label: str) -> str:
        return task_digest(seed, label)

    def event(name: str, **details: Any) -> None:
        clock.advance(35)
        timeline.append({"t_ms": clock.now_ms(), "event": name, **details})

    ids = {
        "old_amd": D("acme/app/v1/linux/amd64"),
        "old_arm": D("acme/app/v1/linux/arm64"),
        "old_armv7": D("acme/app/v1/linux/arm/v7"),
        "index_v1": D("acme/app/index/v1"),
        "new_amd": D("acme/app/v2/linux/amd64"),
        "new_arm": D("acme/app/v2/linux/arm64"),
        "new_armv7": D("acme/app/v2/linux/arm/v7"),
        "index_v2": D("acme/app/index/v2"),
        "docs_manifest": D("acme/docs/stable/linux/amd64"),
        "docs_signature": D("acme/docs/signature"),
        "sig_old_amd": D("referrer/signature/old-amd"),
        "sbom_old_amd": D("referrer/sbom/old-amd"),
        "victim_subject": D("acme/app/gc-victim-platform"),
        "victim_signature": D("referrer/signature/gc-victim"),
        "sig_new_amd": D("referrer/signature/new-amd"),
        "sbom_new_amd": D("referrer/sbom/new-amd"),
        "att_new_arm": D("referrer/attestation/new-arm64"),
        "att_new_armv7": D("referrer/attestation/new-armv7"),
        "att_index_v2": D("referrer/attestation/index-v2"),
        "retired_sbom": D("referrer/sbom/retired/new-amd"),
        "misbound_signature": D("referrer/signature/misbound-current-amd"),
        "cross_tenant_attestation": D("globex/secret/cross-tenant-attestation"),
        "cycle_a": D("relation-cycle-a"),
        "cycle_b": D("relation-cycle-b"),
        "stale_rogue": D("replica-stale/rogue-index-claim"),
        "stale_extra": D("replica-stale/extra-valid-claim"),
    }
    orphan_digests = [D(f"true-orphan-manifest/{index:03d}") for index in range(32)]
    ids.update({f"orphan_{index:03d}": digest for index, digest in enumerate(orphan_digests)})

    old_platforms = [
        ("linux/amd64", ids["old_amd"], 18_400_000, 1),
        ("linux/arm64", ids["old_arm"], 22_800_000, 2),
        ("linux/arm/v7", ids["old_armv7"], 14_200_000, 3),
    ]
    new_platforms = [
        ("linux/amd64", ids["new_amd"], 20_100_000, 11),
        ("linux/arm64", ids["new_arm"], 24_600_000, 12),
        ("linux/arm/v7", ids["new_armv7"], 15_700_000, 13),
    ]

    registry.add_manifest(
        Manifest(
            digest=ids["index_v1"],
            tenant_id=TENANT_ACME,
            repository=REPO_APP,
            media_type="application/vnd.oci.image.index.v1+json",
            kind=ManifestKind.INDEX,
            size_bytes=4096,
            created_at_ms=clock.now_ms(),
        )
    )
    for platform, digest, size, seq in old_platforms:
        registry.add_manifest(_image_manifest(digest, TENANT_ACME, REPO_APP, platform, size, clock.now_ms()))
        registry.add_index_entry(IndexEntry(ids["index_v1"], Platform.parse(platform), digest, seq=seq))

    registry.put_tag(TENANT_ACME, REPO_APP, "v1", ids["index_v1"], reason="release-v1")
    registry.put_tag(TENANT_ACME, REPO_APP, "latest", ids["index_v1"], reason="initial-latest-on-v1")
    event("healthy_v1_multiarch_topology", index=ids["index_v1"], platforms=[item[0] for item in old_platforms])

    registry.add_manifest(
        Manifest(
            digest=ids["docs_manifest"],
            tenant_id=TENANT_ACME,
            repository=REPO_DOCS,
            media_type="application/vnd.oci.image.manifest.v1+json",
            kind=ManifestKind.IMAGE,
            size_bytes=5_200_000,
            platform=Platform.parse("linux/amd64"),
            created_at_ms=clock.now_ms(),
        )
    )
    registry.put_tag(TENANT_ACME, REPO_DOCS, "stable", ids["docs_manifest"], reason="unaffected-repository")
    registry.attach_referrer(
        digest=ids["docs_signature"],
        tenant_id=TENANT_ACME,
        repository=REPO_DOCS,
        artifact_type=AttachmentKind.SIGNATURE.value,
        subject_digest=ids["docs_manifest"],
        created_at_ms=clock.now_ms(),
    )
    event("unaffected_docs_repository_ready", tag="stable", digest=ids["docs_manifest"])

    registry.attach_referrer(
        digest=ids["sig_old_amd"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        artifact_type=AttachmentKind.SIGNATURE.value,
        subject_digest=ids["old_amd"],
        created_at_ms=clock.now_ms(),
    )
    registry.attach_referrer(
        digest=ids["sbom_old_amd"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        artifact_type=AttachmentKind.SBOM.value,
        subject_digest=ids["old_amd"],
        created_at_ms=clock.now_ms(),
    )
    event("legacy_platform_referrers_written", subject=ids["old_amd"], attachments=[ids["sig_old_amd"], ids["sbom_old_amd"]])

    victim_manifest = _image_manifest(
        ids["victim_subject"], TENANT_ACME, REPO_APP, "linux/amd64", 9_100_000, clock.now_ms()
    )
    registry.add_manifest(victim_manifest)
    registry.attach_referrer(
        digest=ids["victim_signature"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        artifact_type=AttachmentKind.SIGNATURE.value,
        subject_digest=ids["victim_subject"],
        created_at_ms=clock.now_ms(),
    )
    event("referrer_protected_subject_prepared", subject=ids["victim_subject"], referrer=ids["victim_signature"])

    registry.add_manifest(
        Manifest(
            digest=ids["index_v2"],
            tenant_id=TENANT_ACME,
            repository=REPO_APP,
            media_type="application/vnd.oci.image.index.v1+json",
            kind=ManifestKind.INDEX,
            size_bytes=4096,
            created_at_ms=clock.now_ms(),
        )
    )
    for platform, digest, size, seq in new_platforms:
        registry.add_manifest(_image_manifest(digest, TENANT_ACME, REPO_APP, platform, size, clock.now_ms()))
        registry.add_index_entry(IndexEntry(ids["index_v2"], Platform.parse(platform), digest, seq=seq))

    clock.advance(120)
    registry.put_tag(TENANT_ACME, REPO_APP, "latest", ids["index_v2"], reason="multiarch-index-rollout")
    registry.put_tag(TENANT_ACME, REPO_APP, "v2", ids["index_v2"], reason="release-v2")
    event(
        "tag_moved_to_new_multiarch_index",
        tag="latest",
        from_digest=ids["index_v1"],
        to_digest=ids["index_v2"],
        current_amd64=ids["new_amd"],
        old_amd64=ids["old_amd"],
    )

    registry.attach_platform_referrer(
        digest=ids["sig_new_amd"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        tag="latest",
        platform="linux/amd64",
        artifact_type=AttachmentKind.SIGNATURE.value,
        created_at_ms=clock.now_ms(),
    )
    registry.attach_platform_referrer(
        digest=ids["sbom_new_amd"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        tag="latest",
        platform="linux/amd64",
        artifact_type=AttachmentKind.SBOM.value,
        created_at_ms=clock.now_ms(),
    )
    registry.attach_platform_referrer(
        digest=ids["att_new_arm"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        tag="latest",
        platform="linux/arm64",
        artifact_type=AttachmentKind.ATTESTATION.value,
        created_at_ms=clock.now_ms(),
    )
    registry.attach_platform_referrer(
        digest=ids["att_new_armv7"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        tag="latest",
        platform="linux/arm/v7",
        artifact_type=AttachmentKind.ATTESTATION.value,
        created_at_ms=clock.now_ms(),
    )
    registry.attach_referrer(
        digest=ids["att_index_v2"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        artifact_type=AttachmentKind.ATTESTATION.value,
        subject_digest=ids["index_v2"],
        created_at_ms=clock.now_ms(),
    )
    event("correct_platform_scoped_referrers_written", index=ids["index_v2"])

    registry.attach_referrer(
        digest=ids["retired_sbom"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        artifact_type=AttachmentKind.SBOM.value,
        subject_digest=ids["new_amd"],
        created_at_ms=clock.now_ms(),
    )
    retired_seq = registry.remove_attachment(ids["retired_sbom"], reason="user-revoked-sbom")
    event("authoritative_relation_tombstoned", referrer=ids["retired_sbom"], subject=ids["new_amd"], sequence=retired_seq)

    legacy_tag_targets = {tag.target_digest for tag in registry.tags.list_tags()}
    if ids["victim_subject"] not in legacy_tag_targets:
        registry.catalog.mark_deleted(
            ids["victim_subject"],
            reason="legacy-gc-tag-only-scan-missed-referrer-index",
            run_id="legacy-gc-1",
        )
    event(
        "legacy_gc_deleted_referenced_subject",
        subject=ids["victim_subject"],
        referrer=ids["victim_signature"],
        failure="GC scanned tags but not active referrer closure",
    )

    misbound_manifest = _image_manifest(
        ids["misbound_signature"],
        TENANT_ACME,
        REPO_APP,
        "linux/amd64",
        2048,
        clock.now_ms(),
        subject_digest=ids["old_amd"],
        artifact_type=AttachmentKind.SIGNATURE.value,
    )
    registry.add_manifest(misbound_manifest)
    registry.referrers.put(
        ReferrerRelation(
            referrer_digest=ids["misbound_signature"],
            subject_digest=ids["old_amd"],
            tenant_id=TENANT_ACME,
            repository=REPO_APP,
            artifact_type=AttachmentKind.SIGNATURE.value,
            revision=registry.next_sequence(),
            created_at_ms=clock.now_ms(),
            updated_at_ms=clock.now_ms(),
            routing_index_digest=ids["index_v2"],
            routing_platform="linux/amd64",
            reason="legacy_stale_platform_resolution",
        )
    )
    event(
        "multiarch_referrer_hung_on_old_platform",
        referrer=ids["misbound_signature"],
        routing_index=ids["index_v2"],
        routing_platform="linux/amd64",
        actual_subject=ids["old_amd"],
        current_platform_target=ids["new_amd"],
    )

    cross_manifest = _image_manifest(
        ids["cross_tenant_attestation"],
        TENANT_GLOBEX,
        REPO_SECRET,
        "linux/amd64",
        2048,
        clock.now_ms(),
        subject_digest=ids["new_amd"],
        artifact_type=AttachmentKind.ATTESTATION.value,
    )
    registry.add_manifest(cross_manifest)
    registry.referrers.put(
        ReferrerRelation(
            referrer_digest=ids["cross_tenant_attestation"],
            subject_digest=ids["new_amd"],
            tenant_id=TENANT_GLOBEX,
            repository=REPO_SECRET,
            artifact_type=AttachmentKind.ATTESTATION.value,
            revision=registry.next_sequence(),
            created_at_ms=clock.now_ms(),
            updated_at_ms=clock.now_ms(),
        )
    )
    event("cross_tenant_relation_injected", referrer=ids["cross_tenant_attestation"], subject=ids["new_amd"])

    cycle_a_manifest = Manifest(
        digest=ids["cycle_a"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        media_type=MEDIA_TYPES[AttachmentKind.GENERIC.value],
        kind=ManifestKind.ARTIFACT,
        size_bytes=1024,
        subject_digest=ids["cycle_b"],
        artifact_type=AttachmentKind.GENERIC.value,
        created_at_ms=clock.now_ms(),
    )
    cycle_b_manifest = Manifest(
        digest=ids["cycle_b"],
        tenant_id=TENANT_ACME,
        repository=REPO_APP,
        media_type=MEDIA_TYPES[AttachmentKind.GENERIC.value],
        kind=ManifestKind.ARTIFACT,
        size_bytes=1024,
        subject_digest=ids["cycle_a"],
        artifact_type=AttachmentKind.GENERIC.value,
        created_at_ms=clock.now_ms(),
    )
    registry.add_manifest(cycle_a_manifest)
    registry.add_manifest(cycle_b_manifest)
    for referrer, subject in [(ids["cycle_a"], ids["cycle_b"]), (ids["cycle_b"], ids["cycle_a"])]:
        registry.referrers.put(
            ReferrerRelation(
                referrer_digest=referrer,
                subject_digest=subject,
                tenant_id=TENANT_ACME,
                repository=REPO_APP,
                artifact_type=AttachmentKind.GENERIC.value,
                revision=registry.next_sequence(),
                created_at_ms=clock.now_ms(),
                updated_at_ms=clock.now_ms(),
            )
        )
    event("cyclic_relation_chain_injected", cycle=[ids["cycle_a"], ids["cycle_b"]])

    stale_rogue_manifest = _image_manifest(
        ids["stale_rogue"],
        TENANT_ACME,
        REPO_APP,
        "linux/amd64",
        1024,
        clock.now_ms(),
        subject_digest=ids["old_amd"],
        artifact_type=AttachmentKind.SIGNATURE.value,
    )
    stale_extra_manifest = _image_manifest(
        ids["stale_extra"],
        TENANT_ACME,
        REPO_APP,
        "linux/amd64",
        1024,
        clock.now_ms(),
        subject_digest=ids["new_amd"],
        artifact_type=AttachmentKind.SIGNATURE.value,
    )
    registry.add_manifest(stale_rogue_manifest)
    registry.add_manifest(stale_extra_manifest)

    snapshot = ReplicaIndexSnapshot(
        replica_id="replica-stale-01",
        revision=12,
        generated_at_ms=clock.now_ms(),
        relations=[
            ReferrerRelation(
                referrer_digest=ids["retired_sbom"],
                subject_digest=ids["new_amd"],
                tenant_id=TENANT_ACME,
                repository=REPO_APP,
                artifact_type=AttachmentKind.SBOM.value,
                revision=12,
                created_at_ms=1_000,
                updated_at_ms=1_000,
            ),
            ReferrerRelation(
                referrer_digest=ids["stale_rogue"],
                subject_digest=ids["new_amd"],
                tenant_id=TENANT_ACME,
                repository=REPO_APP,
                artifact_type=AttachmentKind.SIGNATURE.value,
                revision=12,
                created_at_ms=1_000,
                updated_at_ms=1_000,
            ),
            ReferrerRelation(
                referrer_digest=ids["stale_extra"],
                subject_digest=ids["new_amd"],
                tenant_id=TENANT_ACME,
                repository=REPO_APP,
                artifact_type=AttachmentKind.SIGNATURE.value,
                revision=12,
                created_at_ms=1_000,
                updated_at_ms=1_000,
            ),
        ],
    )
    registry.restore_replica_index(snapshot)
    event(
        "replica_restored_expired_referrer_index",
        replica=snapshot.replica_id,
        revision=snapshot.revision,
        same_subject=ids["new_amd"],
        stale_claims=[item.referrer_digest for item in snapshot.relations],
    )

    for index, digest in enumerate(orphan_digests):
        registry.add_manifest(
            _image_manifest(digest, TENANT_ACME, REPO_APP, "linux/amd64", 1_048_576, clock.now_ms())
        )
    event("true_unreferenced_manifests_prepared", count=len(orphan_digests), bytes=len(orphan_digests) * 1_048_576)

    before_report = registry.verify_invariants()
    from .reconcile import analyze_replica_conflicts

    conflicts_before = analyze_replica_conflicts(registry, snapshot)
    event("corrupted_state_diagnosed", issue_codes=sorted(before_report.codes()), conflict_subjects=len(conflicts_before))

    return IncidentWorld(
        seed=seed,
        config=selected_config,
        registry=registry,
        clock=clock,
        ids=ids,
        timeline=timeline,
        snapshot=snapshot,
        victim_manifest=victim_manifest,
        orphan_digests=orphan_digests,
        before_report=before_report,
        conflicts_before=conflicts_before,
    )


def run_acceptance(seed: int = DEFAULT_SEED, config: ValidatorConfig | None = None) -> AcceptanceReport:
    world = build_incident(seed=seed, config=config)
    registry = world.registry
    ids = world.ids
    coordinator = ConvergenceCoordinator(registry, world.clock)

    result = coordinator.converge(
        replicas=[world.snapshot],
        restore_sources={ids["victim_subject"]: (world.victim_manifest, "replica-stale-01")},
    )
    world.timeline.append(
        {
            "t_ms": world.clock.now_ms(),
            "event": "convergence_completed",
            "wall_ms": result.wall_ms,
            "modeled_ms": result.modeled_ms,
            "restored": result.restored_digests,
            "quarantined": result.quarantined_referrers,
        }
    )

    late_snapshot = ReplicaIndexSnapshot(
        replica_id="replica-stale-01-delayed",
        revision=9,
        generated_at_ms=world.clock.now_ms(),
        relations=[
            ReferrerRelation(
                referrer_digest=ids["retired_sbom"],
                subject_digest=ids["new_amd"],
                tenant_id=TENANT_ACME,
                repository=REPO_APP,
                artifact_type=AttachmentKind.SBOM.value,
                revision=9,
                created_at_ms=900,
                updated_at_ms=900,
            )
        ],
    )
    late_decisions = coordinator.reconcile_snapshot(late_snapshot)
    registry.rebuild_indexes()
    after_late_report = registry.verify_invariants()
    world.timeline.append(
        {
            "t_ms": world.clock.now_ms(),
            "event": "delayed_index_replay_rejected",
            "decisions": [decision.reason for decision in late_decisions],
        }
    )

    gc = GarbageCollector(registry)
    gc_first = gc.run("gc-post-convergence", candidate_digests=world.orphan_digests, batch_size=16)
    gc_resume = gc.resume("gc-post-convergence", batch_size=64)
    world.timeline.append(
        {
            "t_ms": world.clock.now_ms(),
            "event": "safe_gc_reclaimed_only_true_orphans",
            "first_deleted": gc_first.deleted,
            "resume_deleted": gc_resume.deleted,
            "total": gc_first.deleted + gc_resume.deleted,
        }
    )

    protected_digest_list = [
        ids["index_v1"],
        ids["old_amd"],
        ids["old_arm"],
        ids["old_armv7"],
        ids["index_v2"],
        ids["new_amd"],
        ids["new_arm"],
        ids["new_armv7"],
        ids["docs_manifest"],
        ids["victim_subject"],
        ids["sig_old_amd"],
        ids["sbom_old_amd"],
        ids["victim_signature"],
        ids["sig_new_amd"],
        ids["sbom_new_amd"],
        ids["att_new_arm"],
        ids["att_new_armv7"],
        ids["att_index_v2"],
        ids["docs_signature"],
        ids["stale_extra"],
        ids["stale_rogue"],
    ]
    protection_audit = gc.run("gc_protection_audit", candidate_digests=protected_digest_list, batch_size=128)
    final_report = registry.verify_invariants()

    read_targets = [
        ids["index_v2"],
        ids["new_amd"],
        ids["new_arm"],
        ids["new_armv7"],
        ids["index_v1"],
        ids["old_amd"],
        ids["victim_subject"],
        ids["docs_manifest"],
    ]
    actual_reads = 0
    unaffected_reads = 0
    read_failures = 0
    for index in range(240):
        digest = read_targets[index % len(read_targets)]
        try:
            manifest = registry.read_manifest(digest)
            actual_reads += 1
            if digest == ids["docs_manifest"] or (manifest.tenant_id == TENANT_ACME and manifest.repository == REPO_DOCS):
                unaffected_reads += 1
        except Exception:
            read_failures += 1
    for _ in range(60):
        try:
            registry.read_manifest(ids["docs_manifest"], tenant_id=TENANT_ACME, repository=REPO_DOCS)
            actual_reads += 1
            unaffected_reads += 1
        except Exception:
            read_failures += 1

    slo = evaluate_read_slo(
        world.config,
        seed=seed,
        actual_reads=actual_reads,
        unaffected_reads=unaffected_reads,
        actual_failures=read_failures,
    )
    memory = registry.memory_report()

    latest_tag = registry.tags.get(TENANT_ACME, REPO_APP, "latest")
    v1_tag = registry.tags.get(TENANT_ACME, REPO_APP, "v1")
    docs_tag = registry.tags.get(TENANT_ACME, REPO_DOCS, "stable")
    tag_history = registry.tags.history_list()
    latest_move = [entry for entry in tag_history if entry.tag == "latest" and entry.to_digest == ids["index_v2"]]
    canonical_new_view = registry.referrers.index_view(ids["new_amd"])
    canonical_new_refs = {entry.referrer_digest for entry in canonical_new_view.entries} if canonical_new_view else set()
    canonical_old_view = registry.referrers.index_view(ids["old_amd"])
    canonical_old_refs = {entry.referrer_digest for entry in canonical_old_view.entries} if canonical_old_view else set()

    key_presence = {digest: registry.catalog.exists(digest) for digest in protected_digest_list}
    before_codes = world.before_report.codes()
    final_codes = final_report.codes()
    after_codes = result.after.codes()
    late_ok = after_late_report.ok
    late_rejected = all(not decision.accepted for decision in late_decisions) and len(late_decisions) == 1
    stale_decisions = result.decisions
    stale_rejected_count = sum(1 for decision in stale_decisions if not decision.accepted)
    stale_accepted_count = sum(1 for decision in stale_decisions if decision.accepted)
    platform_relations = [
        relation
        for relation in registry.referrers.active_relations()
        if relation.routing_index_digest is not None
    ]
    platform_mapping_ok = all(
        registry.indexes.get_entry(relation.routing_index_digest, relation.routing_platform or "") is not None
        and registry.indexes.get_entry(relation.routing_index_digest, relation.routing_platform or "").manifest_digest
        == relation.subject_digest
        for relation in platform_relations
    )

    expected_before = {
        "dangling_subject",
        "platform_binding_mismatch",
        "cross_tenant",
        "cyclic_relation",
    }
    forbidden_final = {
        "dangling_subject",
        "dangling_referrer",
        "cross_tenant",
        "cyclic_relation",
        "platform_binding_mismatch",
        "missing_index_child",
        "missing_tag_target",
    }
    checks = {
        "incident_reproduces_all_fault_classes": expected_before.issubset(before_codes),
        "convergence_final_invariants_clean": result.success and result.after.ok and final_report.ok and late_ok,
        "reachable_referrers_bound_to_existing_subjects": not (after_codes & {"dangling_subject", "dangling_referrer"}),
        "gc_preserves_every_referenced_manifest": all(key_presence.values()) and protection_audit.deleted == 0 and protection_audit.skipped_protected == len(protected_digest_list),
        "tag_move_keeps_historical_digest_identity": latest_tag.target_digest == ids["index_v2"]
        and v1_tag.target_digest == ids["index_v1"]
        and bool(latest_move)
        and registry.catalog.get(ids["index_v1"]).digest == ids["index_v1"]
        and registry.referrers.find(ids["sig_old_amd"]) is not None,
        "multiarch_platforms_use_distinct_correct_attachments": platform_mapping_ok
        and ids["sig_new_amd"] in canonical_new_refs
        and ids["sbom_new_amd"] in canonical_new_refs
        and ids["att_new_arm"] not in canonical_new_refs
        and ids["att_new_armv7"] not in canonical_new_refs
        and ids["misbound_signature"] not in canonical_new_refs
        and registry.referrers.find(ids["misbound_signature"]).status.value == "quarantined"
        and ids["stale_rogue"] in canonical_old_refs,
        "stale_replica_index_reconciled_to_one_canonical_graph": stale_rejected_count >= 2
        and stale_accepted_count >= 1
        and result.restored_digests == [ids["victim_subject"]]
        and not (final_codes & forbidden_final),
        "delayed_index_cannot_rebuild_tombstoned_relation": late_rejected
        and registry.referrers.find(ids["retired_sbom"]) is None
        and registry.catalog.is_tombstoned(ids["retired_sbom"]),
        "no_dangling_cross_tenant_or_cycle_ownership": not (final_codes & forbidden_final),
        "convergence_completes_within_3_seconds": result.within_deadline and result.wall_ms <= world.config.convergence_deadline_ms,
        "normal_manifest_read_throughput_at_least_80_percent": slo.throughput_pass,
        "normal_manifest_read_p99_increase_at_most_15_percent": slo.p99_pass,
        "manifest_referrer_gc_cache_memory_have_hard_limits": memory["within_budget"],
        "unaffected_repository_keeps_serving_reads": read_failures == 0
        and unaffected_reads >= 60
        and docs_tag.target_digest == ids["docs_manifest"]
        and registry.read_manifest(ids["docs_manifest"], tenant_id=TENANT_ACME, repository=REPO_DOCS).digest == ids["docs_manifest"],
        "safe_gc_reclaims_only_known_orphans": gc_first.deleted + gc_resume.deleted == len(world.orphan_digests)
        and set(gc_first.deleted_digests + gc_resume.deleted_digests) == set(world.orphan_digests),
    }
    success = all(checks.values()) and slo.pass_ and memory["within_budget"] and result.success
    counts = {
        "manifests_active": len(registry.catalog.active()),
        "tags": len(registry.tags.list_tags()),
        "multiarch_entries": len(registry.indexes._entries),
        "active_relations": len(registry.referrers.active_relations()),
        "quarantined_relations": len(result.quarantined_referrers),
        "snapshot_claims": len(world.snapshot.relations),
        "stale_decisions_rejected": stale_rejected_count,
        "stale_decisions_accepted": stale_accepted_count,
        "orphans_deleted": gc_first.deleted + gc_resume.deleted,
        "protected_audit_skipped": protection_audit.skipped_protected,
        "actual_reads": actual_reads,
        "unaffected_reads": unaffected_reads,
        "read_failures": read_failures,
        "memory_total_used_bytes": memory["total_used_bytes"],
    }
    return AcceptanceReport(
        success=success,
        seed=seed,
        checks=checks,
        slo=slo,
        memory=memory,
        convergence=result,
        gc_first=gc_first,
        gc_resume=gc_resume,
        protection_audit=protection_audit,
        late_decisions=late_decisions,
        timeline=world.timeline,
        before=world.before_report,
        after=result.after,
        final_report=final_report,
        counts=counts,
    )
