from __future__ import annotations

from oci_manifest_referrer_validator.clock import VirtualClock
from oci_manifest_referrer_validator.models import (
    IndexEntry,
    Manifest,
    ManifestKind,
    Platform,
    ValidatorConfig,
    digest_for_text,
)
from oci_manifest_referrer_validator.registry import MEDIA_TYPES, ReferrerRegistry

TENANT = "tenant-test"
REPOSITORY = "repo-test"


def digest(label: str) -> str:
    return digest_for_text("oci-referrer-test", label)


def make_registry(**config_overrides: object) -> ReferrerRegistry:
    config = ValidatorConfig(**config_overrides) if config_overrides else ValidatorConfig()  # type: ignore[arg-type]
    return ReferrerRegistry(config, VirtualClock(start_ms=1_000))


def add_manifest(
    registry: ReferrerRegistry,
    manifest_digest: str,
    *,
    tenant_id: str = TENANT,
    repository: str = REPOSITORY,
    kind: ManifestKind = ManifestKind.IMAGE,
    platform: str | None = "linux/amd64",
    size_bytes: int = 256,
    subject_digest: str | None = None,
    artifact_type: str | None = None,
) -> Manifest:
    media_type = (
        "application/vnd.oci.image.index.v1+json"
        if kind is ManifestKind.INDEX
        else MEDIA_TYPES.get(artifact_type or "", "application/vnd.oci.image.manifest.v1+json")
    )
    manifest = Manifest(
        digest=manifest_digest,
        tenant_id=tenant_id,
        repository=repository,
        media_type=media_type,
        kind=kind,
        size_bytes=size_bytes,
        platform=Platform.parse(platform),
        subject_digest=subject_digest,
        artifact_type=artifact_type,
        created_at_ms=registry.now_ms(),
    )
    return registry.add_manifest(manifest)


def add_multiarch_index(
    registry: ReferrerRegistry,
    index_digest: str,
    platforms: list[tuple[str, str]],
    *,
    tenant_id: str = TENANT,
    repository: str = REPOSITORY,
) -> str:
    add_manifest(
        registry,
        index_digest,
        tenant_id=tenant_id,
        repository=repository,
        kind=ManifestKind.INDEX,
        platform=None,
        size_bytes=4096,
    )
    for sequence, (platform, child_digest) in enumerate(platforms, start=1):
        add_manifest(
            registry,
            child_digest,
            tenant_id=tenant_id,
            repository=repository,
            platform=platform,
            size_bytes=1024 * (sequence + 1),
        )
        registry.add_index_entry(IndexEntry(index_digest, Platform.parse(platform), child_digest, seq=sequence))
    return index_digest
