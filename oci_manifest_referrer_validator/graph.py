from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any

from .models import IntegrityIssue, IntegrityReport, IssueCode, ManifestKind, Platform

if TYPE_CHECKING:
    from .registry import ReferrerRegistry


def build_reference_edges(registry: "ReferrerRegistry") -> dict[str, set[str]]:
    """Build directed ownership edges.

    Index edges point from a multi-arch index to its platform manifests.
    Referrer edges point from an attachment manifest to its subject.
    """
    edges: dict[str, set[str]] = defaultdict(set)
    for entry in registry.indexes._entries.values():  # package-internal catalog view
        edges[entry.index_digest].add(entry.manifest_digest)
    for relation in registry.referrers.active_relations():
        edges[relation.referrer_digest].add(relation.subject_digest)
    return edges


def protection_seeds(registry: "ReferrerRegistry") -> set[str]:
    seeds: set[str] = set()
    for tag in registry.tags.list_tags():
        seeds.add(tag.target_digest)
    # The referrer index lists every attachment digest. Those attachment
    # manifests are roots that lead to their subjects through subject edges.
    for relation in registry.referrers.active_relations():
        seeds.add(relation.referrer_digest)
    return seeds


def protected_digests(registry: "ReferrerRegistry") -> set[str]:
    """Return every manifest reachable from current tags or live referrer index entries."""
    edges = build_reference_edges(registry)
    visited: set[str] = set()
    pending = list(protection_seeds(registry))
    while pending:
        digest = pending.pop()
        if digest in visited:
            continue
        visited.add(digest)
        pending.extend(edges.get(digest, set()) - visited)
    return visited


def is_protected(registry: "ReferrerRegistry", digest: str) -> bool:
    return digest in protected_digests(registry)


def find_cycles(edges: dict[str, set[str]]) -> list[list[str]]:
    color: dict[str, int] = defaultdict(int)
    cycles: list[list[str]] = []
    reported: set[tuple[str, ...]] = set()

    def dfs(node: str, path: list[str], position: dict[str, int]) -> None:
        color[node] = 1
        position[node] = len(path)
        path.append(node)
        for neighbor in sorted(edges.get(node, set())):
            if color[neighbor] == 0:
                dfs(neighbor, path, position)
            elif color[neighbor] == 1 and neighbor in position:
                cycle = path[position[neighbor]:] + [neighbor]
                canonical = tuple(sorted(cycle[:-1]))
                if canonical not in reported:
                    reported.add(canonical)
                    cycles.append(cycle)
        path.pop()
        position.pop(node, None)
        color[node] = 2

    for node in sorted(edges):
        if color[node] == 0:
            dfs(node, [], {})
    return cycles


def referrer_subject_edges(registry: "ReferrerRegistry") -> dict[str, set[str]]:
    edges: dict[str, set[str]] = defaultdict(set)
    for relation in registry.referrers.active_relations():
        edges[relation.referrer_digest].add(relation.subject_digest)
    return edges


def path_exists(edges: dict[str, set[str]], start: str, target: str) -> bool:
    if start == target:
        return True
    seen: set[str] = set()
    pending = [start]
    while pending:
        node = pending.pop()
        if node in seen:
            continue
        seen.add(node)
        if node == target:
            return True
        pending.extend(edges.get(node, set()) - seen)
    return False


def would_create_relation_cycle(registry: "ReferrerRegistry", referrer_digest: str, subject_digest: str) -> bool:
    # Adding referrer -> subject creates a cycle iff subject can already reach referrer.
    return path_exists(referrer_subject_edges(registry), subject_digest, referrer_digest)


def _issue(
    code: IssueCode,
    message: str,
    *,
    subject_digest: str | None = None,
    referrer_digest: str | None = None,
    tenant_id: str | None = None,
    repository: str | None = None,
    path: list[str] | None = None,
    details: dict[str, Any] | None = None,
) -> IntegrityIssue:
    return IntegrityIssue(
        code=code.value,
        message=message,
        subject_digest=subject_digest,
        referrer_digest=referrer_digest,
        tenant_id=tenant_id,
        repository=repository,
        path=path or [],
        details=details or {},
    )


def validate_registry(registry: "ReferrerRegistry") -> IntegrityReport:
    report = IntegrityReport()
    catalog = registry.catalog
    referrer_store = registry.referrers

    for tag in registry.tags.list_tags():
        target = catalog.find(tag.target_digest)
        if target is None:
            report.issues.append(
                _issue(
                    IssueCode.MISSING_TAG_TARGET,
                    f"tag {tag.key.value} points to missing manifest {tag.target_digest}",
                    subject_digest=tag.target_digest,
                    tenant_id=tag.tenant_id,
                    repository=tag.repository,
                    path=["tags", tag.key.value],
                )
            )
            continue
        if target.tenant_id != tag.tenant_id or target.repository != tag.repository:
            report.issues.append(
                _issue(
                    IssueCode.CROSS_TENANT,
                    f"tag {tag.key.value} crosses repository ownership",
                    subject_digest=tag.target_digest,
                    tenant_id=tag.tenant_id,
                    repository=tag.repository,
                    details={"manifest_tenant": target.tenant_id, "manifest_repository": target.repository},
                )
            )

    for entry in registry.indexes._entries.values():
        child = catalog.find(entry.manifest_digest)
        index_manifest = catalog.find(entry.index_digest)
        if child is None:
            report.issues.append(
                _issue(
                    IssueCode.MISSING_INDEX_CHILD,
                    f"index {entry.index_digest} platform {entry.platform.key} points to missing manifest {entry.manifest_digest}",
                    subject_digest=entry.manifest_digest,
                    referrer_digest=entry.index_digest,
                    path=["indexes", entry.index_digest, entry.platform.key],
                )
            )
        elif index_manifest is not None and (
            child.tenant_id != index_manifest.tenant_id or child.repository != index_manifest.repository
        ):
            report.issues.append(
                _issue(
                    IssueCode.CROSS_TENANT,
                    f"multi-arch entry {entry.platform.key} crosses tenant/repository boundary",
                    subject_digest=child.digest,
                    referrer_digest=entry.index_digest,
                    tenant_id=index_manifest.tenant_id,
                    repository=index_manifest.repository,
                )
            )

    subject_edges: dict[str, set[str]] = defaultdict(set)
    for relation in referrer_store.active_relations():
        referrer = catalog.find(relation.referrer_digest)
        subject = catalog.find(relation.subject_digest)
        if referrer is None:
            report.issues.append(
                _issue(
                    IssueCode.DANGLING_REFERRER,
                    f"referrer index lists missing attachment {relation.referrer_digest}",
                    subject_digest=relation.subject_digest,
                    referrer_digest=relation.referrer_digest,
                    tenant_id=relation.tenant_id,
                    repository=relation.repository,
                )
            )
        if subject is None:
            report.issues.append(
                _issue(
                    IssueCode.DANGLING_SUBJECT,
                    f"referrer {relation.referrer_digest} points to deleted/missing subject {relation.subject_digest}",
                    subject_digest=relation.subject_digest,
                    referrer_digest=relation.referrer_digest,
                    tenant_id=relation.tenant_id,
                    repository=relation.repository,
                )
            )
        if referrer is not None and subject is not None:
            owners = {
                "relation": (relation.tenant_id, relation.repository),
                "referrer": (referrer.tenant_id, referrer.repository),
                "subject": (subject.tenant_id, subject.repository),
            }
            if len(set(owners.values())) != 1:
                report.issues.append(
                    _issue(
                        IssueCode.CROSS_TENANT,
                        f"referrer chain crosses tenant/repository boundary: {owners}",
                        subject_digest=relation.subject_digest,
                        referrer_digest=relation.referrer_digest,
                        tenant_id=relation.tenant_id,
                        repository=relation.repository,
                        details={"owners": {key: list(value) for key, value in owners.items()}},
                    )
                )
            subject_edges[relation.referrer_digest].add(relation.subject_digest)

            if relation.routing_index_digest is not None:
                index_manifest = catalog.find(relation.routing_index_digest)
                expected_platform = relation.routing_platform or (subject.platform.key if subject.platform else None)
                if index_manifest is None or index_manifest.kind is not ManifestKind.INDEX:
                    report.issues.append(
                        _issue(
                            IssueCode.PLATFORM_BINDING,
                            f"routing index {relation.routing_index_digest} for referrer {relation.referrer_digest} is not an existing index",
                            subject_digest=relation.subject_digest,
                            referrer_digest=relation.referrer_digest,
                            details={"routing_platform": expected_platform},
                        )
                    )
                elif expected_platform is None:
                    report.issues.append(
                        _issue(
                            IssueCode.PLATFORM_BINDING,
                            f"platform-scoped referrer {relation.referrer_digest} has no platform",
                            subject_digest=relation.subject_digest,
                            referrer_digest=relation.referrer_digest,
                        )
                    )
                else:
                    entry = registry.indexes.get_entry(relation.routing_index_digest, expected_platform)
                    if entry is None or entry.manifest_digest != relation.subject_digest:
                        actual = entry.manifest_digest if entry else None
                        report.issues.append(
                            _issue(
                                IssueCode.PLATFORM_BINDING,
                                f"referrer {relation.referrer_digest} is bound to {relation.subject_digest}, "
                                f"but current index {relation.routing_index_digest}/{expected_platform} points to {actual}",
                                subject_digest=relation.subject_digest,
                                referrer_digest=relation.referrer_digest,
                                details={
                                    "routing_index": relation.routing_index_digest,
                                    "platform": expected_platform,
                                    "index_target": actual,
                                },
                            )
                        )
                    elif subject.platform is not None and subject.platform.key != expected_platform:
                        report.issues.append(
                            _issue(
                                IssueCode.PLATFORM_BINDING,
                                f"subject platform {subject.platform.key} does not match routing platform {expected_platform}",
                                subject_digest=relation.subject_digest,
                                referrer_digest=relation.referrer_digest,
                            )
                        )

    for cycle in find_cycles(subject_edges):
        report.issues.append(
            _issue(
                IssueCode.CYCLE,
                f"cyclic referrer ownership detected: {' -> '.join(cycle)}",
                referrer_digest=cycle[0],
                path=cycle,
                details={"cycle": cycle},
            )
        )

    return report


def platform_matches(value: str | Platform | None, manifest: Manifest) -> bool:
    parsed = Platform.parse(value)
    return manifest.platform is not None and parsed is not None and manifest.platform.key == parsed.key
