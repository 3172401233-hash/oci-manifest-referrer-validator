from __future__ import annotations

from typing import Any


class ReferrerValidatorError(Exception):
    code = "registry_error"

    def __init__(self, message: str, *, code: str | None = None, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code
        self.details = details or {}


class DigestError(ReferrerValidatorError):
    code = "digest_invalid"


class ManifestNotFound(ReferrerValidatorError):
    code = "manifest_not_found"


class ManifestTombstoned(ReferrerValidatorError):
    code = "manifest_tombstoned"


class RelationNotFound(ReferrerValidatorError):
    code = "relation_not_found"


class TenantIsolationError(ReferrerValidatorError):
    code = "cross_tenant_relation"


class DanglingReferenceError(ReferrerValidatorError):
    code = "dangling_reference"


class CyclicReferenceError(ReferrerValidatorError):
    code = "cyclic_reference"


class PlatformBindingError(ReferrerValidatorError):
    code = "platform_binding_mismatch"


class StaleIndexError(ReferrerValidatorError):
    code = "stale_index_rejected"


class BudgetExceededError(ReferrerValidatorError):
    code = "memory_budget_exceeded"


class GCProtectionError(ReferrerValidatorError):
    code = "gc_protected_manifest"


class ConvergenceError(ReferrerValidatorError):
    code = "convergence_failed"
