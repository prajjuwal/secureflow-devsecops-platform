"""Default-deny server-side RBAC with tenant and resource scope checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import UUID

from devsecops_domain.enums import Permission, Role


class AuthorizationDenied(PermissionError):
    """Raised when a principal lacks either permission or resource scope."""


ALL_PERMISSIONS = frozenset(Permission)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    # Platform administration intentionally does not grant standing access to raw evidence.
    Role.PLATFORM_ADMINISTRATOR: ALL_PERMISSIONS
    - frozenset({Permission.VIEW_RAW_EVIDENCE, Permission.VIEW_SOURCE_CONTEXT}),
    Role.SECURITY_ADMINISTRATOR: ALL_PERMISSIONS - frozenset({Permission.ADMINISTER_TENANTS}),
    Role.SECURITY_ENGINEER: frozenset(
        {
            Permission.VIEW_FINDING,
            Permission.VIEW_RAW_EVIDENCE,
            Permission.VIEW_SOURCE_CONTEXT,
            Permission.GENERATE_RECOMMENDATION,
            Permission.GENERATE_PATCH,
            Permission.SUBMIT_EXCEPTION,
            Permission.CHANGE_ASSIGNMENT,
            Permission.CHANGE_STATUS,
            Permission.TRIGGER_RESCAN,
            Permission.VIEW_AUDIT_LOGS,
        }
    ),
    Role.APPLICATION_SECURITY_ENGINEER: frozenset(
        {
            Permission.VIEW_FINDING,
            Permission.VIEW_RAW_EVIDENCE,
            Permission.VIEW_SOURCE_CONTEXT,
            Permission.GENERATE_RECOMMENDATION,
            Permission.GENERATE_PATCH,
            Permission.SUBMIT_EXCEPTION,
            Permission.CHANGE_ASSIGNMENT,
            Permission.CHANGE_STATUS,
            Permission.TRIGGER_RESCAN,
        }
    ),
    Role.CLOUD_SECURITY_ENGINEER: frozenset(
        {
            Permission.VIEW_FINDING,
            Permission.VIEW_RAW_EVIDENCE,
            Permission.GENERATE_RECOMMENDATION,
            Permission.SUBMIT_EXCEPTION,
            Permission.CHANGE_ASSIGNMENT,
            Permission.CHANGE_STATUS,
            Permission.TRIGGER_RESCAN,
        }
    ),
    Role.DEVELOPER: frozenset(
        {
            Permission.VIEW_FINDING,
            Permission.VIEW_SOURCE_CONTEXT,
            Permission.GENERATE_RECOMMENDATION,
            Permission.GENERATE_PATCH,
            Permission.APPLY_PATCH,
            Permission.SUBMIT_EXCEPTION,
        }
    ),
    Role.APPLICATION_OWNER: frozenset(
        {
            Permission.VIEW_FINDING,
            Permission.SUBMIT_EXCEPTION,
            Permission.CHANGE_ASSIGNMENT,
        }
    ),
    Role.BUSINESS_UNIT_OWNER: frozenset({Permission.VIEW_FINDING}),
    Role.AUDITOR: frozenset({Permission.VIEW_FINDING, Permission.VIEW_AUDIT_LOGS}),
    Role.READ_ONLY_EXECUTIVE: frozenset({Permission.VIEW_FINDING}),
    Role.CONNECTOR_SERVICE_ACCOUNT: frozenset({Permission.INGEST_FINDINGS}),
}


@dataclass(frozen=True, slots=True)
class RequestPrincipal:
    subject: str
    tenant_id: UUID
    roles: frozenset[Role]
    business_units: frozenset[str] = field(default_factory=frozenset)
    application_ids: frozenset[UUID] = field(default_factory=frozenset)
    repository_ids: frozenset[UUID] = field(default_factory=frozenset)
    authentication_method: str = "unknown"

    @property
    def permissions(self) -> frozenset[Permission]:
        return frozenset().union(*(ROLE_PERMISSIONS.get(role, frozenset()) for role in self.roles))

    def has_permission(self, permission: Permission) -> bool:
        return permission in self.permissions


def authorize_resource(
    principal: RequestPrincipal,
    permission: Permission,
    *,
    tenant_id: UUID,
    business_unit: str | None = None,
    application_id: UUID | None = None,
    repository_id: UUID | None = None,
) -> None:
    """Authorize a request only when permission *and* all supplied scopes match."""

    if not principal.has_permission(permission):
        raise AuthorizationDenied("permission is not granted")

    platform_admin = principal.has_permission(Permission.ADMINISTER_TENANTS)
    if principal.tenant_id != tenant_id and not platform_admin:
        raise AuthorizationDenied("tenant scope does not match")
    if business_unit and principal.business_units and business_unit not in principal.business_units:
        raise AuthorizationDenied("business-unit scope does not match")
    if (
        application_id
        and principal.application_ids
        and application_id not in principal.application_ids
    ):
        raise AuthorizationDenied("application scope does not match")
    if repository_id and principal.repository_ids and repository_id not in principal.repository_ids:
        raise AuthorizationDenied("repository scope does not match")
