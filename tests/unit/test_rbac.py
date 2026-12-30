"""Server-side permission and resource-scope authorization tests."""

from __future__ import annotations

from uuid import uuid4

import pytest
from devsecops_domain.enums import Permission, Role
from devsecops_security.rbac import AuthorizationDenied, RequestPrincipal, authorize_resource


def test_developer_requires_matching_tenant_and_all_configured_scopes() -> None:
    tenant_id = uuid4()
    application_id = uuid4()
    repository_id = uuid4()
    principal = RequestPrincipal(
        subject="developer-1",
        tenant_id=tenant_id,
        roles=frozenset({Role.DEVELOPER}),
        business_units=frozenset({"payments"}),
        application_ids=frozenset({application_id}),
        repository_ids=frozenset({repository_id}),
    )

    authorize_resource(
        principal,
        Permission.VIEW_FINDING,
        tenant_id=tenant_id,
        business_unit="payments",
        application_id=application_id,
        repository_id=repository_id,
    )

    with pytest.raises(AuthorizationDenied):
        authorize_resource(principal, Permission.VIEW_FINDING, tenant_id=uuid4())
    with pytest.raises(AuthorizationDenied):
        authorize_resource(
            principal,
            Permission.VIEW_FINDING,
            tenant_id=tenant_id,
            business_unit="identity",
        )
    with pytest.raises(AuthorizationDenied):
        authorize_resource(
            principal,
            Permission.VIEW_FINDING,
            tenant_id=tenant_id,
            application_id=uuid4(),
        )


def test_platform_administrator_has_no_standing_raw_evidence_access() -> None:
    tenant_id = uuid4()
    principal = RequestPrincipal(
        subject="platform-admin-1",
        tenant_id=tenant_id,
        roles=frozenset({Role.PLATFORM_ADMINISTRATOR}),
    )

    authorize_resource(principal, Permission.ADMINISTER_TENANTS, tenant_id=uuid4())
    with pytest.raises(AuthorizationDenied):
        authorize_resource(principal, Permission.VIEW_RAW_EVIDENCE, tenant_id=tenant_id)


def test_default_deny_rejects_roles_without_the_requested_permission() -> None:
    principal = RequestPrincipal(
        subject="auditor-1",
        tenant_id=uuid4(),
        roles=frozenset({Role.AUDITOR}),
    )

    with pytest.raises(AuthorizationDenied):
        authorize_resource(principal, Permission.CHANGE_STATUS, tenant_id=principal.tenant_id)
