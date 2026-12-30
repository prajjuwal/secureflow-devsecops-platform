"""Shared factories for backend tests; values here are synthetic test data only."""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from devsecops_domain.enums import Role
from devsecops_security.auth import issue_local_development_token
from fastapi.testclient import TestClient

TEST_AUTH_SECRET = "phase-1-test-secret-not-for-production"
TEST_AUTH_ISSUER = "secureflow-test-issuer"
TEST_AUTH_AUDIENCE = "secureflow-test-api"


def auth_headers(
    tenant_id: UUID,
    roles: list[Role],
    *,
    subject: str = "test-subject",
    business_units: list[str] | None = None,
    application_ids: list[UUID] | None = None,
    repository_ids: list[UUID] | None = None,
) -> dict[str, str]:
    """Return a development-only bearer token for the supplied test principal."""

    token = issue_local_development_token(
        subject=subject,
        tenant_id=tenant_id,
        roles=roles,
        secret=TEST_AUTH_SECRET,
        issuer=TEST_AUTH_ISSUER,
        audience=TEST_AUTH_AUDIENCE,
        business_units=business_units,
        application_ids=application_ids,
        repository_ids=repository_ids,
    )
    return {"Authorization": f"Bearer {token}"}


def bootstrap_tenant(
    client: TestClient,
    headers: dict[str, str],
    tenant_id: UUID,
    name: str,
) -> None:
    response = client.post(
        "/api/v1/tenants/bootstrap",
        headers=headers,
        json={"tenant_id": str(tenant_id), "name": name},
    )
    assert response.status_code == 201, response.text


def canonical_finding_payload(
    tenant_id: UUID,
    *,
    source_finding_id: str = "synthetic-finding-1",
    raw_payload_reference: str | None = None,
    business_unit: str | None = "payments",
) -> dict[str, Any]:
    """Build the smallest useful, JSON-safe canonical finding payload."""

    return {
        "internal_finding_id": str(uuid4()),
        "tenant_id": str(tenant_id),
        "source_tool": "mock",
        "source_finding_id": source_finding_id,
        "source_scan_id": "scan-1",
        "finding_type": "dependency",
        "finding_category": "software_composition",
        "title": "Synthetic vulnerable dependency",
        "description": "Synthetic evidence used only by automated tests.",
        "severity_original": "high",
        "severity_normalized": "high",
        "confidence": 0.9,
        "business_unit": business_unit,
        "raw_payload_reference": raw_payload_reference,
    }


def ingest_finding(
    client: TestClient,
    headers: dict[str, str],
    finding: dict[str, Any],
    *,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    response = client.post(
        "/api/v1/findings",
        headers=headers,
        json={
            "finding": finding,
            "idempotency_key": idempotency_key or f"ingest-{uuid4()}",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()
