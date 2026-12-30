"""Stable public-contract tests for the versioned API and connector import boundaries."""

from __future__ import annotations

from uuid import uuid4

import pytest
from devsecops_connectors.importers import (
    ImportValidationError,
    import_generic_json,
    validate_sarif_document,
)
from fastapi.testclient import TestClient


@pytest.mark.contract
def test_openapi_exposes_versioned_security_boundary(api_client: TestClient) -> None:
    response = api_client.get("/api/v1/openapi.json")

    assert response.status_code == 200
    document = response.json()
    assert document["info"]["version"] == "0.1.0"
    assert "/api/v1/session" in document["paths"]
    assert "/api/v1/findings" in document["paths"]
    assert "/api/v1/findings/{finding_id}/raw-evidence" in document["paths"]
    assert "HTTPBearer" in document["components"]["securitySchemes"]


@pytest.mark.contract
def test_generic_json_import_has_stable_tenant_scoped_idempotency() -> None:
    tenant_id = uuid4()
    connector_id = uuid4()
    body = b'[{"source_finding_id":"source-1","title":"Synthetic finding"}]'

    first = import_generic_json(body, tenant_id=tenant_id, connector_id=connector_id)
    second = import_generic_json(body, tenant_id=tenant_id, connector_id=connector_id)

    assert len(first) == 1
    assert first[0].payload["title"] == "Synthetic finding"
    assert first[0].idempotency_key == second[0].idempotency_key


@pytest.mark.contract
def test_import_boundaries_reject_invalid_or_oversized_documents() -> None:
    tenant_id = uuid4()
    connector_id = uuid4()

    with pytest.raises(ImportValidationError):
        import_generic_json(
            b'{"source_finding_id":"not-an-array"}',
            tenant_id=tenant_id,
            connector_id=connector_id,
        )
    with pytest.raises(ImportValidationError):
        validate_sarif_document(b'{"version":"2.1.0"}')
    with pytest.raises(ImportValidationError):
        import_generic_json(
            b"[" + b" " * 1_048_576 + b"]",
            tenant_id=tenant_id,
            connector_id=connector_id,
        )
