"""Repository-bound IDE endpoint authorization and shape coverage."""

from __future__ import annotations

from uuid import UUID, uuid4

from devsecops_domain.enums import Role
from fastapi.testclient import TestClient
from tests.helpers import auth_headers, bootstrap_tenant, canonical_finding_payload, ingest_finding

from devsecops_api.models import RepositoryModel


def _create_repository(client: TestClient, tenant_id: UUID, suffix: str) -> str:
    with client.app.state.database.session() as session:
        repository = RepositoryModel(
            tenant_id=str(tenant_id),
            url=f"https://git.example.test/{suffix}.git",
        )
        session.add(repository)
        session.flush()
        return repository.id


def test_ide_detail_is_bound_to_the_requested_authorized_repository(
    api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "IDE API Tenant")
    repository_id = _create_repository(api_client, tenant_id, "payments-api")
    other_repository_id = _create_repository(api_client, tenant_id, "identity-api")
    finding = ingest_finding(
        api_client,
        connector_headers,
        canonical_finding_payload(tenant_id, source_finding_id="ide-finding")
        | {
            "repository_id": repository_id,
            "file_path": "src/auth/session.py",
            "start_line": 8,
            "end_line": 8,
        },
    )
    developer_headers = auth_headers(
        tenant_id,
        [Role.DEVELOPER],
        repository_ids=[UUID(repository_id)],
    )

    listing = api_client.get(
        f"/api/v1/ide/repositories/{repository_id}/findings", headers=developer_headers
    )
    detail = api_client.get(
        f"/api/v1/ide/repositories/{repository_id}/findings/{finding['id']}",
        headers=developer_headers,
    )
    mismatched_repository = api_client.get(
        f"/api/v1/ide/repositories/{other_repository_id}/findings/{finding['id']}",
        headers=platform_headers,
    )

    assert listing.status_code == 200, listing.text
    assert listing.json()["schema_version"] == "ide.finding-list.v1"
    assert [item["id"] for item in listing.json()["items"]] == [finding["id"]]
    assert detail.status_code == 200, detail.text
    assert detail.json()["location"]["path"] == "src/auth/session.py"
    assert mismatched_repository.status_code == 404
    assert "src/auth/session.py" not in mismatched_repository.text
