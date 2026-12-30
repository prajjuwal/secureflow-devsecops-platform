"""End-to-end HTTP tests for tenant isolation, permissions, and safe error responses."""

from __future__ import annotations

from uuid import UUID, uuid4

from devsecops_domain.enums import Role
from fastapi.testclient import TestClient
from tests.helpers import auth_headers, bootstrap_tenant, canonical_finding_payload, ingest_finding

from devsecops_api.models import RepositoryModel


def test_session_requires_authentication_and_returns_a_correlated_error(
    api_client: TestClient,
) -> None:
    response = api_client.get("/api/v1/session", headers={"X-Correlation-ID": "not-a-uuid"})

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "authentication_required"
    assert response.json()["error"]["correlation_id"] == response.headers["X-Correlation-ID"]
    assert UUID(response.headers["X-Correlation-ID"])
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"


def test_authenticated_session_exposes_only_server_derived_permissions(
    api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    response = api_client.get(
        "/api/v1/session",
        headers=auth_headers(tenant_id, [Role.DEVELOPER], subject="developer-1"),
    )

    assert response.status_code == 200
    body = response.json()
    assert body["subject"] == "developer-1"
    assert body["tenant_id"] == str(tenant_id)
    assert body["roles"] == [Role.DEVELOPER.value]
    assert "finding:read" in body["permissions"]
    assert "evidence:read" not in body["permissions"]
    assert "authorization" not in str(body).lower()


def test_cross_tenant_finding_lookup_is_not_disclosed(api_client: TestClient) -> None:
    tenant_a = uuid4()
    tenant_b = uuid4()
    platform_headers = auth_headers(tenant_a, [Role.PLATFORM_ADMINISTRATOR])
    bootstrap_tenant(api_client, platform_headers, tenant_a, "Tenant A")
    bootstrap_tenant(api_client, platform_headers, tenant_b, "Tenant B")
    finding = ingest_finding(
        api_client,
        auth_headers(tenant_a, [Role.CONNECTOR_SERVICE_ACCOUNT]),
        canonical_finding_payload(tenant_a),
    )

    response = api_client.get(
        f"/api/v1/findings/{finding['id']}",
        headers=auth_headers(tenant_b, [Role.DEVELOPER]),
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert finding["title"] not in response.text


def test_finding_ingestion_rejects_a_cross_tenant_application_reference(
    api_client: TestClient,
) -> None:
    tenant_a = uuid4()
    tenant_b = uuid4()
    bootstrap_headers = auth_headers(tenant_a, [Role.PLATFORM_ADMINISTRATOR])
    bootstrap_tenant(api_client, bootstrap_headers, tenant_a, "Ingestion Tenant A")
    bootstrap_tenant(api_client, bootstrap_headers, tenant_b, "Ingestion Tenant B")
    application = api_client.post(
        "/api/v1/applications",
        headers=auth_headers(tenant_b, [Role.PLATFORM_ADMINISTRATOR]),
        json={"name": "Tenant B application", "business_unit": "identity"},
    )
    assert application.status_code == 201, application.text

    response = api_client.post(
        "/api/v1/findings",
        headers=auth_headers(tenant_a, [Role.CONNECTOR_SERVICE_ACCOUNT]),
        json={
            "finding": canonical_finding_payload(tenant_a)
            | {"application_id": application.json()["id"]},
            "idempotency_key": f"cross-tenant-application-{uuid4()}",
        },
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_finding_ingestion_rejects_a_cross_tenant_repository_reference(
    api_client: TestClient,
) -> None:
    tenant_a = uuid4()
    tenant_b = uuid4()
    bootstrap_headers = auth_headers(tenant_a, [Role.PLATFORM_ADMINISTRATOR])
    bootstrap_tenant(api_client, bootstrap_headers, tenant_a, "Repository Tenant A")
    bootstrap_tenant(api_client, bootstrap_headers, tenant_b, "Repository Tenant B")
    with api_client.app.state.database.session() as session:
        repository = RepositoryModel(
            tenant_id=str(tenant_b),
            url="https://git.example.test/tenant-b/application.git",
        )
        session.add(repository)
        session.flush()
        repository_id = repository.id

    response = api_client.post(
        "/api/v1/findings",
        headers=auth_headers(tenant_a, [Role.CONNECTOR_SERVICE_ACCOUNT]),
        json={
            "finding": canonical_finding_payload(tenant_a) | {"repository_id": repository_id},
            "idempotency_key": f"cross-tenant-repository-{uuid4()}",
        },
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_developer_cannot_read_raw_evidence_and_denial_is_audited(api_client: TestClient) -> None:
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "Evidence Tenant")
    finding = ingest_finding(
        api_client,
        auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT]),
        canonical_finding_payload(
            tenant_id,
            raw_payload_reference="evidence://mock/synthetic-test-finding",
        ),
    )

    denied = api_client.get(
        f"/api/v1/findings/{finding['id']}/raw-evidence",
        headers=auth_headers(tenant_id, [Role.DEVELOPER], subject="developer-1"),
    )

    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "access_denied"
    assert "evidence://mock/synthetic-test-finding" not in denied.text

    audit = api_client.get("/api/v1/audit-logs", headers=platform_headers)
    assert audit.status_code == 200
    denial = next(event for event in audit.json() if event["action"] == "evidence.read")
    assert denial["outcome"] == "denied"
    assert denial["actor_subject"] == "developer-1"


def test_identical_evidence_references_are_isolated_by_tenant(api_client: TestClient) -> None:
    tenant_a = uuid4()
    tenant_b = uuid4()
    bootstrap_headers = auth_headers(tenant_a, [Role.PLATFORM_ADMINISTRATOR])
    bootstrap_tenant(api_client, bootstrap_headers, tenant_a, "Evidence Tenant A")
    bootstrap_tenant(api_client, bootstrap_headers, tenant_b, "Evidence Tenant B")
    shared_reference = "evidence://mock/shared-logical-reference"

    finding_a = ingest_finding(
        api_client,
        auth_headers(tenant_a, [Role.CONNECTOR_SERVICE_ACCOUNT]),
        canonical_finding_payload(
            tenant_a,
            source_finding_id="tenant-a-evidence",
            raw_payload_reference=shared_reference,
        ),
    )
    finding_b = ingest_finding(
        api_client,
        auth_headers(tenant_b, [Role.CONNECTOR_SERVICE_ACCOUNT]),
        canonical_finding_payload(
            tenant_b,
            source_finding_id="tenant-b-evidence",
            raw_payload_reference=shared_reference,
        ),
    )

    evidence_a = api_client.get(
        f"/api/v1/findings/{finding_a['id']}/raw-evidence",
        headers=auth_headers(tenant_a, [Role.SECURITY_ENGINEER]),
    )
    evidence_b = api_client.get(
        f"/api/v1/findings/{finding_b['id']}/raw-evidence",
        headers=auth_headers(tenant_b, [Role.SECURITY_ENGINEER]),
    )

    assert evidence_a.status_code == 200
    assert evidence_b.status_code == 200
    assert evidence_a.json()["evidence_id"] != evidence_b.json()["evidence_id"]
    assert evidence_a.json()["storage_key"] == shared_reference
    assert evidence_b.json()["storage_key"] == shared_reference
    assert evidence_a.json()["content_sha256"] is None
    assert len(evidence_a.json()["reference_sha256"]) == 64
    assert "sha256" not in {
        key for key in evidence_a.json() if key != "reference_sha256" and key != "content_sha256"
    }


def test_finding_ingestion_replay_is_single_effect_and_key_reuse_is_rejected(
    api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "Idempotency Tenant")
    idempotency_key = f"idempotency-replay-{uuid4()}"
    request_body = {
        "finding": canonical_finding_payload(tenant_id, source_finding_id="replayable-finding"),
        "idempotency_key": idempotency_key,
    }

    first = api_client.post("/api/v1/findings", headers=connector_headers, json=request_body)
    replay = api_client.post("/api/v1/findings", headers=connector_headers, json=request_body)
    reused = api_client.post(
        "/api/v1/findings",
        headers=connector_headers,
        json={
            "finding": canonical_finding_payload(tenant_id, source_finding_id="different-finding"),
            "idempotency_key": idempotency_key,
        },
    )
    listing = api_client.get("/api/v1/findings", headers=platform_headers)

    assert first.status_code == 201, first.text
    assert replay.status_code == 201, replay.text
    assert replay.json()["id"] == first.json()["id"]
    assert reused.status_code == 409
    assert reused.json()["error"]["code"] == "conflict"
    assert listing.json()["total"] == 1


def test_ingested_risk_uses_the_available_context_and_remediation_factors(
    api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "Risk Context Tenant")
    created = api_client.post(
        "/api/v1/findings",
        headers=connector_headers,
        json={
            "finding": canonical_finding_payload(
                tenant_id, source_finding_id="risk-context-finding"
            )
            | {
                "data_sensitivity": 0.8,
                "blast_radius": 0.7,
                "sla_breached": True,
                "control_effectiveness": 0.4,
                "fix_available": True,
            },
            "idempotency_key": f"risk-context-{uuid4()}",
        },
    )
    assert created.status_code == 201, created.text
    detail = api_client.get(
        f"/api/v1/findings/{created.json()['id']}",
        headers=auth_headers(tenant_id, [Role.SECURITY_ENGINEER]),
    )

    assert detail.status_code == 200, detail.text
    risk = detail.json()["risk_details"]
    assert risk["score_breakdown"]["data_sensitivity"] == 1.6
    assert risk["score_breakdown"]["blast_radius"] == 1.4
    assert risk["score_breakdown"]["finding_age_sla"] == 3.0
    assert risk["score_breakdown"]["control_effectiveness_reduction"] == -2.8
    assert risk["score_breakdown"]["fix_availability_reduction"] == -3.0
    assert not {
        "data_sensitivity",
        "blast_radius",
        "sla_breached",
        "control_effectiveness",
        "fix_available",
    }.intersection(risk["missing_evidence"])


def test_connector_configuration_rejects_secret_material_in_non_secret_fields(
    api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "Connector Tenant")

    response = api_client.post(
        "/api/v1/connectors",
        headers=platform_headers,
        json={
            "name": "mock-connector",
            "adapter_type": "mock",
            "non_secret_configuration": {"nested": {"api_key": "do-not-store-me"}},
        },
    )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert "do-not-store-me" not in response.text


def test_scoped_developer_dashboard_excludes_findings_outside_its_business_unit(
    api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "Scoped Dashboard Tenant")
    ingest_finding(
        api_client,
        connector_headers,
        canonical_finding_payload(
            tenant_id,
            source_finding_id="payments-finding",
            business_unit="payments",
        ),
    )
    ingest_finding(
        api_client,
        connector_headers,
        canonical_finding_payload(
            tenant_id,
            source_finding_id="identity-finding",
            business_unit="identity",
        ),
    )

    developer_headers = auth_headers(
        tenant_id,
        [Role.DEVELOPER],
        business_units=["payments"],
    )
    findings = api_client.get("/api/v1/findings", headers=developer_headers)
    dashboard = api_client.get("/api/v1/dashboard/overview", headers=developer_headers)

    assert findings.status_code == 200
    assert [item["source_finding_id"] for item in findings.json()["items"]] == ["payments-finding"]
    assert dashboard.status_code == 200
    assert dashboard.json()["total_open_findings"] == 1
    assert dashboard.json()["critical_high_findings"] == 1
    assert dashboard.json()["risk_by_source_tool"] == {"mock": 1}


def test_multiple_scope_claims_are_intersected_for_listing_and_dashboard(
    api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "Intersected Scope Tenant")
    application_a = api_client.post(
        "/api/v1/applications",
        headers=platform_headers,
        json={"name": "Application A", "business_unit": "payments"},
    )
    application_b = api_client.post(
        "/api/v1/applications",
        headers=platform_headers,
        json={"name": "Application B", "business_unit": "identity"},
    )
    assert application_a.status_code == 201, application_a.text
    assert application_b.status_code == 201, application_b.text
    application_a_id = application_a.json()["id"]
    application_b_id = application_b.json()["id"]
    for source_finding_id, application_id, business_unit in (
        ("matching-scope", application_a_id, "payments"),
        ("wrong-business-unit", application_a_id, "identity"),
        ("wrong-application", application_b_id, "payments"),
    ):
        response = api_client.post(
            "/api/v1/findings",
            headers=connector_headers,
            json={
                "finding": canonical_finding_payload(
                    tenant_id, source_finding_id=source_finding_id, business_unit=business_unit
                )
                | {"application_id": application_id},
                "idempotency_key": f"intersected-scope-{uuid4()}",
            },
        )
        assert response.status_code == 201, response.text

    developer_headers = auth_headers(
        tenant_id,
        [Role.DEVELOPER],
        application_ids=[UUID(application_a_id)],
        business_units=["payments"],
    )
    findings = api_client.get("/api/v1/findings", headers=developer_headers)
    dashboard = api_client.get("/api/v1/dashboard/overview", headers=developer_headers)

    assert [item["source_finding_id"] for item in findings.json()["items"]] == ["matching-scope"]
    assert dashboard.json()["total_open_findings"] == 1


def test_request_size_rejection_preserves_a_safe_error_envelope(api_client: TestClient) -> None:
    correlation_id = str(uuid4())
    response = api_client.request(
        "POST",
        "/api/v1/session",
        content=b"",
        headers={"Content-Length": "1025", "X-Correlation-ID": correlation_id},
    )

    assert response.status_code == 413
    assert response.json()["error"]["code"] == "request_too_large"
    assert response.json()["error"]["correlation_id"] == correlation_id
    assert response.headers["X-Correlation-ID"] == correlation_id
