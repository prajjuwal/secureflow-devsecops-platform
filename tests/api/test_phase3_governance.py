"""Integration coverage for Phase 3 correlation, graph, policy, and exceptions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from devsecops_domain.enums import Role
from fastapi.testclient import TestClient
from tests.helpers import auth_headers, bootstrap_tenant, canonical_finding_payload, ingest_finding

from devsecops_api.phase3_routes import router as phase3_router


def _enable_phase3(api_client: TestClient) -> None:
    """The production app includes this router after the Phase 3/4 merge.

    The fixture keeps its Phase 1 composition intentionally small, so integration
    tests mount the isolated router explicitly.
    """

    api_client.app.include_router(phase3_router)


def _correlated_payload(
    tenant_id: object, source_tool: str, source_finding_id: str
) -> dict[str, object]:
    return canonical_finding_payload(  # type: ignore[arg-type]
        tenant_id, source_finding_id=source_finding_id
    ) | {
        "source_tool": source_tool,
        "package_name": "example-lib",
        "package_version": "2.0.0",
        "cve_ids": ["CVE-2026-0001"],
    }


def test_correlation_reconciles_stale_groups_after_reingestion(api_client: TestClient) -> None:
    _enable_phase3(api_client)
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "Correlation Tenant")
    left = ingest_finding(
        api_client,
        connector_headers,
        _correlated_payload(tenant_id, "scanner-a", "scanner-a-finding"),
    )
    ingest_finding(
        api_client,
        connector_headers,
        _correlated_payload(tenant_id, "scanner-b", "scanner-b-finding"),
    )

    correlated = api_client.post("/api/v1/correlations/run", headers=platform_headers)

    assert correlated.status_code == 200, correlated.text
    assert correlated.json()["groups_created_or_updated"] == 1
    group = correlated.json()["groups"][0]
    assert {member["finding_id"] for member in group["members"]} == {
        left["id"],
        next(
            item["id"]
            for item in api_client.get("/api/v1/findings", headers=platform_headers).json()["items"]
            if item["id"] != left["id"]
        ),
    }
    assert group["status"] == "active"

    changed = _correlated_payload(tenant_id, "scanner-a", "scanner-a-finding") | {
        "package_name": "unrelated-lib",
        "package_version": "1.0.0",
        "cve_ids": ["CVE-2026-9999"],
    }
    replay = api_client.post(
        "/api/v1/findings",
        headers=connector_headers,
        json={"finding": changed, "idempotency_key": f"reingest-correlation-{uuid4()}"},
    )
    rerun = api_client.post("/api/v1/correlations/run", headers=platform_headers)
    stale_group = api_client.get(
        f"/api/v1/correlation-groups/{group['id']}", headers=platform_headers
    )
    left_detail = api_client.get(f"/api/v1/findings/{left['id']}", headers=platform_headers)

    assert replay.status_code == 201, replay.text
    assert rerun.status_code == 200, rerun.text
    assert rerun.json()["groups_created_or_updated"] == 0
    assert stale_group.status_code == 200
    assert stale_group.json()["status"] == "stale"
    assert left_detail.json()["correlation_group_id"] is None


def test_graph_paths_and_attack_vectors_are_evidence_backed(api_client: TestClient) -> None:
    _enable_phase3(api_client)
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "Graph Tenant")
    now = datetime.now(UTC).isoformat()
    first = api_client.post(
        "/api/v1/asset-relationships",
        headers=platform_headers,
        json={
            "edge_type": "routes_to",
            "source_ref": "internet",
            "destination_ref": "api",
            "evidence_reference": "evidence://graph/edge-1",
            "source_tool": "cloud-inventory",
            "confidence": 0.95,
            "observed_at": now,
        },
    )
    second = api_client.post(
        "/api/v1/asset-relationships",
        headers=platform_headers,
        json={
            "edge_type": "uses",
            "source_ref": "api",
            "destination_ref": "database",
            "evidence_reference": "evidence://graph/edge-2",
            "source_tool": "runtime-inventory",
            "confidence": 0.85,
            "observed_at": now,
        },
    )
    paths = api_client.post(
        "/api/v1/attack-paths/evaluate",
        headers=platform_headers,
        json={"source_ref": "internet", "destination_ref": "database"},
    )
    finding = ingest_finding(
        api_client,
        connector_headers,
        canonical_finding_payload(tenant_id, source_finding_id="attack-vector-finding")
        | {
            "attack_vectors": [
                {
                    "vector_category": "network",
                    "technique_description": "Synthetic path evidence for test coverage.",
                    "confidence": 0.7,
                }
            ]
        },
    )
    vectors = api_client.get(
        f"/api/v1/findings/{finding['id']}/attack-vectors", headers=platform_headers
    )

    assert first.status_code == 201, first.text
    assert second.status_code == 201, second.text
    assert paths.status_code == 201, paths.text
    path = paths.json()[0]
    assert path["outcome"] == "observed_relationship_path"
    assert path["nodes"] == ["internet", "api", "database"]
    assert [edge["evidence_reference"] for edge in path["edges"]] == [
        "evidence://graph/edge-1",
        "evidence://graph/edge-2",
    ]
    assert "exploitability" in path["limitations"][0]
    assert vectors.status_code == 200, vectors.text
    assert vectors.json()["vectors"][0]["vector_category"] == "network"
    assert "not independently" in vectors.json()["notice"]


def test_policy_exception_requires_separate_approver_and_preserves_finding_status(
    api_client: TestClient,
) -> None:
    _enable_phase3(api_client)
    tenant_id = uuid4()
    requester_headers = auth_headers(
        tenant_id, [Role.PLATFORM_ADMINISTRATOR], subject="exception-requester"
    )
    approver_headers = auth_headers(
        tenant_id, [Role.SECURITY_ADMINISTRATOR], subject="exception-approver"
    )
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, requester_headers, tenant_id, "Exception Tenant")
    finding = ingest_finding(
        api_client,
        connector_headers,
        canonical_finding_payload(tenant_id, source_finding_id="exception-finding"),
    )
    policy = api_client.post(
        "/api/v1/policies",
        headers=requester_headers,
        json={
            "document": {
                "key": "risk-exception",
                "version": "v1",
                "name": "Risk exception policy",
                "rules": [
                    {
                        "rule_id": "high-risk-approval",
                        "action": "finding.transition",
                        "effect": "require_approval",
                        "reason": "High-risk work requires a human approval.",
                        "conditions": {"severity_at_least": "high"},
                    }
                ],
                "sla_rules": [
                    {"rule_id": "high-72h", "severity_at_least": "high", "target_hours": 72}
                ],
            }
        },
    )
    evaluation = api_client.post(
        f"/api/v1/policies/risk-exception/evaluate/findings/{finding['id']}",
        headers=requester_headers,
        json={"action": "finding.transition"},
    )
    forged_approval = api_client.post(
        f"/api/v1/policies/risk-exception/evaluate/findings/{finding['id']}",
        headers=requester_headers,
        json={"action": "finding.transition", "has_human_approval": True},
    )
    exception = api_client.post(
        "/api/v1/exceptions",
        headers=requester_headers,
        json={
            "finding_id": finding["id"],
            "policy_key": "risk-exception",
            "justification": "Synthetic exception request with reviewable business justification.",
            "evidence_references": ["evidence://review/123"],
            "expires_at": (datetime.now(UTC) + timedelta(days=10)).isoformat(),
            "idempotency_key": f"exception-request-{uuid4()}",
        },
    )
    self_decision = api_client.post(
        f"/api/v1/exceptions/{exception.json()['id']}/decisions",
        headers=requester_headers,
        json={"decision": "approved", "reason": "I should not approve my own request."},
    )
    approval = api_client.post(
        f"/api/v1/exceptions/{exception.json()['id']}/decisions",
        headers=approver_headers,
        json={
            "decision": "approved",
            "reason": "Independent reviewer approved the time-boxed request.",
        },
    )
    evaluation_after_approval = api_client.post(
        f"/api/v1/policies/risk-exception/evaluate/findings/{finding['id']}",
        headers=requester_headers,
        json={"action": "finding.transition"},
    )
    finding_after = api_client.get(f"/api/v1/findings/{finding['id']}", headers=requester_headers)

    assert policy.status_code == 201, policy.text
    assert evaluation.status_code == 200, evaluation.text
    assert evaluation.json()["allowed"] is False
    assert evaluation.json()["required_human_approval"] is True
    assert forged_approval.status_code == 422
    assert exception.status_code == 201, exception.text
    assert self_decision.status_code == 403
    assert approval.status_code == 200, approval.text
    assert approval.json()["status"] == "approved"
    assert evaluation_after_approval.status_code == 200, evaluation_after_approval.text
    assert evaluation_after_approval.json()["allowed"] is True
    assert finding_after.json()["status"] == "new"
