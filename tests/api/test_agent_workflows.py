"""HTTP coverage for durable, human-governed remediation workflows."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from devsecops_domain.enums import Role
from fastapi.testclient import TestClient
from tests.helpers import auth_headers, bootstrap_tenant, canonical_finding_payload, ingest_finding


def _proposal_request() -> dict[str, object]:
    return {
        "title": "Validate the session expiry before use",
        "rationale": "The synthetic source evidence shows a missing expiry validation.",
        "evidence_references": ["evidence://finding/agent-workflow"],
        "changes": [
            {
                "path": "src/auth/session.py",
                "unified_diff": (
                    "--- a/src/auth/session.py\n"
                    "+++ b/src/auth/session.py\n"
                    "@@ -1 +1 @@\n"
                    "-return session\n"
                    "+return validate_expiry(session)\n"
                ),
                "rationale": "Reject expired sessions before they reach the caller.",
            }
        ],
        "validation_plan": {
            "repository_snapshot_reference": "repo://payments-api@4b825dc",
            "checks": ["static_analysis", "unit_tests"],
            "sandbox_image_digest": f"sha256:{'a' * 64}",
        },
        "expires_after_hours": 24,
        "idempotency_key": f"proposal-{uuid4()}",
    }


def test_remediation_proposal_requires_independent_review_and_records_validation(
    api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    bootstrap_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    author_headers = auth_headers(tenant_id, [Role.DEVELOPER], subject="developer-author")
    reviewer_headers = auth_headers(
        tenant_id, [Role.SECURITY_ADMINISTRATOR], subject="security-reviewer"
    )
    validator_headers = auth_headers(tenant_id, [Role.SECURITY_ENGINEER], subject="validator")
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, bootstrap_headers, tenant_id, "Agent Workflow Tenant")
    finding = ingest_finding(
        api_client,
        connector_headers,
        canonical_finding_payload(tenant_id, source_finding_id="proposal-workflow")
        | {
            "evidence": [
                {
                    "reference": "evidence://finding/agent-workflow",
                    "source_tool": "mock",
                    "description": "Synthetic evidence for a bounded workflow test.",
                    "classification": "internal",
                }
            ]
        },
    )
    body = _proposal_request()

    created = api_client.post(
        f"/api/v1/findings/{finding['id']}/remediation-proposals",
        headers=author_headers,
        json=body,
    )
    replay = api_client.post(
        f"/api/v1/findings/{finding['id']}/remediation-proposals",
        headers=author_headers,
        json=body,
    )

    assert created.status_code == 201, created.text
    assert replay.status_code == 201, replay.text
    assert replay.json()["id"] == created.json()["id"]
    assert created.json()["state"] == "draft"
    proposal_id = created.json()["id"]

    submitted = api_client.post(
        f"/api/v1/remediation-proposals/{proposal_id}/submit", headers=author_headers
    )
    self_review = api_client.post(
        f"/api/v1/remediation-proposals/{proposal_id}/decisions",
        headers=author_headers,
        json={"approved": True, "reason": "I cannot approve my own proposal."},
    )
    reviewed = api_client.post(
        f"/api/v1/remediation-proposals/{proposal_id}/decisions",
        headers=reviewer_headers,
        json={"approved": True, "reason": "An independent reviewer checked the patch."},
    )
    validated = api_client.post(
        f"/api/v1/remediation-proposals/{proposal_id}/validation-results",
        headers=validator_headers,
        json={
            "passed": True,
            "summary": "Static analysis and unit tests passed in the declared sandbox.",
            "artifact_references": ["artifact://validation/agent-workflow"],
            "completed_at": datetime.now(UTC).isoformat(),
        },
    )
    detail = api_client.get(f"/api/v1/remediation-proposals/{proposal_id}", headers=author_headers)

    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["state"] == "pending_approval"
    assert self_review.status_code == 403
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["state"] == "approved"
    assert reviewed.json()["approval"]["reviewer_subject"] == "security-reviewer"
    assert validated.status_code == 200, validated.text
    assert validated.json()["state"] == "validated"
    assert detail.status_code == 200, detail.text
    assert detail.json()["changes"][0]["path"] == "src/auth/session.py"
    assert detail.json()["validation"]["passed"] is True


def test_agent_run_uses_server_derived_classification_and_hides_output_from_summary_readers(
    api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    platform_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    engineer_headers = auth_headers(
        tenant_id, [Role.SECURITY_ENGINEER], subject="security-engineer"
    )
    connector_headers = auth_headers(tenant_id, [Role.CONNECTOR_SERVICE_ACCOUNT])
    bootstrap_tenant(api_client, platform_headers, tenant_id, "Agent Run Tenant")
    finding = ingest_finding(
        api_client,
        connector_headers,
        canonical_finding_payload(tenant_id, source_finding_id="agent-classification")
        | {
            "evidence": [
                {
                    "reference": "evidence://finding/agent-run",
                    "source_tool": "mock",
                    "description": "Internal synthetic evidence.",
                    "classification": "internal",
                }
            ]
        },
    )

    # A supplied public label is ignored: the handler derives classification
    # exclusively from stored records, and the default LLM policy rejects it.
    run = api_client.post(
        f"/api/v1/findings/{finding['id']}/agent-runs/recommendation",
        headers=engineer_headers,
        json={"classification": "public"},
    )
    summary_reader = api_client.get(
        f"/api/v1/findings/{finding['id']}/agent-runs", headers=platform_headers
    )
    source_context_reader = api_client.get(
        f"/api/v1/findings/{finding['id']}/agent-runs", headers=engineer_headers
    )

    assert run.status_code == 202, run.text
    assert run.json()["status"] == "blocked"
    assert run.json()["policy_decision"] == "agent.llm.context_rejected.v1"
    assert run.json()["output"] == {}
    assert summary_reader.status_code == 403
    assert source_context_reader.status_code == 200, source_context_reader.text
    assert source_context_reader.json()[0]["id"] == run.json()["id"]
