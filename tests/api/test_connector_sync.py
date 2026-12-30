"""Phase 2 HTTP tests for durable mock sync and signed callback behavior."""

from __future__ import annotations

import hmac
import json
import os
import time
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from cryptography.fernet import Fernet
from devsecops_domain.enums import Role
from fastapi.testclient import TestClient
from pydantic import SecretStr
from tests.helpers import (
    TEST_AUTH_AUDIENCE,
    TEST_AUTH_ISSUER,
    TEST_AUTH_SECRET,
    auth_headers,
    bootstrap_tenant,
)

from devsecops_api.app import create_app
from devsecops_api.settings import Settings


@pytest.fixture
def encrypted_api_client(tmp_path: Path) -> TestClient:
    database_path = (tmp_path / "connector-phase-2.db").as_posix()
    settings = Settings(
        environment="test",
        database_url=f"sqlite:///{database_path}",
        auto_create_schema=True,
        auth_mode="local",
        local_auth_secret=SecretStr(TEST_AUTH_SECRET),
        local_auth_issuer=TEST_AUTH_ISSUER,
        local_auth_audience=TEST_AUTH_AUDIENCE,
        cors_allowed_origins=["http://testserver"],
        request_max_bytes=1_048_576,
        rate_limit_per_minute=10_000,
        evidence_store_mode="local_encrypted",
        evidence_local_root=tmp_path / "evidence",
        evidence_encryption_key=SecretStr(Fernet.generate_key().decode("ascii")),
        evidence_encryption_key_version="test-v1",
    )
    with TestClient(create_app(settings)) as client:
        yield client


def _mock_record(source_finding_id: str) -> dict[str, object]:
    return {
        "source_finding_id": source_finding_id,
        "source_scan_id": "synthetic-sync-scan",
        "title": "Synthetic connector finding",
        "description": "Synthetic evidence for connector synchronization tests.",
        "severity": "high",
        "confidence": 0.9,
    }


def _create_mock_connector(
    client: TestClient,
    tenant_id: UUID,
    headers: dict[str, str],
    *,
    findings: list[dict[str, object]] | None = None,
    webhook_secret_reference: str | None = None,
) -> dict[str, object]:
    response = client.post(
        "/api/v1/connectors",
        headers=headers,
        json={
            "name": f"mock-{uuid4()}",
            "adapter_type": "mock",
            "enabled": True,
            "webhook_secret_reference": webhook_secret_reference,
            "non_secret_configuration": {"findings": findings or []},
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_mock_connector_sync_stores_encrypted_evidence_and_replays_idempotently(
    encrypted_api_client: TestClient,
) -> None:
    tenant_id = uuid4()
    admin_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    bootstrap_tenant(encrypted_api_client, admin_headers, tenant_id, "Connector sync tenant")
    connector = _create_mock_connector(
        encrypted_api_client,
        tenant_id,
        admin_headers,
        findings=[_mock_record("sync-finding-1")],
    )

    health = encrypted_api_client.get(
        f"/api/v1/connectors/{connector['id']}/health", headers=admin_headers
    )
    idempotency_key = f"sync-{uuid4()}"
    first = encrypted_api_client.post(
        f"/api/v1/connectors/{connector['id']}/syncs",
        headers=admin_headers,
        json={"idempotency_key": idempotency_key},
    )
    replay = encrypted_api_client.post(
        f"/api/v1/connectors/{connector['id']}/syncs",
        headers=admin_headers,
        json={"idempotency_key": idempotency_key},
    )
    findings = encrypted_api_client.get("/api/v1/findings", headers=admin_headers)

    assert health.status_code == 200, health.text
    assert health.json()["status"] == "ready"
    assert first.status_code == 202, first.text
    assert first.json()["status"] == "completed"
    assert first.json()["findings_processed"] == 1
    assert first.json()["checkpoint_after"]["cursor"] == "sync-finding-1"
    assert replay.status_code == 202, replay.text
    assert findings.json()["total"] == 1
    finding_id = findings.json()["items"][0]["id"]
    evidence = encrypted_api_client.get(
        f"/api/v1/findings/{finding_id}/raw-evidence",
        headers=auth_headers(tenant_id, [Role.SECURITY_ENGINEER]),
    )
    assert evidence.status_code == 200, evidence.text
    assert evidence.json()["raw_content_available"] is True
    assert len(evidence.json()["content_sha256"]) == 64
    assert evidence.json()["content_length"] > 0


@pytest.mark.security
def test_signed_mock_webhook_is_verified_and_replay_safe(
    encrypted_api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant_id = uuid4()
    admin_headers = auth_headers(tenant_id, [Role.PLATFORM_ADMINISTRATOR])
    bootstrap_tenant(encrypted_api_client, admin_headers, tenant_id, "Webhook tenant")
    reference = "env://SECUREFLOW_CONNECTOR_SECRET_TEST_WEBHOOK"
    secret = "phase-2-synthetic-webhook-secret"
    monkeypatch.setitem(os.environ, "SECUREFLOW_CONNECTOR_SECRET_TEST_WEBHOOK", secret)
    connector = _create_mock_connector(
        encrypted_api_client,
        tenant_id,
        admin_headers,
        webhook_secret_reference=reference,
    )
    body = json.dumps(
        {
            "findings": [
                {
                    "source_finding_id": "webhook-finding",
                    "title": "Webhook finding",
                    "description": "Synthetic webhook evidence",
                    "severity": "medium",
                }
            ]
        },
        separators=(",", ":"),
    ).encode("utf-8")
    timestamp = str(int(time.time()))
    signature = (
        "sha256="
        + hmac.new(
            secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, sha256
        ).hexdigest()
    )
    headers = {
        "X-SecureFlow-Signature": signature,
        "X-SecureFlow-Timestamp": timestamp,
        "Content-Type": "application/json",
    }

    first = encrypted_api_client.post(
        f"/api/v1/connectors/{connector['id']}/webhooks/event-1", headers=headers, content=body
    )
    replay = encrypted_api_client.post(
        f"/api/v1/connectors/{connector['id']}/webhooks/event-1", headers=headers, content=body
    )
    tampered_body = body.replace(b"Webhook finding", b"Changed finding")
    tampered_signature = (
        "sha256="
        + hmac.new(
            secret.encode("utf-8"), timestamp.encode("ascii") + b"." + tampered_body, sha256
        ).hexdigest()
    )
    conflict = encrypted_api_client.post(
        f"/api/v1/connectors/{connector['id']}/webhooks/event-1",
        headers=headers | {"X-SecureFlow-Signature": tampered_signature},
        content=tampered_body,
    )
    rejected = encrypted_api_client.post(
        f"/api/v1/connectors/{connector['id']}/webhooks/event-forged",
        headers=headers | {"X-SecureFlow-Signature": "sha256=" + ("0" * 64)},
        content=body,
    )

    assert first.status_code == 202, first.text
    assert first.json()["status"] == "completed"
    assert first.json()["findings_processed"] == 1
    assert replay.status_code == 202, replay.text
    assert replay.json()["findings_processed"] == 0
    assert conflict.status_code == 409
    assert rejected.status_code == 401
