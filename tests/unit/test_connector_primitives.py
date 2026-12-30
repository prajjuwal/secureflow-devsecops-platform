"""Focused tests for Phase 2 connector security primitives."""

from __future__ import annotations

import asyncio
import hmac
import time
from hashlib import sha256
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from devsecops_connectors.base import RetryPolicy
from devsecops_connectors.evidence import EncryptedFileEvidenceStore, EvidenceStoreError
from devsecops_connectors.retry import (
    ConnectorTransientError,
    retry_delay_seconds,
    retry_transient_operation,
)
from devsecops_security.webhook import WebhookVerificationError, verify_hmac_sha256_webhook


def test_encrypted_file_evidence_store_encrypts_and_tenant_scopes_payload(tmp_path) -> None:  # type: ignore[no-untyped-def]
    tenant_id = uuid4()
    store = EncryptedFileEvidenceStore(tmp_path, Fernet.generate_key(), "test-v1")

    stored = store.store(tenant_id, b"synthetic scanner payload")

    file_path = next((tmp_path / str(tenant_id)).iterdir())
    assert file_path.read_bytes() != b"synthetic scanner payload"
    assert store.read(tenant_id, stored.storage_key) == b"synthetic scanner payload"
    assert len(stored.content_sha256) == 64
    with pytest.raises(EvidenceStoreError):
        store.read(uuid4(), stored.storage_key)


@pytest.mark.security
def test_webhook_signature_requires_fresh_timestamp_and_exact_body() -> None:
    body = b'{"findings":[]}'
    secret = "synthetic-webhook-secret"
    timestamp = str(int(time.time()))
    signature = (
        "sha256="
        + hmac.new(
            secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, sha256
        ).hexdigest()
    )

    verify_hmac_sha256_webhook(
        body=body,
        signature=signature,
        timestamp=timestamp,
        secret=secret,
    )
    with pytest.raises(WebhookVerificationError):
        verify_hmac_sha256_webhook(
            body=body + b" ",
            signature=signature,
            timestamp=timestamp,
            secret=secret,
        )
    with pytest.raises(WebhookVerificationError):
        verify_hmac_sha256_webhook(
            body=body,
            signature=signature,
            timestamp=str(int(time.time()) - 301),
            secret=secret,
            max_age_seconds=300,
        )


def test_retry_policy_uses_bounded_exponential_backoff_and_retries_only_transient_failures() -> (
    None
):
    policy = RetryPolicy(
        max_attempts=3, base_delay_seconds=1, max_delay_seconds=3, jitter_ratio=0.2
    )

    assert retry_delay_seconds(policy, 1, jitter_fraction=0) == 1
    assert retry_delay_seconds(policy, 2, jitter_fraction=1) == 2.4
    assert retry_delay_seconds(policy, 3, jitter_fraction=1) == 3

    attempts = 0
    delays: list[float] = []

    async def operation() -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise ConnectorTransientError("synthetic transient failure")
        return "complete"

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    assert asyncio.run(retry_transient_operation(operation, policy, sleep=fake_sleep)) == "complete"
    assert attempts == 3
    assert len(delays) == 2
