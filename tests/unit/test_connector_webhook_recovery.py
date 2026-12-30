"""Webhook timeout, encrypted recovery, and replay-safe worker coverage."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from cryptography.fernet import Fernet
from devsecops_connectors.base import RetryPolicy
from devsecops_connectors.mock import MockConnector
from devsecops_connectors.registry import ConnectorRegistry
from devsecops_worker.connector_sync import ConnectorWebhookWorker, WebhookWorkerPolicy
from pydantic import SecretStr
from sqlalchemy import select

from devsecops_api.connector_service import ConnectorService
from devsecops_api.database import Database
from devsecops_api.models import (
    ConnectorConfigurationModel,
    ConnectorWebhookReceiptModel,
    FindingModel,
    TenantModel,
)
from devsecops_api.settings import Settings


class InterruptibleWebhookConnector(MockConnector):
    """Mock callback adapter that can hang once without touching a real network."""

    hang = True

    async def receive_webhook(self, *args: object, **kwargs: object):  # type: ignore[override]
        if type(self).hang:
            await asyncio.Event().wait()
        async for envelope in super().receive_webhook(*args, **kwargs):  # type: ignore[arg-type]
            yield envelope


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        environment="test",
        database_url=f"sqlite:///{(tmp_path / 'webhook-recovery.db').as_posix()}",
        evidence_store_mode="local_encrypted",
        evidence_local_root=tmp_path / "evidence",
        evidence_encryption_key=SecretStr(Fernet.generate_key().decode("ascii")),
    )


def test_webhook_timeout_is_encrypted_and_recovered_by_worker(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    database = Database(settings.database_url)
    database.create_schema()
    tenant_id = uuid4()
    connector_id = uuid4()
    registry = ConnectorRegistry()
    registry.register("interruptible", InterruptibleWebhookConnector)
    service = ConnectorService(
        registry=registry,
        retry_policy=RetryPolicy(
            max_attempts=2,
            base_delay_seconds=0,
            max_delay_seconds=0,
            jitter_ratio=0,
            timeout_seconds=0.01,
        ),
    )
    body = (
        b'{"findings":[{"source_finding_id":"timeout-finding","title":"Timeout finding",'
        b'"description":"Synthetic callback", "severity":"high"}]}'
    )
    correlation_id = str(uuid4())
    with database.session() as session:
        session.add(TenantModel(id=str(tenant_id), name="webhook recovery test"))
        session.flush()
        session.add(
            ConnectorConfigurationModel(
                id=str(connector_id),
                tenant_id=str(tenant_id),
                name="interruptible mock",
                adapter_type="interruptible",
                enabled=True,
            )
        )

    with database.session() as session:
        receipt, processed, quarantined = asyncio.run(
            service.process_webhook(
                session,
                settings=settings,
                tenant_id=tenant_id,
                connector_id=connector_id,
                event_id="timeout-event-1",
                body=body,
                correlation_id=correlation_id,
            )
        )
        receipt_id = receipt.id
        assert processed == 0
        assert quarantined == 0
        assert receipt.status == "retry_scheduled"
        assert receipt.attempt_count == 1
        assert receipt.body_evidence_id is not None
        assert receipt.correlation_id == correlation_id
        assert receipt.next_attempt_at is not None

    InterruptibleWebhookConnector.hang = False
    worker = ConnectorWebhookWorker(
        database=database,
        settings=settings,
        connector_service=service,
        policy=WebhookWorkerPolicy(batch_size=1, poll_interval_seconds=1, stale_claim_seconds=60),
    )
    try:
        assert asyncio.run(worker.run_once()) == 1
        with database.session() as session:
            receipt = session.get(ConnectorWebhookReceiptModel, receipt_id)
            assert receipt is not None
            assert receipt.status == "completed"
            assert receipt.attempt_count == 2
            assert receipt.correlation_id == correlation_id
            assert receipt.error_summary is None
            assert receipt.processed_at is not None
            assert (
                session.scalar(select(FindingModel).where(FindingModel.tenant_id == str(tenant_id)))
                is not None
            )
    finally:
        InterruptibleWebhookConnector.hang = True
        database.dispose()


def test_webhook_worker_claims_only_due_or_stale_receipts(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    database = Database(settings.database_url)
    database.create_schema()
    tenant_id = uuid4()
    connector_id = uuid4()
    now = datetime.now(UTC)
    with database.session() as session:
        session.add(TenantModel(id=str(tenant_id), name="webhook claim test"))
        session.flush()
        session.add(
            ConnectorConfigurationModel(
                id=str(connector_id),
                tenant_id=str(tenant_id),
                name="interruptible mock",
                adapter_type="interruptible",
                enabled=True,
            )
        )
        session.flush()
        due_id = str(uuid4())
        future_id = str(uuid4())
        stale_id = str(uuid4())
        session.add_all(
            [
                ConnectorWebhookReceiptModel(
                    id=due_id,
                    tenant_id=str(tenant_id),
                    connector_id=str(connector_id),
                    event_id="due-event",
                    body_sha256="a" * 64,
                    status="retry_scheduled",
                    attempt_count=1,
                    next_attempt_at=now - timedelta(seconds=1),
                ),
                ConnectorWebhookReceiptModel(
                    id=future_id,
                    tenant_id=str(tenant_id),
                    connector_id=str(connector_id),
                    event_id="future-event",
                    body_sha256="b" * 64,
                    status="retry_scheduled",
                    attempt_count=1,
                    next_attempt_at=now + timedelta(minutes=5),
                ),
                ConnectorWebhookReceiptModel(
                    id=stale_id,
                    tenant_id=str(tenant_id),
                    connector_id=str(connector_id),
                    event_id="stale-event",
                    body_sha256="c" * 64,
                    status="processing",
                    attempt_count=1,
                    processing_started_at=now - timedelta(minutes=16),
                ),
            ]
        )
    worker = ConnectorWebhookWorker(
        database=database,
        settings=settings,
        policy=WebhookWorkerPolicy(batch_size=10, poll_interval_seconds=1, stale_claim_seconds=900),
    )
    try:
        with database.session() as session:
            claims = worker.claim_due_receipts(session, now=now)
            assert {claim.id for claim in claims} == {due_id, stale_id}
            due = session.get(ConnectorWebhookReceiptModel, due_id)
            stale = session.get(ConnectorWebhookReceiptModel, stale_id)
            future = session.get(ConnectorWebhookReceiptModel, future_id)
            assert due is not None and due.status == "claimed"
            assert stale is not None and stale.status == "claimed"
            assert future is not None and future.status == "retry_scheduled"
    finally:
        database.dispose()
