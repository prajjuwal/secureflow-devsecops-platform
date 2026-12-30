"""Durable connector-sync polling and claim tests."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from devsecops_worker.connector_sync import ConnectorSyncWorker, SyncWorkerPolicy
from sqlalchemy.orm import Session

from devsecops_api.database import Database
from devsecops_api.models import ConnectorConfigurationModel, ConnectorSyncJobModel, TenantModel
from devsecops_api.settings import Settings


class RecordingConnectorService:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def run_sync_job(
        self,
        session: Session,
        *,
        settings: Settings,
        tenant_id: UUID,
        job: ConnectorSyncJobModel,
    ) -> ConnectorSyncJobModel:
        del session, settings
        self.calls.append(job.id)
        assert tenant_id == UUID(job.tenant_id)
        assert job.status == "claimed"
        job.status = "completed"
        return job


def _database(tmp_path: Path) -> Database:
    database = Database(f"sqlite:///{(tmp_path / 'worker.db').as_posix()}")
    database.create_schema()
    return database


def _insert_jobs(database: Database, *, now: datetime) -> tuple[str, str, str]:
    tenant_id = str(uuid4())
    connector_id = str(uuid4())
    due_id = str(uuid4())
    future_id = str(uuid4())
    stale_id = str(uuid4())
    with database.session() as session:
        session.add(TenantModel(id=tenant_id, name="worker-test"))
        session.flush()
        session.add(
            ConnectorConfigurationModel(
                id=connector_id,
                tenant_id=tenant_id,
                name="offline-mock",
                adapter_type="mock",
                enabled=True,
            )
        )
        session.flush()
        session.add_all(
            [
                ConnectorSyncJobModel(
                    id=due_id,
                    tenant_id=tenant_id,
                    connector_id=connector_id,
                    idempotency_key="sync-due-00000001",
                    status="retry_scheduled",
                    triggered_by="test",
                    correlation_id=str(uuid4()),
                    next_attempt_at=now - timedelta(seconds=1),
                ),
                ConnectorSyncJobModel(
                    id=future_id,
                    tenant_id=tenant_id,
                    connector_id=connector_id,
                    idempotency_key="sync-future-000001",
                    status="retry_scheduled",
                    triggered_by="test",
                    correlation_id=str(uuid4()),
                    next_attempt_at=now + timedelta(minutes=5),
                ),
                ConnectorSyncJobModel(
                    id=stale_id,
                    tenant_id=tenant_id,
                    connector_id=connector_id,
                    idempotency_key="sync-stale-0000001",
                    status="claimed",
                    triggered_by="test",
                    correlation_id=str(uuid4()),
                    started_at=now - timedelta(minutes=16),
                ),
            ]
        )
    return due_id, future_id, stale_id


def test_worker_claims_due_and_stale_jobs_but_not_future_jobs(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    database = _database(tmp_path)
    due_id, future_id, stale_id = _insert_jobs(database, now=now)
    service = RecordingConnectorService()
    worker = ConnectorSyncWorker(
        database=database,
        settings=Settings(environment="test", database_url="sqlite://"),
        connector_service=service,  # type: ignore[arg-type]
        policy=SyncWorkerPolicy(batch_size=10, poll_interval_seconds=1, stale_claim_seconds=900),
    )

    assert asyncio.run(worker.run_once(now=now)) == 2
    assert set(service.calls) == {due_id, stale_id}

    with database.session() as session:
        assert session.get(ConnectorSyncJobModel, due_id).status == "completed"
        assert session.get(ConnectorSyncJobModel, stale_id).status == "completed"
        assert session.get(ConnectorSyncJobModel, future_id).status == "retry_scheduled"
    database.dispose()


def test_sync_worker_policy_rejects_unbounded_claim_configuration() -> None:
    with pytest.raises(ValueError, match="between"):
        SyncWorkerPolicy(batch_size=0)
    with pytest.raises(ValueError, match="stale"):
        SyncWorkerPolicy(stale_claim_seconds=1)
