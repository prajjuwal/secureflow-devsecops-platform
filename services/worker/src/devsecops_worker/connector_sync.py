"""Polling worker for durable connector synchronization jobs.

The worker claims only due queued/retry jobs, uses row locking on databases that
support it, and leaves unknown failures recoverable through a bounded stale-claim
timeout. It does not create a vendor transport or weaken connector authorization.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from devsecops_api.connector_service import ConnectorService
from devsecops_api.database import Database
from devsecops_api.models import ConnectorSyncJobModel, ConnectorWebhookReceiptModel
from devsecops_api.settings import Settings

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class SyncWorkerPolicy:
    """Bounded polling and stale-claim recovery for connector synchronization."""

    batch_size: int = 10
    poll_interval_seconds: float = 1.0
    stale_claim_seconds: float = 900.0

    def __post_init__(self) -> None:
        if not 1 <= self.batch_size <= 100:
            raise ValueError("batch_size must be between 1 and 100")
        if self.poll_interval_seconds <= 0 or self.stale_claim_seconds < 60:
            raise ValueError(
                "poll interval must be positive and stale claims must last at least 60 seconds"
            )


@dataclass(frozen=True, slots=True)
class ClaimedSyncJob:
    id: str
    tenant_id: str


class ConnectorSyncWorker:
    """Claims database-backed sync work before invoking the connector service."""

    def __init__(
        self,
        *,
        database: Database,
        settings: Settings,
        connector_service: ConnectorService | None = None,
        policy: SyncWorkerPolicy | None = None,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> None:
        self._database = database
        self._settings = settings
        self._connector_service = connector_service or ConnectorService()
        self._policy = policy or SyncWorkerPolicy()
        self._sleep = sleep

    def claim_due_jobs(
        self, session: Session, *, now: datetime | None = None
    ) -> tuple[ClaimedSyncJob, ...]:
        """Atomically claim due jobs in the current transaction where locking is available."""
        current_time = now or datetime.now(UTC)
        stale_before = current_time - timedelta(seconds=self._policy.stale_claim_seconds)
        due = or_(
            ConnectorSyncJobModel.status == "queued",
            and_(
                ConnectorSyncJobModel.status == "retry_scheduled",
                ConnectorSyncJobModel.next_attempt_at.is_not(None),
                ConnectorSyncJobModel.next_attempt_at <= current_time,
            ),
            and_(
                ConnectorSyncJobModel.status.in_(["claimed", "running"]),
                ConnectorSyncJobModel.started_at.is_not(None),
                ConnectorSyncJobModel.started_at <= stale_before,
            ),
        )
        statement = (
            select(ConnectorSyncJobModel)
            .where(due)
            .order_by(ConnectorSyncJobModel.created_at, ConnectorSyncJobModel.id)
            .limit(self._policy.batch_size)
            .with_for_update(skip_locked=True)
        )
        jobs = list(session.scalars(statement))
        claims: list[ClaimedSyncJob] = []
        for job in jobs:
            job.status = "claimed"
            job.started_at = current_time
            job.next_attempt_at = None
            claims.append(ClaimedSyncJob(id=job.id, tenant_id=job.tenant_id))
        session.flush()
        return tuple(claims)

    async def run_once(self, *, now: datetime | None = None) -> int:
        """Claim and execute one bounded batch; return the number of claimed jobs."""
        with self._database.session() as session:
            claims = self.claim_due_jobs(session, now=now)
        for claim in claims:
            await self._run_claimed_job(claim)
        return len(claims)

    async def run_forever(self) -> None:
        """Poll until the hosting process asks the task to stop."""
        while True:
            claimed = await self.run_once()
            if claimed == 0:
                await self._sleep(self._policy.poll_interval_seconds)

    async def _run_claimed_job(self, claim: ClaimedSyncJob) -> None:
        try:
            with self._database.session() as session:
                job = session.get(ConnectorSyncJobModel, claim.id)
                if job is None or job.status != "claimed" or job.tenant_id != claim.tenant_id:
                    return
                await self._connector_service.run_sync_job(
                    session,
                    settings=self._settings,
                    tenant_id=UUID(claim.tenant_id),
                    job=job,
                )
        except Exception as exc:  # Unexpected integration faults become a recoverable stale claim.
            logger.error(
                "connector sync worker execution failed",
                extra={
                    "job_id": claim.id,
                    "tenant_id": claim.tenant_id,
                    "error_type": type(exc).__name__,
                },
            )


@dataclass(frozen=True, slots=True)
class WebhookWorkerPolicy:
    """Bounded polling and stale-claim recovery for verified webhook callbacks."""

    batch_size: int = 10
    poll_interval_seconds: float = 1.0
    stale_claim_seconds: float = 900.0

    def __post_init__(self) -> None:
        if not 1 <= self.batch_size <= 100:
            raise ValueError("batch_size must be between 1 and 100")
        if self.poll_interval_seconds <= 0 or self.stale_claim_seconds < 60:
            raise ValueError(
                "poll interval must be positive and stale claims must last at least 60 seconds"
            )


@dataclass(frozen=True, slots=True)
class ClaimedWebhookReceipt:
    id: str
    tenant_id: str


class ConnectorWebhookWorker:
    """Replays only previously verified encrypted callbacks after a transient failure."""

    def __init__(
        self,
        *,
        database: Database,
        settings: Settings,
        connector_service: ConnectorService | None = None,
        policy: WebhookWorkerPolicy | None = None,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> None:
        self._database = database
        self._settings = settings
        self._connector_service = connector_service or ConnectorService()
        self._policy = policy or WebhookWorkerPolicy()
        self._sleep = sleep

    def claim_due_receipts(
        self, session: Session, *, now: datetime | None = None
    ) -> tuple[ClaimedWebhookReceipt, ...]:
        """Claim due or stale callbacks without opening a path for arbitrary replay."""

        current_time = now or datetime.now(UTC)
        stale_before = current_time - timedelta(seconds=self._policy.stale_claim_seconds)
        due = or_(
            and_(
                ConnectorWebhookReceiptModel.status == "retry_scheduled",
                ConnectorWebhookReceiptModel.next_attempt_at.is_not(None),
                ConnectorWebhookReceiptModel.next_attempt_at <= current_time,
            ),
            and_(
                ConnectorWebhookReceiptModel.status.in_(["claimed", "processing"]),
                ConnectorWebhookReceiptModel.processing_started_at.is_not(None),
                ConnectorWebhookReceiptModel.processing_started_at <= stale_before,
            ),
        )
        statement = (
            select(ConnectorWebhookReceiptModel)
            .where(due)
            .order_by(ConnectorWebhookReceiptModel.received_at, ConnectorWebhookReceiptModel.id)
            .limit(self._policy.batch_size)
            .with_for_update(skip_locked=True)
        )
        receipts = list(session.scalars(statement))
        claims: list[ClaimedWebhookReceipt] = []
        for receipt in receipts:
            receipt.status = "claimed"
            receipt.processing_started_at = current_time
            receipt.next_attempt_at = None
            claims.append(ClaimedWebhookReceipt(id=receipt.id, tenant_id=receipt.tenant_id))
        session.flush()
        return tuple(claims)

    async def run_once(self, *, now: datetime | None = None) -> int:
        with self._database.session() as session:
            claims = self.claim_due_receipts(session, now=now)
        for claim in claims:
            await self._run_claimed_receipt(claim)
        return len(claims)

    async def run_forever(self) -> None:
        while True:
            claimed = await self.run_once()
            if claimed == 0:
                await self._sleep(self._policy.poll_interval_seconds)

    async def _run_claimed_receipt(self, claim: ClaimedWebhookReceipt) -> None:
        try:
            with self._database.session() as session:
                receipt = session.get(ConnectorWebhookReceiptModel, claim.id)
                if (
                    receipt is None
                    or receipt.status != "claimed"
                    or receipt.tenant_id != claim.tenant_id
                ):
                    return
                await self._connector_service.run_claimed_webhook_receipt(
                    session,
                    settings=self._settings,
                    tenant_id=UUID(claim.tenant_id),
                    receipt=receipt,
                )
        except Exception as exc:  # A stale claim is retried; do not discard callback evidence.
            logger.error(
                "connector webhook worker execution failed",
                extra={
                    "receipt_id": claim.id,
                    "tenant_id": claim.tenant_id,
                    "error_type": type(exc).__name__,
                },
            )
