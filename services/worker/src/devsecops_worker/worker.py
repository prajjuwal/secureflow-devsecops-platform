"""Transactional outbox consumer boundary.

The worker can make bounded in-process retries when a reviewed publisher is
supplied. A real transport must preserve the idempotency key and add durable
leases, retries, dead-letter handling, and delivery observability.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from devsecops_api.models import OutboxEventModel

logger = logging.getLogger(__name__)


class EventPublisher(Protocol):
    def publish(self, event: OutboxEventModel) -> None: ...


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Bounded in-process retries; a future broker still needs durable retries/DLQ."""

    max_attempts: int = 3
    initial_delay_seconds: float = 0.1
    maximum_delay_seconds: float = 2.0

    def __post_init__(self) -> None:
        if self.max_attempts < 1 or self.max_attempts > 10:
            raise ValueError("max_attempts must be between 1 and 10")
        if (
            self.initial_delay_seconds < 0
            or self.maximum_delay_seconds < self.initial_delay_seconds
        ):
            raise ValueError("retry delays must be non-negative and bounded")

    def delay_for_retry(self, retry_number: int) -> float:
        """Return deterministic exponential backoff for retry numbers starting at one."""
        if retry_number < 1:
            raise ValueError("retry_number starts at one")
        delay = self.initial_delay_seconds * float(2 ** (retry_number - 1))
        return min(delay, self.maximum_delay_seconds)


class OutboxWorker:
    def __init__(
        self,
        *,
        retry_policy: RetryPolicy | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._retry_policy = retry_policy or RetryPolicy()
        self._sleeper = sleeper

    def dispatch(self, event: OutboxEventModel, publisher: EventPublisher) -> bool:
        """Attempt a bounded, idempotency-key-preserving publication.

        A false return deliberately leaves the database row unpublished. It does
        not create a dead-letter record because this service does not yet own a
        durable broker or lease table.
        """
        for attempt in range(1, self._retry_policy.max_attempts + 1):
            try:
                publisher.publish(event)
            except Exception as exc:  # Publisher implementation is an integration boundary.
                if attempt == self._retry_policy.max_attempts:
                    logger.error(
                        "outbox publication exhausted retries",
                        extra={
                            "event_id": event.id,
                            "event_type": event.event_type,
                            "attempts": attempt,
                            "error_type": type(exc).__name__,
                        },
                    )
                    return False
                logger.warning(
                    "outbox publication failed; retrying",
                    extra={
                        "event_id": event.id,
                        "event_type": event.event_type,
                        "attempt": attempt,
                        "error_type": type(exc).__name__,
                    },
                )
                self._sleeper(self._retry_policy.delay_for_retry(attempt))
            else:
                event.published_at = datetime.now(UTC)
                return True
        return False

    def publish_batch(self, session: Session, publisher: EventPublisher, limit: int = 100) -> int:
        events = list(
            session.scalars(
                select(OutboxEventModel)
                .where(OutboxEventModel.published_at.is_(None))
                .order_by(OutboxEventModel.created_at, OutboxEventModel.id)
                .limit(limit)
            )
        )
        published = 0
        for event in events:
            # Publisher must be idempotent on this key; mark only after it returns.
            if self.dispatch(event, publisher):
                published += 1
        return published


def run() -> None:
    from devsecops_api.database import Database
    from devsecops_api.settings import get_settings
    from devsecops_worker.connector_sync import ConnectorSyncWorker, ConnectorWebhookWorker

    settings = get_settings()
    database = Database(settings.database_url)
    logger.warning("starting connector recovery workers; no outbox event publisher is configured")

    async def run_recovery_workers() -> None:
        await asyncio.gather(
            ConnectorSyncWorker(database=database, settings=settings).run_forever(),
            ConnectorWebhookWorker(database=database, settings=settings).run_forever(),
        )

    try:
        asyncio.run(run_recovery_workers())
    finally:
        database.dispose()
