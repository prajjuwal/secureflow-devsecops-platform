"""Bounded outbox retry behavior tests."""

from __future__ import annotations

from types import SimpleNamespace
from typing import cast

import pytest
from devsecops_worker.worker import OutboxWorker, RetryPolicy

from devsecops_api.models import OutboxEventModel


class FlakyPublisher:
    def __init__(self, failures_before_success: int) -> None:
        self.failures_before_success = failures_before_success
        self.calls = 0

    def publish(self, event: OutboxEventModel) -> None:
        del event
        self.calls += 1
        if self.calls <= self.failures_before_success:
            raise RuntimeError("synthetic transport failure")


def _event() -> OutboxEventModel:
    return cast(
        OutboxEventModel,
        SimpleNamespace(id="event-1", event_type="finding.created", published_at=None),
    )


def test_worker_retries_without_marking_before_a_successful_delivery() -> None:
    sleeps: list[float] = []
    worker = OutboxWorker(
        retry_policy=RetryPolicy(
            max_attempts=3, initial_delay_seconds=0.25, maximum_delay_seconds=1
        ),
        sleeper=sleeps.append,
    )
    event = _event()
    publisher = FlakyPublisher(failures_before_success=2)

    assert worker.dispatch(event, publisher) is True
    assert publisher.calls == 3
    assert sleeps == [0.25, 0.5]
    assert event.published_at is not None


@pytest.mark.security
def test_worker_leaves_event_unpublished_after_bounded_failures() -> None:
    worker = OutboxWorker(
        retry_policy=RetryPolicy(max_attempts=2, initial_delay_seconds=0, maximum_delay_seconds=0),
        sleeper=lambda _: None,
    )
    event = _event()

    assert worker.dispatch(event, FlakyPublisher(failures_before_success=3)) is False
    assert event.published_at is None


def test_retry_policy_rejects_unbounded_or_invalid_values() -> None:
    with pytest.raises(ValueError, match="between"):
        RetryPolicy(max_attempts=0)
    with pytest.raises(ValueError, match="bounded"):
        RetryPolicy(initial_delay_seconds=1, maximum_delay_seconds=0)
