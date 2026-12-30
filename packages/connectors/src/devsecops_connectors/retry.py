"""Bounded retry primitives for connector operations."""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Awaitable, Callable

from devsecops_connectors.base import RetryPolicy


class ConnectorTransientError(RuntimeError):
    """A connector error that may be retried without changing request semantics."""


class ConnectorRateLimitError(ConnectorTransientError):
    """A retryable rate limit with an adapter-provided minimum retry delay."""

    def __init__(self, retry_after_seconds: float) -> None:
        if retry_after_seconds < 0:
            raise ValueError("retry_after_seconds must not be negative")
        super().__init__("connector rate limit reached")
        self.retry_after_seconds = retry_after_seconds


def retry_delay_seconds(
    policy: RetryPolicy, attempt: int, *, jitter_fraction: float | None = None
) -> float:
    """Return exponential backoff with bounded positive/negative jitter.

    ``attempt`` is one-indexed, which makes the first retry use
    ``base_delay_seconds``.  Callers can inject a fraction in tests.
    """

    if attempt < 1:
        raise ValueError("attempt must be at least one")
    raw: float = min(
        float(policy.max_delay_seconds), policy.base_delay_seconds * (2 ** (attempt - 1))
    )
    jitter: float = (
        jitter_fraction
        if jitter_fraction is not None
        else (float(secrets.randbelow(10_001)) / 10_000) * 2 - 1
    )
    if not -1.0 <= jitter <= 1.0:
        raise ValueError("jitter_fraction must be between -1.0 and 1.0")
    delayed = raw * (1 + (policy.jitter_ratio * jitter))
    return float(max(0.0, min(float(policy.max_delay_seconds), delayed)))


async def retry_transient_operation[T](
    operation: Callable[[], Awaitable[T]],
    policy: RetryPolicy,
    *,
    sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
) -> T:
    """Run only explicitly transient operations with an auditable retry budget."""

    last_error: ConnectorTransientError | None = None
    for attempt in range(1, policy.max_attempts + 1):
        try:
            return await operation()
        except ConnectorTransientError as exc:
            last_error = exc
            if attempt == policy.max_attempts:
                break
            await sleep(retry_delay_seconds(policy, attempt))
    assert last_error is not None
    raise last_error
