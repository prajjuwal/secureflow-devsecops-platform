"""Bounded, opt-in HTTP latency smoke test for a local SecureFlow API.

This is deliberately not a capacity claim or a replacement for a reviewed load
test plan. It provides a repeatable release gate for a disposable local stack
without accepting an arbitrary remote target or logging authorization data.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import statistics
import sys
import time
from collections.abc import Sequence
from urllib.parse import urlparse

import httpx


def _loopback_target(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise argparse.ArgumentTypeError("performance smoke targets must use loopback HTTP")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise argparse.ArgumentTypeError("target must not contain credentials, query, or fragment")
    return value.rstrip("/")


def _positive_bounded(value: str, *, field: str, maximum: int) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{field} must be an integer") from exc
    if not 1 <= parsed <= maximum:
        raise argparse.ArgumentTypeError(f"{field} must be between 1 and {maximum}")
    return parsed


def _percentile_95(values: Sequence[float]) -> float:
    ordered = sorted(values)
    position = max(0, min(len(ordered) - 1, int((len(ordered) - 1) * 0.95)))
    return ordered[position]


async def _request_once(client: httpx.AsyncClient, url: str, headers: dict[str, str]) -> float:
    started = time.perf_counter()
    response = await client.get(url, headers=headers)
    elapsed_ms = (time.perf_counter() - started) * 1_000
    response.raise_for_status()
    return elapsed_ms


async def _run(args: argparse.Namespace) -> list[float]:
    endpoint = f"{args.base_url}/healthz"
    headers: dict[str, str] = {}
    token = os.environ.get("SECUREFLOW_PERF_BEARER_TOKEN")
    if token:
        # Health does not require authentication, but accepting an optional token
        # enables gateway exercise without ever displaying the value.
        headers["Authorization"] = f"Bearer {token}"
    limiter = asyncio.Semaphore(args.concurrency)

    async with httpx.AsyncClient(timeout=httpx.Timeout(args.timeout_seconds)) as client:

        async def bounded_request() -> float:
            async with limiter:
                return await _request_once(client, endpoint, headers)

        return list(await asyncio.gather(*(bounded_request() for _ in range(args.requests))))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", type=_loopback_target, default="http://127.0.0.1:8000")
    parser.add_argument(
        "--requests",
        type=lambda value: _positive_bounded(value, field="requests", maximum=500),
        default=40,
    )
    parser.add_argument(
        "--concurrency",
        type=lambda value: _positive_bounded(value, field="concurrency", maximum=50),
        default=4,
    )
    parser.add_argument("--timeout-seconds", type=float, default=5.0)
    parser.add_argument("--p95-max-ms", type=float, default=500.0)
    args = parser.parse_args()
    if args.timeout_seconds <= 0 or args.timeout_seconds > 30:
        parser.error("--timeout-seconds must be greater than 0 and at most 30")
    if args.p95_max_ms <= 0:
        parser.error("--p95-max-ms must be greater than 0")
    if args.concurrency > args.requests:
        parser.error("--concurrency must not exceed --requests")

    try:
        timings = asyncio.run(_run(args))
    except (httpx.HTTPError, OSError) as exc:
        print(f"performance smoke failed safely: {type(exc).__name__}", file=sys.stderr)
        return 1
    p95 = _percentile_95(timings)
    print(
        "performance smoke complete "
        f"requests={len(timings)} concurrency={args.concurrency} "
        f"median_ms={statistics.median(timings):.1f} p95_ms={p95:.1f}"
    )
    if p95 > args.p95_max_ms:
        print(f"p95 exceeded configured budget of {args.p95_max_ms:.1f} ms", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
