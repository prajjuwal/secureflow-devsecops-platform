"""API edge controls: request limits, correlation IDs, headers, and local rate limiting."""

from __future__ import annotations

import asyncio
import hmac
import time
from collections import defaultdict, deque
from uuid import UUID, uuid4

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp


def _error(code: str, message: str, correlation_id: str) -> JSONResponse:
    response = JSONResponse(
        status_code=413 if code == "request_too_large" else 400,
        content={"error": {"code": code, "message": message, "correlation_id": correlation_id}},
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cache-Control"] = "no-store"
    return response


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        supplied = request.headers.get("X-Correlation-ID")
        try:
            correlation_id = str(UUID(supplied)) if supplied else str(uuid4())
        except ValueError:
            correlation_id = str(uuid4())
        request.state.correlation_id = correlation_id
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = correlation_id
        return response


class RequestSecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        max_bytes = request.app.state.settings.request_max_bytes
        supplied_length = request.headers.get("content-length")
        correlation_id = getattr(request.state, "correlation_id", str(uuid4()))
        if supplied_length:
            try:
                if int(supplied_length) > max_bytes:
                    return _error(
                        "request_too_large",
                        "Request body exceeds the configured limit.",
                        correlation_id,
                    )
            except ValueError:
                return _error("invalid_request", "Content-Length is invalid.", correlation_id)
        else:
            # Starlette caches this body for downstream parsing. Deploy an ingress body limit too:
            # this guard cannot prevent a malicious peer from consuming socket bandwidth.
            body = await request.body()
            if len(body) > max_bytes:
                return _error(
                    "request_too_large",
                    "Request body exceeds the configured limit.",
                    correlation_id,
                )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"
        return response


class BrowserSessionCSRFMiddleware(BaseHTTPMiddleware):
    """Require a same-site double-submit token for cookie-authenticated writes.

    Header bearer credentials remain suitable for service-to-service clients and
    do not use browser cookie state. Webhooks have no browser session cookie and
    therefore retain their independent signature verification boundary.
    """

    _UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        settings = request.app.state.settings
        if (
            request.method not in self._UNSAFE_METHODS
            or not settings.browser_session_enabled
            or request.headers.get("authorization")
            or not request.cookies.get(settings.browser_session_cookie_name)
        ):
            return await call_next(request)

        supplied = request.headers.get("X-CSRF-Token")
        expected = request.cookies.get(settings.browser_csrf_cookie_name)
        if not supplied or not expected or not hmac.compare_digest(supplied, expected):
            correlation_id = getattr(request.state, "correlation_id", str(uuid4()))
            response = JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "code": "csrf_required",
                        "message": "A valid browser CSRF token is required.",
                        "correlation_id": correlation_id,
                    }
                },
            )
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Cache-Control"] = "no-store"
            return response
        return await call_next(request)


class LocalRateLimitMiddleware(BaseHTTPMiddleware):
    """Process-local safety net; production must use a shared gateway/Redis limiter."""

    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path in {"/healthz", "/readyz"}:
            return await call_next(request)
        client_key = request.client.host if request.client else "unknown"
        now = time.monotonic()
        limit = request.app.state.settings.rate_limit_per_minute
        async with self._lock:
            bucket = self._requests[client_key]
            while bucket and bucket[0] <= now - 60:
                bucket.popleft()
            if len(bucket) >= limit:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "code": "rate_limited",
                            "message": "Too many requests. Retry later.",
                            "correlation_id": getattr(
                                request.state, "correlation_id", str(uuid4())
                            ),
                        }
                    },
                )
            bucket.append(now)
        return await call_next(request)
