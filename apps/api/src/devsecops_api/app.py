"""Application factory; production startup requires migrations and external controls."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from devsecops_api.agent_routes import router as agent_router
from devsecops_api.database import Database
from devsecops_api.errors import ApiError
from devsecops_api.middleware import (
    BrowserSessionCSRFMiddleware,
    CorrelationIdMiddleware,
    LocalRateLimitMiddleware,
    RequestSecurityMiddleware,
)
from devsecops_api.phase3_routes import router as phase3_router
from devsecops_api.routes import router
from devsecops_api.schemas import ErrorBody, ErrorEnvelope, HealthResponse
from devsecops_api.settings import Settings, get_settings

logger = logging.getLogger("devsecops.api")


def _error_response(status_code: int, code: str, message: str, request: Request) -> JSONResponse:
    correlation_id = getattr(request.state, "correlation_id", "unavailable")
    return JSONResponse(
        status_code=status_code,
        content=ErrorEnvelope(
            error=ErrorBody(code=code, message=message, correlation_id=correlation_id)
        ).model_dump(),
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    runtime_settings = settings or get_settings()
    database = Database(runtime_settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if runtime_settings.auto_create_schema:
            database.create_schema()
        yield
        database.dispose()

    app = FastAPI(
        title=runtime_settings.app_name,
        version=runtime_settings.api_version,
        lifespan=lifespan,
        openapi_url="/api/v1/openapi.json",
        docs_url="/docs",
        redoc_url=None,
    )
    app.state.settings = runtime_settings
    app.state.database = database
    app.add_middleware(
        CORSMiddleware,
        allow_origins=runtime_settings.cors_allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Correlation-ID",
            "Idempotency-Key",
            "X-CSRF-Token",
        ],
        max_age=600,
    )
    app.add_middleware(LocalRateLimitMiddleware)
    app.add_middleware(RequestSecurityMiddleware)
    app.add_middleware(BrowserSessionCSRFMiddleware)
    app.add_middleware(CorrelationIdMiddleware)

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, error: ApiError) -> JSONResponse:
        return _error_response(error.status_code, error.code, error.message, request)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, error: RequestValidationError
    ) -> JSONResponse:
        logger.info(
            "request validation failed",
            extra={"correlation_id": getattr(request.state, "correlation_id", None)},
        )
        return _error_response(422, "validation_error", "Request validation failed.", request)

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, error: StarletteHTTPException) -> JSONResponse:
        return _error_response(
            error.status_code, "http_error", "Request could not be completed.", request
        )

    @app.exception_handler(Exception)
    async def unexpected_error_handler(request: Request, error: Exception) -> JSONResponse:
        logger.exception(
            "unhandled API exception",
            extra={"correlation_id": getattr(request.state, "correlation_id", None)},
        )
        return _error_response(500, "internal_error", "An internal error occurred.", request)

    @app.get("/healthz", response_model=HealthResponse, include_in_schema=False)
    def healthz() -> HealthResponse:
        return HealthResponse(status="ok", version=runtime_settings.api_version)

    @app.get("/readyz", response_model=HealthResponse, include_in_schema=False)
    def readyz() -> HealthResponse:
        try:
            with database.engine.connect() as connection:
                connection.exec_driver_sql("SELECT 1")
        except Exception as exc:
            raise ApiError(503, "not_ready", "Service dependencies are not ready.") from exc
        return HealthResponse(status="ok", version=runtime_settings.api_version)

    app.include_router(router)
    app.include_router(phase3_router)
    app.include_router(agent_router)
    return app


app = create_app()


def run() -> None:
    import uvicorn

    uvicorn.run("devsecops_api.app:app", host="127.0.0.1", port=8000, reload=False)
