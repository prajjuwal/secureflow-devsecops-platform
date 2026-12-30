"""FastAPI dependencies that establish authentication and database boundaries."""

from __future__ import annotations

from collections.abc import Generator
from types import SimpleNamespace
from typing import cast

from devsecops_security.auth import AuthenticationError, authenticate_bearer_token
from devsecops_security.rbac import RequestPrincipal
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from devsecops_api.database import Database
from devsecops_api.errors import ApiError
from devsecops_api.settings import Settings

bearer_scheme = HTTPBearer(auto_error=False)


def get_runtime_settings(request: Request) -> Settings:
    return cast(Settings, request.app.state.settings)


def get_database(request: Request) -> Database:
    return cast(Database, request.app.state.database)


def get_session(database: Database = Depends(get_database)) -> Generator[Session, None, None]:
    session = database.session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_correlation_id(request: Request) -> str:
    return cast(str, request.state.correlation_id)


def get_principal(
    request: Request,
    settings: Settings = Depends(get_runtime_settings),
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> RequestPrincipal:
    token: str | None = None
    if credentials is not None and credentials.scheme.lower() == "bearer":
        token = credentials.credentials
    elif settings.browser_session_enabled:
        token = request.cookies.get(settings.browser_session_cookie_name)
    if not token:
        raise ApiError(401, "authentication_required", "A bearer token is required.")
    auth_settings = SimpleNamespace(
        environment=settings.environment,
        auth_mode=settings.auth_mode,
        local_auth_secret=settings.local_auth_secret_value,
        local_auth_issuer=settings.local_auth_issuer,
        local_auth_audience=settings.local_auth_audience,
        oidc_jwks_url=settings.oidc_jwks_url,
        oidc_issuer=settings.oidc_issuer,
        oidc_audience=settings.oidc_audience,
        oidc_role_claim=settings.oidc_role_claim,
    )
    try:
        return authenticate_bearer_token(token, auth_settings)
    except AuthenticationError as exc:
        raise ApiError(401, "invalid_token", "The bearer token is invalid or expired.") from exc
