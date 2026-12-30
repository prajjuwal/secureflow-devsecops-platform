"""Local browser-session and CSRF boundary coverage."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from tests.helpers import TEST_AUTH_AUDIENCE, TEST_AUTH_ISSUER, TEST_AUTH_SECRET, auth_headers

from devsecops_api.app import create_app
from devsecops_api.settings import Settings


@pytest.fixture
def browser_session_client(tmp_path: Path) -> Iterator[TestClient]:
    settings = Settings(
        environment="test",
        database_url=f"sqlite:///{(tmp_path / 'browser-session.db').as_posix()}",
        auto_create_schema=True,
        auth_mode="local",
        local_auth_secret=SecretStr(TEST_AUTH_SECRET),
        local_auth_issuer=TEST_AUTH_ISSUER,
        local_auth_audience=TEST_AUTH_AUDIENCE,
        cors_allowed_origins=["http://testserver"],
        browser_session_enabled=True,
        local_browser_token_exchange_enabled=True,
    )
    with TestClient(create_app(settings)) as client:
        yield client


def test_local_browser_exchange_uses_httponly_session_and_csrf_protects_writes(
    browser_session_client: TestClient,
) -> None:
    tenant_id = uuid4()
    exchange = browser_session_client.post(
        "/api/v1/auth/browser-session",
        headers=auth_headers(tenant_id, []),
    )

    assert exchange.status_code == 200, exchange.text
    assert exchange.json()["expires_in_seconds"] == 3600
    set_cookie = exchange.headers.get("set-cookie", "")
    assert "secureflow_session=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=strict" in set_cookie
    assert "secureflow_csrf=" in set_cookie

    session = browser_session_client.get("/api/v1/session")
    csrf_token = browser_session_client.cookies.get("secureflow_csrf")
    assert csrf_token is not None
    denied_logout = browser_session_client.post("/api/v1/auth/browser-session/logout")
    allowed_logout = browser_session_client.post(
        "/api/v1/auth/browser-session/logout",
        headers={"X-CSRF-Token": csrf_token},
    )
    after_logout = browser_session_client.get("/api/v1/session")

    assert session.status_code == 200, session.text
    assert denied_logout.status_code == 403
    assert denied_logout.json()["error"]["code"] == "csrf_required"
    assert allowed_logout.status_code == 204
    assert after_logout.status_code == 401
