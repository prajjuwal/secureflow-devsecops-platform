"""Isolated FastAPI fixture backed by a per-test SQLite database."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from devsecops_api.app import create_app
from devsecops_api.settings import Settings
from tests.helpers import TEST_AUTH_AUDIENCE, TEST_AUTH_ISSUER, TEST_AUTH_SECRET


@pytest.fixture
def api_client(tmp_path: Path) -> Iterator[TestClient]:
    database_path = (tmp_path / "secureflow-test.db").as_posix()
    settings = Settings(
        environment="test",
        database_url=f"sqlite:///{database_path}",
        auto_create_schema=True,
        auth_mode="local",
        local_auth_secret=SecretStr(TEST_AUTH_SECRET),
        local_auth_issuer=TEST_AUTH_ISSUER,
        local_auth_audience=TEST_AUTH_AUDIENCE,
        cors_allowed_origins=["http://testserver"],
        request_max_bytes=1024,
        rate_limit_per_minute=10_000,
    )
    with TestClient(create_app(settings)) as client:
        yield client
