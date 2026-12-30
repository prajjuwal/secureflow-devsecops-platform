"""Authentication failure tests, including forged-role and environment boundaries."""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
from devsecops_domain.enums import Role
from devsecops_security.auth import (
    AuthenticationError,
    authenticate_bearer_token,
    issue_local_development_token,
)
from tests.helpers import TEST_AUTH_AUDIENCE, TEST_AUTH_ISSUER, TEST_AUTH_SECRET


def _settings(*, environment: str = "test") -> SimpleNamespace:
    return SimpleNamespace(
        environment=environment,
        auth_mode="local",
        local_auth_secret=TEST_AUTH_SECRET,
        local_auth_issuer=TEST_AUTH_ISSUER,
        local_auth_audience=TEST_AUTH_AUDIENCE,
        oidc_jwks_url=None,
        oidc_issuer=None,
        oidc_audience=None,
        oidc_role_claim="roles",
    )


def test_valid_local_token_creates_a_normalized_principal() -> None:
    tenant_id = uuid4()
    token = issue_local_development_token(
        subject="developer-1",
        tenant_id=tenant_id,
        roles=[Role.DEVELOPER],
        secret=TEST_AUTH_SECRET,
        issuer=TEST_AUTH_ISSUER,
        audience=TEST_AUTH_AUDIENCE,
        business_units=["payments"],
    )

    principal = authenticate_bearer_token(token, _settings())

    assert principal.subject == "developer-1"
    assert principal.tenant_id == tenant_id
    assert principal.roles == frozenset({Role.DEVELOPER})
    assert principal.business_units == frozenset({"payments"})


@pytest.mark.security
def test_forged_administrator_role_claim_is_rejected() -> None:
    forged_token = jwt.encode(
        {
            "sub": "attacker",
            "tenant_id": str(uuid4()),
            "roles": [Role.PLATFORM_ADMINISTRATOR.value],
            "iss": TEST_AUTH_ISSUER,
            "aud": TEST_AUTH_AUDIENCE,
            "exp": 4_102_444_800,
        },
        "attacker-controlled-secret-that-is-long-enough-for-hs256",
        algorithm="HS256",
    )

    with pytest.raises(AuthenticationError):
        authenticate_bearer_token(forged_token, _settings())


@pytest.mark.security
def test_local_tokens_are_rejected_in_production_even_when_the_signature_is_valid() -> None:
    token = issue_local_development_token(
        subject="developer-1",
        tenant_id=uuid4(),
        roles=[Role.DEVELOPER],
        secret=TEST_AUTH_SECRET,
        issuer=TEST_AUTH_ISSUER,
        audience=TEST_AUTH_AUDIENCE,
    )

    with pytest.raises(AuthenticationError, match="disabled outside development or test"):
        authenticate_bearer_token(token, _settings(environment="production"))


@pytest.mark.security
def test_malformed_resource_scope_claim_is_rejected_instead_of_silently_dropping_scope() -> None:
    token = jwt.encode(
        {
            "sub": "developer-1",
            "tenant_id": str(uuid4()),
            "roles": [Role.DEVELOPER.value],
            "application_ids": "not-a-list",
            "iss": TEST_AUTH_ISSUER,
            "aud": TEST_AUTH_AUDIENCE,
            "exp": 4_102_444_800,
        },
        TEST_AUTH_SECRET,
        algorithm="HS256",
    )

    with pytest.raises(AuthenticationError, match="token claims do not contain a valid principal"):
        authenticate_bearer_token(token, _settings())
