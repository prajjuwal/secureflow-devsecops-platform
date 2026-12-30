"""Authentication adapters. Local JWTs are development-only by design."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import UUID

import jwt
from devsecops_domain.enums import Role
from jwt import InvalidTokenError, PyJWKClient

from devsecops_security.rbac import RequestPrincipal


class AuthenticationError(ValueError):
    pass


class AuthenticationSettings(Protocol):
    environment: str
    auth_mode: str
    local_auth_secret: str | None
    local_auth_issuer: str
    local_auth_audience: str
    oidc_jwks_url: str | None
    oidc_issuer: str | None
    oidc_audience: str | None
    oidc_role_claim: str


def _parse_uuid_collection(values: Any, claim_name: str) -> frozenset[UUID]:
    if not isinstance(values, list):
        raise AuthenticationError(f"invalid {claim_name} claim in token")
    try:
        return frozenset(UUID(str(value)) for value in values)
    except ValueError as exc:
        raise AuthenticationError("invalid resource scope in token") from exc


def _parse_string_collection(values: Any, claim_name: str) -> frozenset[str]:
    if not isinstance(values, list) or not all(
        isinstance(value, str) and value for value in values
    ):
        raise AuthenticationError(f"invalid {claim_name} claim in token")
    return frozenset(values)


def _principal_from_claims(
    claims: dict[str, Any], method: str, role_claim: str
) -> RequestPrincipal:
    try:
        roles = frozenset(
            Role(value) for value in _parse_string_collection(claims.get(role_claim), role_claim)
        )
        return RequestPrincipal(
            subject=str(claims["sub"]),
            tenant_id=UUID(str(claims["tenant_id"])),
            roles=roles,
            business_units=_parse_string_collection(
                claims.get("business_units", []), "business_units"
            ),
            application_ids=_parse_uuid_collection(
                claims.get("application_ids", []), "application_ids"
            ),
            repository_ids=_parse_uuid_collection(
                claims.get("repository_ids", []), "repository_ids"
            ),
            authentication_method=method,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise AuthenticationError("token claims do not contain a valid principal") from exc


def issue_local_development_token(
    *,
    subject: str,
    tenant_id: UUID,
    roles: list[Role],
    secret: str,
    issuer: str,
    audience: str,
    expires_in_minutes: int = 60,
    business_units: list[str] | None = None,
    application_ids: list[UUID] | None = None,
    repository_ids: list[UUID] | None = None,
) -> str:
    """Issue a signed development token; callers must never use this in production."""

    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": subject,
            "tenant_id": str(tenant_id),
            "roles": [role.value for role in roles],
            "business_units": business_units or [],
            "application_ids": [str(item) for item in application_ids or []],
            "repository_ids": [str(item) for item in repository_ids or []],
            "iss": issuer,
            "aud": audience,
            "iat": now,
            "exp": now + timedelta(minutes=expires_in_minutes),
        },
        secret,
        algorithm="HS256",
    )


def authenticate_bearer_token(token: str, settings: AuthenticationSettings) -> RequestPrincipal:
    """Validate a token and return a normalized principal, failing closed on errors."""

    try:
        if settings.auth_mode == "local":
            if settings.environment not in {"development", "test"}:
                raise AuthenticationError(
                    "local authentication is disabled outside development or test"
                )
            if not settings.local_auth_secret:
                raise AuthenticationError("local authentication secret is not configured")
            claims = jwt.decode(
                token,
                settings.local_auth_secret,
                algorithms=["HS256"],
                issuer=settings.local_auth_issuer,
                audience=settings.local_auth_audience,
                options={"require": ["sub", "tenant_id", "roles", "exp", "iss", "aud"]},
            )
            return _principal_from_claims(claims, "local-jwt", "roles")

        if settings.auth_mode == "oidc":
            if not all((settings.oidc_jwks_url, settings.oidc_issuer, settings.oidc_audience)):
                raise AuthenticationError("OIDC issuer, audience, and JWKS URL must be configured")
            assert settings.oidc_jwks_url is not None
            signing_key = PyJWKClient(settings.oidc_jwks_url).get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256", "ES256"],
                issuer=settings.oidc_issuer,
                audience=settings.oidc_audience,
                options={"require": ["sub", "tenant_id", "exp", "iss", "aud"]},
            )
            return _principal_from_claims(claims, "oidc-jwt", settings.oidc_role_claim)
    except InvalidTokenError as exc:
        raise AuthenticationError("invalid or expired bearer token") from exc

    raise AuthenticationError("unsupported authentication mode")
