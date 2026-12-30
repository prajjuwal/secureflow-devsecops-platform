"""Runtime configuration. Secrets are injected; they are never committed or logged."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "SecureFlow DevSecOps API"
    environment: Literal["development", "test", "production"] = "development"
    api_version: str = "0.1.0"
    database_url: str = "sqlite:///./devsecops.db"
    # Development must opt in; production must migrate before starting the API.
    auto_create_schema: bool = False
    auth_mode: Literal["local", "oidc"] = "local"
    local_auth_secret: SecretStr | None = None
    local_auth_issuer: str = "secureflow-local"
    local_auth_audience: str = "secureflow-api"
    oidc_jwks_url: str | None = None
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_role_claim: str = "roles"
    cors_allowed_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])
    request_max_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    rate_limit_per_minute: int = Field(default=120, ge=10, le=10_000)
    evidence_store_mode: Literal["reference_only", "local_encrypted"] = "reference_only"
    evidence_local_root: Path = Path("./secureflow-evidence")
    evidence_encryption_key: SecretStr | None = None
    evidence_encryption_key_version: str = Field(default="local-v1", min_length=1, max_length=128)
    evidence_retention_days: int = Field(default=30, ge=1, le=3650)
    connector_webhook_max_age_seconds: int = Field(default=300, ge=30, le=3600)
    browser_session_enabled: bool = False
    browser_session_cookie_name: str = "secureflow_session"
    browser_csrf_cookie_name: str = "secureflow_csrf"
    browser_session_max_age_seconds: int = Field(default=3600, ge=60, le=86_400)
    # This exchange stores an already-validated development bearer in an HttpOnly cookie.
    # It is deliberately unavailable outside development/test.
    local_browser_token_exchange_enabled: bool = False

    @field_validator("cors_allowed_origins")
    @classmethod
    def forbid_wildcard_cors(cls, origins: list[str]) -> list[str]:
        if "*" in origins:
            raise ValueError("CORS wildcard is prohibited for this authenticated API")
        return origins

    @model_validator(mode="after")
    def require_key_for_local_encrypted_evidence(self) -> Settings:
        if self.evidence_store_mode == "local_encrypted" and self.evidence_encryption_key is None:
            raise ValueError(
                "EVIDENCE_ENCRYPTION_KEY is required for local encrypted evidence storage"
            )
        return self

    @model_validator(mode="after")
    def restrict_local_browser_exchange(self) -> Settings:
        if self.local_browser_token_exchange_enabled and self.environment not in {
            "development",
            "test",
        }:
            raise ValueError(
                "LOCAL_BROWSER_TOKEN_EXCHANGE_ENABLED is allowed only in development or test"
            )
        if (
            self.browser_session_cookie_name.strip() == ""
            or self.browser_csrf_cookie_name.strip() == ""
        ):
            raise ValueError("browser session cookie names must be non-empty")
        return self

    @property
    def browser_cookie_secure(self) -> bool:
        """Production browser sessions must never be transmitted over cleartext HTTP."""

        return self.environment == "production"

    @property
    def local_auth_secret_value(self) -> str | None:
        return self.local_auth_secret.get_secret_value() if self.local_auth_secret else None

    @property
    def evidence_encryption_key_value(self) -> str | None:
        return (
            self.evidence_encryption_key.get_secret_value()
            if self.evidence_encryption_key
            else None
        )

    @staticmethod
    def resolve_connector_secret(reference: str | None) -> str | None:
        """Resolve only explicitly allowlisted environment secret references.

        Production deployments should replace this with a managed secret-provider
        implementation.  Restricting names prevents connector configuration from
        becoming an arbitrary process-environment read primitive.
        """

        if not reference or not reference.startswith("env://"):
            return None
        variable_name = reference.removeprefix("env://")
        if not variable_name.startswith("SECUREFLOW_CONNECTOR_SECRET_"):
            return None
        if not variable_name.replace("_", "").isalnum():
            return None
        return os.environ.get(variable_name)


@lru_cache
def get_settings() -> Settings:
    return Settings()
