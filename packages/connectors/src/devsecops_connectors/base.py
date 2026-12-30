"""Vendor-neutral connector protocol. No vendor API is inferred here."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from devsecops_domain.canonical import CanonicalFindingV1
from pydantic import BaseModel, ConfigDict, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


class UnsupportedConnectorCapability(NotImplementedError):
    pass


class ConnectorCapabilities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    supports_incremental_sync: bool = False
    supports_webhooks: bool = False
    supports_finding_details: bool = False
    supports_asset_metadata: bool = False
    supports_acknowledge: bool = False
    supports_status_update: bool = False
    supports_rescan: bool = False
    supports_write_back: bool = False


class ConnectorConfiguration(BaseModel):
    """Persist only non-secret configuration and a secret-manager reference."""

    model_config = ConfigDict(extra="forbid")

    connector_id: UUID
    tenant_id: UUID
    adapter_type: str = Field(min_length=1, max_length=100)
    enabled: bool = False
    endpoint_allowlist: list[str] = Field(default_factory=list)
    proxy_reference: str | None = Field(default=None, max_length=512)
    tls_verify: bool = True
    credential_reference: str | None = Field(default=None, max_length=512)
    webhook_secret_reference: str | None = Field(default=None, max_length=512)
    non_secret_configuration: dict[str, Any] = Field(default_factory=dict)


class SyncCheckpoint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cursor: str | None = Field(default=None, max_length=2048)
    observed_at: datetime | None = None


class ConnectorValidationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool
    messages: list[str] = Field(default_factory=list)


class ConnectorHealth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    healthy: bool
    status: str
    observed_at: datetime = Field(default_factory=utcnow)
    detail: str | None = Field(default=None, max_length=1000)


class FindingEnvelope(BaseModel):
    """Untrusted source data before normalization. Never send payload to logs or an LLM."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    connector_id: UUID
    source_tool: str = Field(min_length=1, max_length=100)
    source_finding_id: str = Field(min_length=1, max_length=256)
    source_scan_id: str | None = Field(default=None, max_length=256)
    received_at: datetime = Field(default_factory=utcnow)
    source_cursor: str | None = Field(default=None, max_length=2048)
    payload: dict[str, Any]
    idempotency_key: str = Field(min_length=16, max_length=256)


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    max_attempts: int = 4
    base_delay_seconds: float = 0.5
    max_delay_seconds: float = 20.0
    jitter_ratio: float = 0.2
    timeout_seconds: float = 20.0

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be at least one")
        if self.base_delay_seconds < 0 or self.max_delay_seconds < self.base_delay_seconds:
            raise ValueError("retry delay bounds are invalid")
        if not 0 <= self.jitter_ratio <= 1:
            raise ValueError("jitter_ratio must be between zero and one")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")


class Connector(ABC):
    """A connector must declare every side effect it can perform."""

    adapter_type: str
    capabilities: ConnectorCapabilities

    @abstractmethod
    async def validate_configuration(
        self, config: ConnectorConfiguration
    ) -> ConnectorValidationResult:
        raise NotImplementedError

    @abstractmethod
    async def test_connection(self, config: ConnectorConfiguration) -> ConnectorHealth:
        raise NotImplementedError

    @abstractmethod
    def fetch_findings(
        self, config: ConnectorConfiguration, checkpoint: SyncCheckpoint | None
    ) -> AsyncIterator[FindingEnvelope]:
        raise NotImplementedError

    @abstractmethod
    async def normalize_finding(self, envelope: FindingEnvelope) -> CanonicalFindingV1:
        raise NotImplementedError

    async def fetch_finding_details(
        self, config: ConnectorConfiguration, source_finding_id: str
    ) -> FindingEnvelope:
        raise UnsupportedConnectorCapability("fetch_finding_details is not supported")

    async def fetch_asset_metadata(
        self, config: ConnectorConfiguration, source_id: str
    ) -> dict[str, Any]:
        raise UnsupportedConnectorCapability("fetch_asset_metadata is not supported")

    async def acknowledge_finding(
        self, config: ConnectorConfiguration, source_finding_id: str
    ) -> None:
        raise UnsupportedConnectorCapability("acknowledge_finding is not supported")

    async def update_finding_status(
        self, config: ConnectorConfiguration, source_finding_id: str, status: str
    ) -> None:
        raise UnsupportedConnectorCapability("update_finding_status is not supported")

    async def trigger_rescan(self, config: ConnectorConfiguration, scope: dict[str, Any]) -> str:
        raise UnsupportedConnectorCapability("trigger_rescan is not supported")

    async def receive_webhook(
        self, config: ConnectorConfiguration, verified_body: bytes, signature: str | None
    ) -> AsyncIterator[FindingEnvelope]:
        if False:
            yield FindingEnvelope.model_construct()
        raise UnsupportedConnectorCapability("receive_webhook is not supported")

    async def health_check(self, config: ConnectorConfiguration) -> ConnectorHealth:
        return await self.test_connection(config)
