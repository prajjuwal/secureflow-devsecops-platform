"""HTTP transport contracts; domain contracts are never weakened for convenience."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from devsecops_domain.canonical import CanonicalFindingV1
from devsecops_domain.enums import FindingStatus, Permission, Role
from devsecops_security.ssrf import UnsafeOutboundUrl, validate_allowlist_host
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ErrorBody(ApiModel):
    code: str
    message: str
    correlation_id: str


class ErrorEnvelope(ApiModel):
    error: ErrorBody


class TenantBootstrapRequest(ApiModel):
    tenant_id: UUID
    name: str = Field(min_length=1, max_length=256)


class TenantResponse(ApiModel):
    id: UUID
    name: str
    created_at: datetime


class ApplicationCreateRequest(ApiModel):
    name: str = Field(min_length=1, max_length=256)
    business_unit: str | None = Field(default=None, max_length=256)
    owner_subject: str | None = Field(default=None, max_length=256)
    criticality: Literal["critical", "high", "medium", "low"] = "medium"


class ApplicationResponse(ApiModel):
    id: UUID
    tenant_id: UUID
    name: str
    business_unit: str | None
    owner_subject: str | None
    criticality: str
    created_at: datetime


class FindingIngestRequest(ApiModel):
    finding: CanonicalFindingV1
    connector_id: UUID | None = None
    idempotency_key: str = Field(min_length=16, max_length=256)


class FindingSummary(ApiModel):
    id: UUID
    tenant_id: UUID
    source_tool: str
    source_finding_id: str
    application_id: UUID | None
    repository_id: UUID | None
    business_unit: str | None
    title: str
    finding_type: str
    finding_category: str
    severity_normalized: str
    confidence: float
    status: FindingStatus
    risk_score: int
    risk_priority: str
    first_seen: datetime
    last_seen: datetime


class FindingDetail(FindingSummary):
    severity_original: str
    description: str
    risk_details: dict[str, Any]
    facts: dict[str, Any]
    correlation_group_id: UUID | None
    resolved_at: datetime | None


class FindingPage(ApiModel):
    items: list[FindingSummary]
    limit: int
    offset: int
    total: int


class WorkflowTransitionRequest(ApiModel):
    target_status: FindingStatus
    reason: str = Field(min_length=3, max_length=2000)
    evidence_references: list[str] = Field(default_factory=list, max_length=50)
    idempotency_key: str = Field(min_length=16, max_length=256)


class WorkflowTransitionResponse(ApiModel):
    finding_id: UUID
    previous_status: FindingStatus
    new_status: FindingStatus
    policy_decision: str
    correlation_id: str


class RawEvidenceMetadataResponse(ApiModel):
    evidence_id: UUID
    storage_key: str
    reference_sha256: str
    content_sha256: str | None = None
    content_length: int | None = None
    classification: str
    retention_until: datetime | None
    raw_content_available: bool = False


class ConnectorCreateRequest(ApiModel):
    name: str = Field(min_length=1, max_length=256)
    adapter_type: str = Field(min_length=1, max_length=100)
    enabled: bool = False
    endpoint_allowlist: list[str] = Field(default_factory=list, max_length=50)
    credential_reference: str | None = Field(default=None, max_length=512)
    webhook_secret_reference: str | None = Field(default=None, max_length=512)
    proxy_reference: str | None = Field(default=None, max_length=512)
    tls_verify: bool = True
    non_secret_configuration: dict[str, Any] = Field(default_factory=dict)

    @field_validator("endpoint_allowlist")
    @classmethod
    def validate_connector_hosts(cls, hosts: list[str]) -> list[str]:
        try:
            normalized = [validate_allowlist_host(host) for host in hosts]
        except UnsafeOutboundUrl as exc:
            raise ValueError("endpoint_allowlist contains an unsafe hostname") from exc
        if len(set(normalized)) != len(normalized):
            raise ValueError("endpoint_allowlist must not contain duplicates")
        return normalized

    @model_validator(mode="after")
    def configuration_must_not_contain_secrets(self) -> ConnectorCreateRequest:
        prohibited = ("password", "secret", "token", "api_key", "apikey", "credential")

        def contains_secret_key(value: Any) -> bool:
            if isinstance(value, dict):
                return any(
                    any(marker in str(key).lower() for marker in prohibited)
                    or contains_secret_key(nested)
                    for key, nested in value.items()
                )
            if isinstance(value, list):
                return any(contains_secret_key(item) for item in value)
            return False

        if contains_secret_key(self.non_secret_configuration):
            raise ValueError(
                "non_secret_configuration must not contain credentials or secret values"
            )
        return self

    @field_validator("webhook_secret_reference")
    @classmethod
    def validate_webhook_secret_reference(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not re.fullmatch(r"env://SECUREFLOW_CONNECTOR_SECRET_[A-Z0-9_]{1,100}", value):
            raise ValueError(
                "webhook_secret_reference must be an allowlisted environment secret reference"
            )
        return value


class ConnectorResponse(ApiModel):
    id: UUID
    tenant_id: UUID
    name: str
    adapter_type: str
    enabled: bool
    endpoint_allowlist: list[str]
    credential_reference: str | None
    webhook_secret_reference: str | None
    proxy_reference: str | None
    tls_verify: bool
    created_at: datetime


class ConnectorSyncRequest(ApiModel):
    idempotency_key: str = Field(min_length=16, max_length=256)


class ConnectorSyncJobResponse(ApiModel):
    id: UUID
    connector_id: UUID
    status: str
    attempt_count: int
    findings_processed: int
    quarantined_count: int
    error_summary: str | None
    checkpoint_before: dict[str, Any]
    checkpoint_after: dict[str, Any]
    next_attempt_at: datetime | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class ConnectorHealthResponse(ApiModel):
    connector_id: UUID
    healthy: bool
    status: str
    detail: str | None
    observed_at: datetime


class ConnectorWebhookResponse(ApiModel):
    event_id: str
    status: str
    findings_processed: int
    quarantined_count: int


class AuditEventResponse(ApiModel):
    id: UUID
    tenant_id: UUID
    actor_subject: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    policy_decision: str
    correlation_id: str
    metadata: dict[str, Any]
    previous_event_hash: str | None
    event_hash: str
    occurred_at: datetime


class SessionResponse(ApiModel):
    subject: str
    tenant_id: UUID
    roles: list[Role]
    permissions: list[Permission]
    authentication_method: str


class BrowserSessionResponse(ApiModel):
    """Non-secret confirmation for a development-only browser token exchange."""

    subject: str
    expires_in_seconds: int


class DashboardOverview(ApiModel):
    total_open_findings: int
    critical_high_findings: int
    exploitable_findings: int
    internet_exposed_findings: int
    confirmed_attack_path_findings: int
    findings_breaching_sla: int
    risk_by_source_tool: dict[str, int]


class HealthResponse(ApiModel):
    status: Literal["ok"]
    version: str


class PaginationQuery(ApiModel):
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0)
    severity: str | None = None
    status: FindingStatus | None = None
    source_tool: str | None = Field(default=None, max_length=100)
    application_id: UUID | None = None
    business_unit: str | None = Field(default=None, max_length=256)

    @field_validator("severity")
    @classmethod
    def normalize_severity_filter(cls, value: str | None) -> str | None:
        return value.lower() if value else value
