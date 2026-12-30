"""The versioned canonical security finding contract.

This contract stores references to native evidence rather than embedding raw scanner
payloads. Raw payload storage belongs to a dedicated encrypted evidence store.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from devsecops_domain.enums import ExploitabilityState, FindingStatus, Severity


def utcnow() -> datetime:
    return datetime.now(UTC)


class EvidenceReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reference: str = Field(min_length=1, max_length=512)
    source_tool: str = Field(min_length=1, max_length=100)
    description: str = Field(min_length=1, max_length=1000)
    classification: Literal["internal", "confidential", "restricted"] = "internal"
    observed_at: datetime = Field(default_factory=utcnow)
    confidence: float = Field(default=0.5, ge=0, le=1)


class AttackVector(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vector_category: str = Field(min_length=1, max_length=100)
    entry_point: str | None = Field(default=None, max_length=500)
    required_access: str | None = Field(default=None, max_length=500)
    required_privileges: str | None = Field(default=None, max_length=500)
    user_interaction_required: bool | None = None
    preconditions: list[str] = Field(default_factory=list)
    technique_description: str = Field(min_length=1, max_length=2000)
    affected_assets: list[str] = Field(default_factory=list)
    potential_impact: str | None = Field(default=None, max_length=1000)
    existing_controls: list[str] = Field(default_factory=list)
    control_gaps: list[str] = Field(default_factory=list)
    detection_opportunities: list[str] = Field(default_factory=list)
    recommended_mitigations: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0, le=1)
    evidence: list[EvidenceReference] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)


class ExploitabilityAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: ExploitabilityState = ExploitabilityState.UNKNOWN
    confidence: float = Field(default=0.0, ge=0, le=1)
    supporting_evidence: list[EvidenceReference] = Field(default_factory=list)
    contradicting_evidence: list[EvidenceReference] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    recommended_validation_steps: list[str] = Field(default_factory=list)


class AttackPathNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(min_length=1, max_length=128)
    node_type: str = Field(min_length=1, max_length=100)
    description: str = Field(min_length=1, max_length=1000)
    evidence: list[EvidenceReference] = Field(default_factory=list)
    confidence: float = Field(default=0.0, ge=0, le=1)
    assumption_status: Literal["confirmed", "assumed", "unknown"] = "unknown"
    last_observed_at: datetime | None = None


class AttackPathEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_node_id: str
    destination_node_id: str
    description: str = Field(min_length=1, max_length=1000)
    evidence: list[EvidenceReference] = Field(default_factory=list)
    confidence: float = Field(default=0.0, ge=0, le=1)
    assumption_status: Literal["confirmed", "assumed", "unknown"] = "unknown"
    last_observed_at: datetime | None = None


class ExploitabilityPath(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path_kind: Literal["confirmed", "probable", "hypothetical", "blocked", "incomplete"]
    nodes: list[AttackPathNode] = Field(default_factory=list)
    edges: list[AttackPathEdge] = Field(default_factory=list)
    summary: str = Field(min_length=1, max_length=2000)


class CanonicalFindingV1(BaseModel):
    """Normalized data used across scanners without losing source provenance."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["finding.v1"] = "finding.v1"
    internal_finding_id: UUID = Field(default_factory=uuid4)
    tenant_id: UUID
    source_tool: str = Field(min_length=1, max_length=100)
    source_finding_id: str = Field(min_length=1, max_length=256)
    source_scan_id: str | None = Field(default=None, max_length=256)
    source_project_id: str | None = Field(default=None, max_length=256)
    source_url: str | None = Field(default=None, max_length=2048)
    finding_type: str = Field(min_length=1, max_length=100)
    finding_category: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=500)
    description: str = Field(min_length=1, max_length=5000)
    severity_original: str = Field(default="unknown", max_length=100)
    severity_normalized: Severity = Severity.UNKNOWN
    confidence: float = Field(default=0.0, ge=0, le=1)
    status: FindingStatus = FindingStatus.NEW
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    resolved_at: datetime | None = None
    application_id: UUID | None = None
    service_id: str | None = Field(default=None, max_length=256)
    repository_id: UUID | None = None
    repository_url: str | None = Field(default=None, max_length=2048)
    branch: str | None = Field(default=None, max_length=512)
    commit_sha: str | None = Field(default=None, max_length=128)
    pull_request: str | None = Field(default=None, max_length=256)
    file_path: str | None = Field(default=None, max_length=2048)
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    code_symbol: str | None = Field(default=None, max_length=512)
    package_name: str | None = Field(default=None, max_length=512)
    package_version: str | None = Field(default=None, max_length=256)
    dependency_type: str | None = Field(default=None, max_length=100)
    container_image: str | None = Field(default=None, max_length=2048)
    image_digest: str | None = Field(default=None, max_length=512)
    cloud_account: str | None = Field(default=None, max_length=256)
    cloud_region: str | None = Field(default=None, max_length=100)
    cluster: str | None = Field(default=None, max_length=256)
    namespace: str | None = Field(default=None, max_length=256)
    workload: str | None = Field(default=None, max_length=512)
    resource_id: str | None = Field(default=None, max_length=1024)
    runtime_observed: bool | None = None
    internet_exposed: bool | None = None
    reachable: bool | None = None
    exploitable: bool | None = None
    exploit_maturity: str | None = Field(default=None, max_length=100)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = Field(default=None, max_length=512)
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    owasp_categories: list[str] = Field(default_factory=list)
    license_id: str | None = Field(default=None, max_length=256)
    policy_ids: list[str] = Field(default_factory=list)
    asset_criticality: str | None = Field(default=None, max_length=100)
    data_sensitivity: float | None = Field(
        default=None,
        ge=0,
        le=1,
        description="Normalized data sensitivity, where 1.0 is the highest classified data tier.",
    )
    blast_radius: float | None = Field(
        default=None,
        ge=0,
        le=1,
        description=(
            "Normalized potential impact breadth, where 1.0 is the widest material blast radius."
        ),
    )
    sla_breached: bool | None = None
    control_effectiveness: float | None = Field(default=None, ge=0, le=1)
    fix_available: bool | None = None
    business_unit: str | None = Field(default=None, max_length=256)
    application_owner: str | None = Field(default=None, max_length=512)
    security_owner: str | None = Field(default=None, max_length=512)
    tags: list[str] = Field(default_factory=list)
    evidence: list[EvidenceReference] = Field(default_factory=list)
    remediation: dict[str, Any] = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)
    attack_vectors: list[AttackVector] = Field(default_factory=list)
    exploitability_assessment: ExploitabilityAssessment | None = None
    exploitability_path: list[ExploitabilityPath] = Field(default_factory=list)
    raw_payload_reference: str | None = Field(default=None, max_length=512)
    ingestion_timestamp: datetime = Field(default_factory=utcnow)
    correlation_group_id: UUID | None = None
    canonical_finding_id: UUID | None = None
    duplicate_probability: float | None = Field(default=None, ge=0, le=1)
    correlation_reasons: list[str] = Field(default_factory=list)
    conflicting_evidence: list[str] = Field(default_factory=list)
    source_coverage: list[str] = Field(default_factory=list)
    data_quality_warnings: list[str] = Field(default_factory=list)

    @field_validator("end_line")
    @classmethod
    def end_line_must_not_precede_start_line(cls, value: int | None, info: Any) -> int | None:
        start_line = info.data.get("start_line")
        if value is not None and start_line is not None and value < start_line:
            raise ValueError("end_line must be greater than or equal to start_line")
        return value
