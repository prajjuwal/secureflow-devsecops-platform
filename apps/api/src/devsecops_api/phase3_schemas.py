"""Phase 3 HTTP contracts for evidence-backed governance and graph workflows."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from devsecops_domain.canonical import AttackVector
from devsecops_domain.enums import CorrelationGroupStatus, ExceptionStatus
from devsecops_policy.documents import PolicyDocument
from pydantic import Field, model_validator

from devsecops_api.schemas import ApiModel


class AssetRelationshipCreateRequest(ApiModel):
    edge_type: str = Field(min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9._:-]*$")
    source_ref: str = Field(min_length=1, max_length=512)
    destination_ref: str = Field(min_length=1, max_length=512)
    evidence_reference: str = Field(min_length=1, max_length=512)
    source_tool: str = Field(min_length=1, max_length=100)
    confidence: float = Field(ge=0, le=1)
    observed_at: datetime
    fresh_until: datetime | None = None

    @model_validator(mode="after")
    def relationship_must_not_be_self_referential_or_expired_on_arrival(
        self,
    ) -> AssetRelationshipCreateRequest:
        if self.source_ref == self.destination_ref:
            raise ValueError("source_ref and destination_ref must differ")
        if self.fresh_until is not None and self.fresh_until < self.observed_at:
            raise ValueError("fresh_until must not precede observed_at")
        return self


class AssetRelationshipResponse(ApiModel):
    id: UUID
    tenant_id: UUID
    edge_type: str
    source_ref: str
    destination_ref: str
    evidence_reference: str
    source_tool: str
    confidence: float
    observed_at: datetime
    fresh_until: datetime | None


class AttackPathEvaluateRequest(ApiModel):
    source_ref: str = Field(min_length=1, max_length=512)
    destination_ref: str = Field(min_length=1, max_length=512)
    max_depth: int = Field(default=5, ge=1, le=8)
    max_paths: int = Field(default=10, ge=1, le=25)

    @model_validator(mode="after")
    def endpoints_must_differ(self) -> AttackPathEvaluateRequest:
        if self.source_ref == self.destination_ref:
            raise ValueError("source_ref and destination_ref must differ")
        return self


class AttackPathEdgeResponse(ApiModel):
    edge_type: str
    source_ref: str
    destination_ref: str
    evidence_reference: str
    source_tool: str
    confidence: float
    observed_at: datetime
    fresh_until: datetime | None


class AttackPathAssessmentResponse(ApiModel):
    id: UUID
    source_ref: str
    destination_ref: str
    outcome: Literal[
        "observed_relationship_path",
        "hypothetical_relationship_path",
        "no_observed_path",
        "truncated",
    ]
    confidence: float
    nodes: list[str]
    edges: list[AttackPathEdgeResponse]
    evidence_references: list[str]
    limitations: list[str]
    created_at: datetime


class AttackVectorResponse(ApiModel):
    finding_id: UUID
    vectors: list[AttackVector]
    notice: str = (
        "Attack vectors are source-supplied evidence contracts and are not independently "
        "validated exploitability conclusions."
    )


class CorrelationMemberResponse(ApiModel):
    finding_id: UUID
    relationship: Literal["canonical", "related"]
    confidence: float
    reasons: list[str]


class CorrelationGroupResponse(ApiModel):
    id: UUID
    tenant_id: UUID
    canonical_finding_id: UUID | None
    confidence: float
    reasons: list[str]
    status: CorrelationGroupStatus
    members: list[CorrelationMemberResponse]
    created_at: datetime
    updated_at: datetime


class CorrelationRunResponse(ApiModel):
    groups_created_or_updated: int
    groups: list[CorrelationGroupResponse]
    notice: str = (
        "Correlation preserves every source finding and does not suppress, close, or prove "
        "exploitability for any member."
    )


class PolicyCreateRequest(ApiModel):
    document: PolicyDocument


class PolicyResponse(ApiModel):
    id: UUID
    tenant_id: UUID
    created_by: str
    created_at: datetime
    document: PolicyDocument


class PolicyEvaluationRequest(ApiModel):
    action: str = Field(min_length=1, max_length=128, pattern=r"^[a-z0-9][a-z0-9._-]*$")


class PolicyEvaluationResponse(ApiModel):
    finding_id: UUID
    policy_key: str
    policy_version: str
    allowed: bool
    reasons: list[str]
    required_human_approval: bool
    sla_rule_id: str | None
    sla_deadline: datetime | None
    sla_breached: bool | None
    sla_reason: str


class PolicyExceptionCreateRequest(ApiModel):
    finding_id: UUID
    policy_key: str = Field(min_length=1, max_length=128)
    justification: str = Field(min_length=20, max_length=5000)
    evidence_references: list[str] = Field(default_factory=list, max_length=50)
    expires_at: datetime
    idempotency_key: str = Field(min_length=16, max_length=256)


class PolicyExceptionDecisionRequest(ApiModel):
    decision: Literal["approved", "rejected", "revoked"]
    reason: str = Field(min_length=3, max_length=2000)


class PolicyExceptionResponse(ApiModel):
    id: UUID
    tenant_id: UUID
    finding_id: UUID
    policy_key: str
    status: ExceptionStatus
    justification: str
    evidence_references: list[str]
    requested_by: str
    requested_at: datetime
    expires_at: datetime
    decided_by: str | None
    decided_at: datetime | None
    decision_reason: str | None
