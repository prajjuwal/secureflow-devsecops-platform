"""Transport contracts for bounded agent runs, proposals, and IDE read models."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from devsecops_agents import ProposalState, ValidationCheck
from pydantic import Field, field_validator

from devsecops_api.schemas import ApiModel


class PatchChangeRequest(ApiModel):
    path: str = Field(min_length=1, max_length=1024)
    unified_diff: str = Field(min_length=1, max_length=100_000)
    rationale: str = Field(min_length=1, max_length=2_000)


class ValidationPlanRequest(ApiModel):
    repository_snapshot_reference: str = Field(min_length=1, max_length=2_048)
    checks: list[ValidationCheck] = Field(min_length=1, max_length=4)
    sandbox_image_digest: str = Field(min_length=71, max_length=71)

    @field_validator("checks")
    @classmethod
    def require_unique_checks(cls, values: list[ValidationCheck]) -> list[ValidationCheck]:
        if len(values) != len(set(values)):
            raise ValueError("validation checks must be unique")
        return values


class RemediationProposalCreateRequest(ApiModel):
    title: str = Field(min_length=1, max_length=300)
    rationale: str = Field(min_length=1, max_length=4_000)
    evidence_references: list[str] = Field(min_length=1, max_length=50)
    changes: list[PatchChangeRequest] = Field(min_length=1, max_length=25)
    validation_plan: ValidationPlanRequest
    expires_after_hours: int = Field(default=168, ge=1, le=720)
    idempotency_key: str = Field(min_length=16, max_length=256)


class ProposalApprovalResponse(ApiModel):
    reviewer_subject: str
    reviewer_roles: list[str]
    decision: ProposalState
    reason: str
    decided_at: datetime


class ValidationResultResponse(ApiModel):
    passed: bool
    summary: str
    artifact_references: list[str]
    completed_at: datetime


class RemediationProposalResponse(ApiModel):
    id: UUID
    tenant_id: UUID
    finding_id: UUID
    author_subject: str
    title: str
    rationale: str
    evidence_references: list[str]
    state: ProposalState
    created_at: datetime
    expires_at: datetime
    approval: ProposalApprovalResponse | None
    validation: ValidationResultResponse | None


class RemediationProposalDetailResponse(RemediationProposalResponse):
    changes: list[PatchChangeRequest]
    validation_plan: ValidationPlanRequest


class RemediationProposalDecisionRequest(ApiModel):
    approved: bool
    reason: str = Field(min_length=3, max_length=2_000)


class ValidationResultRequest(ApiModel):
    passed: bool
    summary: str = Field(min_length=1, max_length=4_000)
    artifact_references: list[str] = Field(default_factory=list, max_length=20)
    completed_at: datetime


class AgentRunResponse(ApiModel):
    id: UUID
    finding_id: UUID | None
    agent_name: str
    agent_version: str
    status: Literal["completed", "unavailable", "blocked", "failed"]
    policy_decision: str
    evidence_references: list[str]
    output: dict[str, Any]
    warnings: list[str]
    created_at: datetime
    completed_at: datetime | None


class IdeLocation(ApiModel):
    path: str
    start_line: int
    end_line: int


class IdeFindingSummary(ApiModel):
    id: UUID
    title: str
    message: str
    severity: str
    status: str
    risk_score: int
    location: IdeLocation


class IdeRepositoryFindingList(ApiModel):
    schema_version: Literal["ide.finding-list.v1"] = "ide.finding-list.v1"
    repository_id: UUID
    items: list[IdeFindingSummary]


class IdeFindingDetail(IdeFindingSummary):
    description: str
    evidence_references: list[str]
