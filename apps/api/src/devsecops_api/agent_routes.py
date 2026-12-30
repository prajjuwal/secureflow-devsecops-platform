"""Bounded agent, remediation proposal, and IDE-facing API routes."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from devsecops_agents import ProposalState
from devsecops_domain.enums import Permission
from devsecops_security.rbac import AuthorizationDenied, RequestPrincipal, authorize_resource
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from devsecops_api.agent_schemas import (
    AgentRunResponse,
    IdeFindingDetail,
    IdeFindingSummary,
    IdeLocation,
    IdeRepositoryFindingList,
    PatchChangeRequest,
    ProposalApprovalResponse,
    RemediationProposalCreateRequest,
    RemediationProposalDecisionRequest,
    RemediationProposalDetailResponse,
    RemediationProposalResponse,
    ValidationPlanRequest,
    ValidationResultRequest,
    ValidationResultResponse,
)
from devsecops_api.agent_services import AgentWorkflowError, AgentWorkflowService
from devsecops_api.dependencies import get_correlation_id, get_principal, get_session
from devsecops_api.errors import ApiError
from devsecops_api.models import (
    AgentRunModel,
    FindingModel,
    RemediationProposalModel,
    RepositoryModel,
)
from devsecops_api.services import ConflictError, ResourceNotFound

router = APIRouter(prefix="/api/v1")
service = AgentWorkflowService()


def _authorize(
    principal: RequestPrincipal,
    permission: Permission,
    *,
    tenant_id: UUID,
    business_unit: str | None = None,
    application_id: UUID | None = None,
    repository_id: UUID | None = None,
) -> None:
    try:
        authorize_resource(
            principal,
            permission,
            tenant_id=tenant_id,
            business_unit=business_unit,
            application_id=application_id,
            repository_id=repository_id,
        )
    except AuthorizationDenied as exc:
        raise ApiError(403, "access_denied", "You are not authorized for this resource.") from exc


def _authorize_finding(
    principal: RequestPrincipal, permission: Permission, finding: FindingModel
) -> None:
    _authorize(
        principal,
        permission,
        tenant_id=UUID(finding.tenant_id),
        business_unit=finding.business_unit,
        application_id=UUID(finding.application_id) if finding.application_id else None,
        repository_id=UUID(finding.repository_id) if finding.repository_id else None,
    )


def _get_finding_for_permission(
    session: Session, principal: RequestPrincipal, finding_id: UUID, permission: Permission
) -> FindingModel:
    try:
        finding = service.get_finding(session, tenant_id=principal.tenant_id, finding_id=finding_id)
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Finding not found.") from exc
    _authorize_finding(principal, permission, finding)
    return finding


def _proposal_response(record: RemediationProposalModel) -> RemediationProposalResponse:
    approval = None
    if record.approval is not None:
        approval = ProposalApprovalResponse(
            reviewer_subject=str(record.approval["reviewer_subject"]),
            reviewer_roles=[str(value) for value in record.approval["reviewer_roles"]],
            decision=ProposalState(str(record.approval["decision"])),
            reason=str(record.approval["reason"]),
            decided_at=_stored_datetime(record.approval["decided_at"]),
        )
    validation = None
    if record.validation_result is not None:
        validation = ValidationResultResponse(
            passed=bool(record.validation_result["passed"]),
            summary=str(record.validation_result["summary"]),
            artifact_references=[
                str(value) for value in record.validation_result["artifact_references"]
            ],
            completed_at=_stored_datetime(record.validation_result["completed_at"]),
        )
    return RemediationProposalResponse(
        id=UUID(record.id),
        tenant_id=UUID(record.tenant_id),
        finding_id=UUID(record.finding_id),
        author_subject=record.author_subject,
        title=record.title,
        rationale=record.rationale,
        evidence_references=list(record.evidence_references),
        state=ProposalState(record.state),
        created_at=record.created_at,
        expires_at=record.expires_at,
        approval=approval,
        validation=validation,
    )


def _proposal_detail_response(
    record: RemediationProposalModel,
) -> RemediationProposalDetailResponse:
    base = _proposal_response(record)
    return RemediationProposalDetailResponse(
        **base.model_dump(),
        changes=[PatchChangeRequest.model_validate(change) for change in record.changes],
        validation_plan=ValidationPlanRequest.model_validate(record.validation_plan),
    )


def _stored_datetime(value: object) -> datetime:
    """Normalize JSON-stored timestamps before exposing a typed API response."""

    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    parsed = datetime.fromisoformat(str(value))
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _agent_run_status(
    value: str,
) -> Literal["completed", "unavailable", "blocked", "failed"]:
    if value == "completed":
        return "completed"
    if value == "unavailable":
        return "unavailable"
    if value == "blocked":
        return "blocked"
    return "failed"


def _agent_run_response(record: AgentRunModel) -> AgentRunResponse:
    status_value = _agent_run_status(record.status)
    warnings = list(record.warnings)
    if status_value != record.status:
        warnings.append("invalid_persisted_status")
    return AgentRunResponse(
        id=UUID(record.id),
        finding_id=UUID(record.finding_id) if record.finding_id else None,
        agent_name=record.agent_name,
        agent_version=record.agent_version,
        status=status_value,
        policy_decision=record.policy_decision,
        evidence_references=list(record.evidence_references),
        output=record.output,
        warnings=warnings,
        created_at=record.created_at,
        completed_at=record.completed_at,
    )


@router.post(
    "/findings/{finding_id}/remediation-proposals",
    response_model=RemediationProposalResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["remediation"],
)
def create_remediation_proposal(
    finding_id: UUID,
    body: RemediationProposalCreateRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> RemediationProposalResponse:
    _get_finding_for_permission(session, principal, finding_id, Permission.GENERATE_PATCH)
    try:
        record = service.create_proposal(
            session,
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
            request=body,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except ConflictError as exc:
        raise ApiError(409, "conflict", "Idempotency key conflicts with a prior proposal.") from exc
    except AgentWorkflowError as exc:
        raise ApiError(
            422, "invalid_remediation_proposal", "Proposal violates remediation safety policy."
        ) from exc
    return _proposal_response(record)


@router.get(
    "/findings/{finding_id}/remediation-proposals",
    response_model=list[RemediationProposalResponse],
    tags=["remediation"],
)
def list_remediation_proposals(
    finding_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> list[RemediationProposalResponse]:
    # Proposal metadata includes author rationale and evidence references, which
    # may be source-derived even though the complete diff is available only on
    # the detail endpoint.
    _get_finding_for_permission(session, principal, finding_id, Permission.VIEW_SOURCE_CONTEXT)
    service.expire_due_proposals(
        session, tenant_id=principal.tenant_id, correlation_id=correlation_id
    )
    return [
        _proposal_response(record)
        for record in service.list_proposals(
            session, tenant_id=principal.tenant_id, finding_id=finding_id
        )
    ]


@router.get(
    "/remediation-proposals/{proposal_id}",
    response_model=RemediationProposalDetailResponse,
    tags=["remediation"],
)
def read_remediation_proposal(
    proposal_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> RemediationProposalDetailResponse:
    try:
        record = service.get_proposal(
            session, tenant_id=principal.tenant_id, proposal_id=proposal_id
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Remediation proposal not found.") from exc
    _get_finding_for_permission(
        session, principal, UUID(record.finding_id), Permission.VIEW_SOURCE_CONTEXT
    )
    service.expire_due_proposals(
        session, tenant_id=principal.tenant_id, correlation_id=correlation_id
    )
    return _proposal_detail_response(record)


@router.post(
    "/remediation-proposals/{proposal_id}/submit",
    response_model=RemediationProposalResponse,
    tags=["remediation"],
)
def submit_remediation_proposal(
    proposal_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> RemediationProposalResponse:
    try:
        record = service.get_proposal(
            session, tenant_id=principal.tenant_id, proposal_id=proposal_id
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Remediation proposal not found.") from exc
    _get_finding_for_permission(
        session, principal, UUID(record.finding_id), Permission.GENERATE_PATCH
    )
    try:
        record = service.submit_proposal(
            session,
            tenant_id=principal.tenant_id,
            proposal_id=proposal_id,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except AgentWorkflowError as exc:
        raise ApiError(
            409, "invalid_proposal_state", "Proposal cannot be submitted in its current state."
        ) from exc
    return _proposal_response(record)


@router.post(
    "/remediation-proposals/{proposal_id}/decisions",
    response_model=RemediationProposalResponse,
    tags=["remediation"],
)
def decide_remediation_proposal(
    proposal_id: UUID,
    body: RemediationProposalDecisionRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> RemediationProposalResponse:
    try:
        record = service.get_proposal(
            session, tenant_id=principal.tenant_id, proposal_id=proposal_id
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Remediation proposal not found.") from exc
    _get_finding_for_permission(
        session, principal, UUID(record.finding_id), Permission.APPROVE_EXCEPTION
    )
    try:
        record = service.decide_proposal(
            session,
            tenant_id=principal.tenant_id,
            proposal_id=proposal_id,
            reviewer_subject=principal.subject,
            reviewer_roles=frozenset(role.value for role in principal.roles),
            approved=body.approved,
            reason=body.reason,
            correlation_id=correlation_id,
        )
    except AgentWorkflowError as exc:
        raise ApiError(
            403, "remediation_decision_denied", "Proposal decision is not permitted."
        ) from exc
    return _proposal_response(record)


@router.post(
    "/remediation-proposals/{proposal_id}/validation-results",
    response_model=RemediationProposalResponse,
    tags=["remediation"],
)
def record_remediation_validation(
    proposal_id: UUID,
    body: ValidationResultRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> RemediationProposalResponse:
    try:
        record = service.get_proposal(
            session, tenant_id=principal.tenant_id, proposal_id=proposal_id
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Remediation proposal not found.") from exc
    _get_finding_for_permission(
        session, principal, UUID(record.finding_id), Permission.TRIGGER_RESCAN
    )
    try:
        record = service.record_validation(
            session,
            tenant_id=principal.tenant_id,
            proposal_id=proposal_id,
            request=body,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except AgentWorkflowError as exc:
        raise ApiError(
            409, "invalid_proposal_state", "Validation result cannot be recorded now."
        ) from exc
    return _proposal_response(record)


@router.post(
    "/findings/{finding_id}/agent-runs/recommendation",
    response_model=AgentRunResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["agents"],
)
def run_recommendation_agent(
    finding_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> AgentRunResponse:
    finding = _get_finding_for_permission(
        session, principal, finding_id, Permission.GENERATE_RECOMMENDATION
    )
    record = service.run_recommendation_agent(
        session,
        tenant_id=principal.tenant_id,
        finding=finding,
        actor_subject=principal.subject,
        correlation_id=correlation_id,
    )
    return _agent_run_response(record)


@router.get(
    "/findings/{finding_id}/agent-runs",
    response_model=list[AgentRunResponse],
    tags=["agents"],
)
def list_agent_runs(
    finding_id: UUID,
    limit: int = Query(default=100, ge=1, le=250),
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> list[AgentRunResponse]:
    # Agent output can contain source-derived remediation guidance.  Do not
    # disclose it to dashboard-only readers merely because they may view a
    # finding summary.
    _get_finding_for_permission(session, principal, finding_id, Permission.VIEW_SOURCE_CONTEXT)
    records = list(
        session.scalars(
            select(AgentRunModel)
            .where(
                AgentRunModel.tenant_id == str(principal.tenant_id),
                AgentRunModel.finding_id == str(finding_id),
            )
            .order_by(AgentRunModel.created_at.desc(), AgentRunModel.id.desc())
            .limit(limit)
        )
    )
    return [_agent_run_response(record) for record in records]


def _ide_location(finding: FindingModel) -> IdeLocation | None:
    facts = finding.facts
    path = facts.get("file_path")
    start_line = facts.get("start_line")
    end_line = facts.get("end_line")
    if (
        not isinstance(path, str)
        or not path
        or len(path) > 4096
        or path.startswith("/")
        or "\\" in path
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or not isinstance(start_line, int)
        or isinstance(start_line, bool)
        or not isinstance(end_line, int)
        or isinstance(end_line, bool)
        or start_line < 1
        or end_line < start_line
        or end_line > 10_000_000
    ):
        return None
    return IdeLocation(path=path, start_line=start_line, end_line=end_line)


def _ide_summary(finding: FindingModel) -> IdeFindingSummary | None:
    location = _ide_location(finding)
    if location is None:
        return None
    message = f"{finding.title} — risk score {finding.risk_score}/100"
    return IdeFindingSummary(
        id=UUID(finding.id),
        title=finding.title,
        message=message[:2000],
        severity=finding.severity_normalized,
        status=finding.status,
        risk_score=finding.risk_score,
        location=location,
    )


def _ide_evidence_references(finding: FindingModel) -> list[str]:
    values: list[str] = []
    evidence = finding.facts.get("evidence", [])
    if isinstance(evidence, list):
        for item in evidence:
            if isinstance(item, dict) and isinstance(item.get("reference"), str):
                reference = item["reference"].strip()
                if reference and len(reference) <= 2048 and reference not in values:
                    values.append(reference)
    return values[:50]


def _get_repository(session: Session, *, tenant_id: UUID, repository_id: UUID) -> RepositoryModel:
    record = session.scalar(
        select(RepositoryModel).where(
            RepositoryModel.id == str(repository_id), RepositoryModel.tenant_id == str(tenant_id)
        )
    )
    if record is None:
        raise ResourceNotFound("repository not found")
    return record


@router.get(
    "/ide/repositories/{repository_id}/findings",
    response_model=IdeRepositoryFindingList,
    tags=["ide"],
)
def list_ide_repository_findings(
    repository_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> IdeRepositoryFindingList:
    try:
        repository = _get_repository(
            session, tenant_id=principal.tenant_id, repository_id=repository_id
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Repository not found.") from exc
    _authorize(
        principal,
        Permission.VIEW_FINDING,
        tenant_id=principal.tenant_id,
        application_id=UUID(repository.application_id) if repository.application_id else None,
        repository_id=repository_id,
    )
    findings = list(
        session.scalars(
            select(FindingModel)
            .where(
                FindingModel.tenant_id == str(principal.tenant_id),
                FindingModel.repository_id == str(repository_id),
            )
            .order_by(FindingModel.risk_score.desc(), FindingModel.id)
            .limit(10_000)
        )
    )
    items: list[IdeFindingSummary] = []
    for finding in findings:
        try:
            _authorize_finding(principal, Permission.VIEW_FINDING, finding)
        except ApiError:
            continue
        summary = _ide_summary(finding)
        if summary is not None:
            items.append(summary)
    return IdeRepositoryFindingList(repository_id=repository_id, items=items)


@router.get(
    "/ide/repositories/{repository_id}/findings/{finding_id}",
    response_model=IdeFindingDetail,
    tags=["ide"],
)
def read_ide_repository_finding_detail(
    repository_id: UUID,
    finding_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> IdeFindingDetail:
    try:
        repository = _get_repository(
            session, tenant_id=principal.tenant_id, repository_id=repository_id
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Repository not found.") from exc
    _authorize(
        principal,
        Permission.VIEW_FINDING,
        tenant_id=principal.tenant_id,
        application_id=UUID(repository.application_id) if repository.application_id else None,
        repository_id=repository_id,
    )
    finding = _get_finding_for_permission(session, principal, finding_id, Permission.VIEW_FINDING)
    if finding.repository_id != str(repository_id):
        raise ApiError(404, "not_found", "Finding is not available for IDE presentation.")
    summary = _ide_summary(finding)
    if summary is None:
        raise ApiError(404, "not_found", "Finding is not available for IDE presentation.")
    return IdeFindingDetail(
        **summary.model_dump(),
        description=finding.description,
        evidence_references=_ide_evidence_references(finding),
    )
