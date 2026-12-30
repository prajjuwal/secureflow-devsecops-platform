"""Phase 3 governance and graph HTTP routes with server-side tenant controls."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from devsecops_domain.canonical import AttackVector
from devsecops_domain.enums import CorrelationGroupStatus, ExceptionStatus, Permission
from devsecops_policy import PolicyDocument
from devsecops_security.rbac import AuthorizationDenied, RequestPrincipal, authorize_resource
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from devsecops_api.dependencies import get_correlation_id, get_principal, get_session
from devsecops_api.errors import ApiError
from devsecops_api.models import (
    AssetRelationshipModel,
    CorrelationGroupModel,
    FindingModel,
    PolicyDefinitionModel,
    PolicyExceptionModel,
)
from devsecops_api.phase3_schemas import (
    AssetRelationshipCreateRequest,
    AssetRelationshipResponse,
    AttackPathAssessmentResponse,
    AttackPathEdgeResponse,
    AttackPathEvaluateRequest,
    AttackVectorResponse,
    CorrelationGroupResponse,
    CorrelationMemberResponse,
    CorrelationRunResponse,
    PolicyCreateRequest,
    PolicyEvaluationRequest,
    PolicyEvaluationResponse,
    PolicyExceptionCreateRequest,
    PolicyExceptionDecisionRequest,
    PolicyExceptionResponse,
    PolicyResponse,
)
from devsecops_api.phase3_services import (
    GovernanceGraphService,
    GovernanceValidationError,
)
from devsecops_api.services import ConflictError, ResourceNotFound

router = APIRouter(prefix="/api/v1")
service = GovernanceGraphService()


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


def _can_view_finding(principal: RequestPrincipal, finding: FindingModel) -> bool:
    try:
        _authorize_finding(principal, Permission.VIEW_FINDING, finding)
    except ApiError:
        return False
    return True


def _relationship_response(record: AssetRelationshipModel) -> AssetRelationshipResponse:
    return AssetRelationshipResponse(
        id=UUID(record.id),
        tenant_id=UUID(record.tenant_id),
        edge_type=record.edge_type,
        source_ref=record.source_ref,
        destination_ref=record.destination_ref,
        evidence_reference=record.evidence_reference,
        source_tool=record.source_tool,
        confidence=record.confidence,
        observed_at=record.observed_at,
        fresh_until=record.fresh_until,
    )


def _attack_path_response(record: object) -> AttackPathAssessmentResponse:
    return AttackPathAssessmentResponse.model_validate(
        {
            "id": UUID(record.id),  # type: ignore[attr-defined]
            "source_ref": record.source_ref,  # type: ignore[attr-defined]
            "destination_ref": record.destination_ref,  # type: ignore[attr-defined]
            "outcome": record.outcome,  # type: ignore[attr-defined]
            "confidence": record.confidence,  # type: ignore[attr-defined]
            "nodes": record.nodes,  # type: ignore[attr-defined]
            "edges": [
                AttackPathEdgeResponse.model_validate(edge)
                for edge in record.edges  # type: ignore[attr-defined]
            ],
            "evidence_references": record.evidence_references,  # type: ignore[attr-defined]
            "limitations": record.limitations,  # type: ignore[attr-defined]
            "created_at": record.created_at,  # type: ignore[attr-defined]
        }
    )


def _correlation_group_status(value: str) -> CorrelationGroupStatus:
    try:
        return CorrelationGroupStatus(value)
    except ValueError as exc:
        raise ApiError(500, "internal_error", "Stored correlation data is invalid.") from exc


def _correlation_member_relationship(value: str) -> Literal["canonical", "related"]:
    if value == "canonical":
        return "canonical"
    if value == "related":
        return "related"
    raise ApiError(500, "internal_error", "Stored correlation data is invalid.")


def _group_response(
    session: Session, principal: RequestPrincipal, record: CorrelationGroupModel
) -> CorrelationGroupResponse:
    members = service.list_group_members(
        session, tenant_id=UUID(record.tenant_id), group_id=record.id
    )
    member_records = {
        item.id: item
        for item in session.scalars(
            select(FindingModel).where(
                FindingModel.tenant_id == record.tenant_id,
                FindingModel.id.in_([member.finding_id for member in members]),
            )
        )
    }
    # Do not return a partial group: even a member identifier could disclose a scoped resource.
    if any(
        member.finding_id not in member_records
        or not _can_view_finding(principal, member_records[member.finding_id])
        for member in members
    ):
        raise ApiError(404, "not_found", "Correlation group not found.")
    return CorrelationGroupResponse(
        id=UUID(record.id),
        tenant_id=UUID(record.tenant_id),
        canonical_finding_id=UUID(record.canonical_finding_id)
        if record.canonical_finding_id
        else None,
        confidence=record.confidence,
        reasons=record.reasons,
        status=_correlation_group_status(record.status),
        members=[
            CorrelationMemberResponse(
                finding_id=UUID(member.finding_id),
                relationship=_correlation_member_relationship(member.relationship),
                confidence=member.confidence,
                reasons=member.reasons,
            )
            for member in members
        ],
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


def _policy_response(record: PolicyDefinitionModel) -> PolicyResponse:
    return PolicyResponse(
        id=UUID(record.id),
        tenant_id=UUID(record.tenant_id),
        created_by=record.created_by,
        created_at=record.created_at,
        document=PolicyDocument.model_validate(record.document),
    )


def _exception_response(record: PolicyExceptionModel) -> PolicyExceptionResponse:
    return PolicyExceptionResponse(
        id=UUID(record.id),
        tenant_id=UUID(record.tenant_id),
        finding_id=UUID(record.finding_id),
        policy_key=record.policy_key,
        status=ExceptionStatus(record.status),
        justification=record.justification,
        evidence_references=record.evidence_references,
        requested_by=record.requested_by,
        requested_at=record.requested_at,
        expires_at=record.expires_at,
        decided_by=record.decided_by,
        decided_at=record.decided_at,
        decision_reason=record.decision_reason,
    )


@router.post(
    "/asset-relationships",
    response_model=AssetRelationshipResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["graph"],
)
def upsert_asset_relationship(
    body: AssetRelationshipCreateRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> AssetRelationshipResponse:
    _authorize(principal, Permission.CONFIGURE_POLICY, tenant_id=principal.tenant_id)
    try:
        record = service.upsert_relationship(
            session,
            tenant_id=principal.tenant_id,
            request=body,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Resource not found.") from exc
    return _relationship_response(record)


@router.get(
    "/asset-relationships/neighbors",
    response_model=list[AssetRelationshipResponse],
    tags=["graph"],
)
def list_asset_neighbors(
    source_ref: str = Query(min_length=1, max_length=512),
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> list[AssetRelationshipResponse]:
    _authorize(principal, Permission.CONFIGURE_POLICY, tenant_id=principal.tenant_id)
    records = list(
        session.scalars(
            select(AssetRelationshipModel)
            .where(
                AssetRelationshipModel.tenant_id == str(principal.tenant_id),
                AssetRelationshipModel.source_ref == source_ref,
            )
            .order_by(AssetRelationshipModel.destination_ref, AssetRelationshipModel.edge_type)
        )
    )
    return [_relationship_response(record) for record in records]


@router.post(
    "/attack-paths/evaluate",
    response_model=list[AttackPathAssessmentResponse],
    status_code=status.HTTP_201_CREATED,
    tags=["graph"],
)
def evaluate_attack_paths(
    body: AttackPathEvaluateRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> list[AttackPathAssessmentResponse]:
    _authorize(principal, Permission.CONFIGURE_POLICY, tenant_id=principal.tenant_id)
    records = service.evaluate_attack_paths(
        session,
        tenant_id=principal.tenant_id,
        request=body,
        actor_subject=principal.subject,
        correlation_id=correlation_id,
    )
    return [_attack_path_response(record) for record in records]


@router.get(
    "/findings/{finding_id}/attack-vectors",
    response_model=AttackVectorResponse,
    tags=["findings", "graph"],
)
def read_attack_vectors(
    finding_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> AttackVectorResponse:
    try:
        finding = service.get_finding(session, tenant_id=principal.tenant_id, finding_id=finding_id)
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Finding not found.") from exc
    _authorize_finding(principal, Permission.VIEW_FINDING, finding)
    raw_vectors = finding.facts.get("attack_vectors", [])
    vectors = [
        AttackVector.model_validate(value) for value in raw_vectors if isinstance(value, dict)
    ]
    return AttackVectorResponse(finding_id=finding_id, vectors=vectors)


@router.post("/correlations/run", response_model=CorrelationRunResponse, tags=["correlation"])
def run_correlation(
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> CorrelationRunResponse:
    _authorize(principal, Permission.CONFIGURE_POLICY, tenant_id=principal.tenant_id)
    groups = service.run_correlation(
        session,
        tenant_id=principal.tenant_id,
        actor_subject=principal.subject,
        correlation_id=correlation_id,
    )
    return CorrelationRunResponse(
        groups_created_or_updated=len(groups),
        groups=[_group_response(session, principal, group) for group in groups],
    )


@router.get(
    "/correlation-groups/{group_id}", response_model=CorrelationGroupResponse, tags=["correlation"]
)
def read_correlation_group(
    group_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> CorrelationGroupResponse:
    _authorize(principal, Permission.CONFIGURE_POLICY, tenant_id=principal.tenant_id)
    try:
        group = service.get_correlation_group(
            session, tenant_id=principal.tenant_id, group_id=group_id
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Correlation group not found.") from exc
    return _group_response(session, principal, group)


@router.post(
    "/policies",
    response_model=PolicyResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["policies"],
)
def create_policy(
    body: PolicyCreateRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> PolicyResponse:
    _authorize(principal, Permission.CONFIGURE_POLICY, tenant_id=principal.tenant_id)
    try:
        record = service.create_policy(
            session,
            tenant_id=principal.tenant_id,
            document=body.document,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Resource not found.") from exc
    except ConflictError as exc:
        raise ApiError(409, "conflict", str(exc)) from exc
    return _policy_response(record)


@router.get("/policies/{policy_key}", response_model=PolicyResponse, tags=["policies"])
def read_policy(
    policy_key: str,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> PolicyResponse:
    _authorize(principal, Permission.CONFIGURE_POLICY, tenant_id=principal.tenant_id)
    try:
        record = service.get_policy(session, tenant_id=principal.tenant_id, policy_key=policy_key)
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Policy not found.") from exc
    return _policy_response(record)


@router.post(
    "/policies/{policy_key}/evaluate/findings/{finding_id}",
    response_model=PolicyEvaluationResponse,
    tags=["policies"],
)
def evaluate_policy_for_finding(
    policy_key: str,
    finding_id: UUID,
    body: PolicyEvaluationRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> PolicyEvaluationResponse:
    _authorize(principal, Permission.CONFIGURE_POLICY, tenant_id=principal.tenant_id)
    try:
        finding = service.get_finding(session, tenant_id=principal.tenant_id, finding_id=finding_id)
        _authorize_finding(principal, Permission.VIEW_FINDING, finding)
        policy_record, decision, sla = service.evaluate_policy_for_finding(
            session,
            tenant_id=principal.tenant_id,
            finding=finding,
            policy_key=policy_key,
            action=body.action,
            principal=principal,
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Policy or finding not found.") from exc
    return PolicyEvaluationResponse(
        finding_id=finding_id,
        policy_key=policy_record.policy_key,
        policy_version=policy_record.version,
        allowed=decision.allowed,
        reasons=list(decision.reasons),
        required_human_approval=decision.required_human_approval,
        sla_rule_id=sla.rule_id,
        sla_deadline=sla.deadline,
        sla_breached=sla.breached,
        sla_reason=sla.reason,
    )


@router.post(
    "/exceptions",
    response_model=PolicyExceptionResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["exceptions"],
)
def request_policy_exception(
    body: PolicyExceptionCreateRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> PolicyExceptionResponse:
    try:
        finding = service.get_finding(
            session, tenant_id=principal.tenant_id, finding_id=body.finding_id
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Finding not found.") from exc
    _authorize_finding(principal, Permission.SUBMIT_EXCEPTION, finding)
    try:
        record = service.create_exception(
            session,
            tenant_id=principal.tenant_id,
            request=body,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Policy not found.") from exc
    except GovernanceValidationError as exc:
        raise ApiError(422, "validation_error", "Exception request is invalid.") from exc
    except ConflictError as exc:
        raise ApiError(409, "conflict", str(exc)) from exc
    return _exception_response(record)


@router.post(
    "/exceptions/{exception_id}/decisions",
    response_model=PolicyExceptionResponse,
    tags=["exceptions"],
)
def decide_policy_exception(
    exception_id: UUID,
    body: PolicyExceptionDecisionRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> PolicyExceptionResponse:
    try:
        record = service.get_exception(
            session, tenant_id=principal.tenant_id, exception_id=exception_id
        )
        finding = service.get_finding(
            session, tenant_id=principal.tenant_id, finding_id=UUID(record.finding_id)
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Policy exception not found.") from exc
    _authorize_finding(principal, Permission.APPROVE_EXCEPTION, finding)
    try:
        record = service.decide_exception(
            session,
            tenant_id=principal.tenant_id,
            record=record,
            decision=ExceptionStatus(body.decision),
            reason=body.reason,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except GovernanceValidationError as exc:
        raise ApiError(
            403, "access_denied", "The requested exception decision is not permitted."
        ) from exc
    except ConflictError as exc:
        raise ApiError(409, "conflict", str(exc)) from exc
    return _exception_response(record)


@router.get("/exceptions", response_model=list[PolicyExceptionResponse], tags=["exceptions"])
def list_policy_exceptions(
    limit: int = Query(default=100, ge=1, le=250),
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> list[PolicyExceptionResponse]:
    _authorize(principal, Permission.VIEW_FINDING, tenant_id=principal.tenant_id)
    service.expire_due_exceptions(
        session, tenant_id=principal.tenant_id, correlation_id=correlation_id
    )
    records = service.list_exceptions(session, tenant_id=principal.tenant_id, limit=limit)
    visible: list[PolicyExceptionResponse] = []
    for record in records:
        try:
            finding = service.get_finding(
                session, tenant_id=principal.tenant_id, finding_id=UUID(record.finding_id)
            )
        except ResourceNotFound:
            continue
        if _can_view_finding(principal, finding):
            visible.append(_exception_response(record))
    return visible
