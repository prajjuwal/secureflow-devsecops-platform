"""Versioned HTTP API. All resource authorization remains server-side."""

from __future__ import annotations

import secrets
from uuid import UUID

from devsecops_domain.enums import FindingStatus, Permission
from devsecops_domain.workflow import InvalidWorkflowTransition
from devsecops_security.rbac import AuthorizationDenied, RequestPrincipal, authorize_resource
from devsecops_security.webhook import WebhookVerificationError, verify_hmac_sha256_webhook
from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from devsecops_api.connector_service import (
    ConnectorNotEnabledError,
    ConnectorOperationError,
    ConnectorService,
)
from devsecops_api.dependencies import (
    get_correlation_id,
    get_principal,
    get_runtime_settings,
    get_session,
)
from devsecops_api.errors import ApiError
from devsecops_api.models import (
    AuditEventModel,
    ConnectorConfigurationModel,
    EvidenceBlobModel,
    FindingModel,
    SourceFindingModel,
)
from devsecops_api.schemas import (
    ApplicationCreateRequest,
    ApplicationResponse,
    AuditEventResponse,
    BrowserSessionResponse,
    ConnectorCreateRequest,
    ConnectorHealthResponse,
    ConnectorResponse,
    ConnectorSyncJobResponse,
    ConnectorSyncRequest,
    ConnectorWebhookResponse,
    DashboardOverview,
    FindingDetail,
    FindingIngestRequest,
    FindingPage,
    FindingSummary,
    HealthResponse,
    PaginationQuery,
    RawEvidenceMetadataResponse,
    SessionResponse,
    TenantBootstrapRequest,
    TenantResponse,
    WorkflowTransitionRequest,
    WorkflowTransitionResponse,
)
from devsecops_api.services import (
    ConflictError,
    FoundationService,
    ResourceNotFound,
    finding_detail,
    finding_summary,
)
from devsecops_api.settings import Settings

router = APIRouter(prefix="/api/v1")
service = FoundationService()
connector_service = ConnectorService(service)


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


def _application_response(record: object) -> ApplicationResponse:
    return ApplicationResponse.model_validate(
        {
            "id": UUID(record.id),  # type: ignore[attr-defined]
            "tenant_id": UUID(record.tenant_id),  # type: ignore[attr-defined]
            "name": record.name,  # type: ignore[attr-defined]
            "business_unit": record.business_unit,  # type: ignore[attr-defined]
            "owner_subject": record.owner_subject,  # type: ignore[attr-defined]
            "criticality": record.criticality,  # type: ignore[attr-defined]
            "created_at": record.created_at,  # type: ignore[attr-defined]
        }
    )


def _connector_response(record: ConnectorConfigurationModel) -> ConnectorResponse:
    return ConnectorResponse(
        id=UUID(record.id),
        tenant_id=UUID(record.tenant_id),
        name=record.name,
        adapter_type=record.adapter_type,
        enabled=record.enabled,
        endpoint_allowlist=record.endpoint_allowlist,
        credential_reference=record.credential_reference,
        webhook_secret_reference=record.webhook_secret_reference,
        proxy_reference=record.proxy_reference,
        tls_verify=record.tls_verify,
        created_at=record.created_at,
    )


def _connector_sync_response(record: object) -> ConnectorSyncJobResponse:
    return ConnectorSyncJobResponse(
        id=UUID(record.id),  # type: ignore[attr-defined]
        connector_id=UUID(record.connector_id),  # type: ignore[attr-defined]
        status=record.status,  # type: ignore[attr-defined]
        attempt_count=record.attempt_count,  # type: ignore[attr-defined]
        findings_processed=record.findings_processed,  # type: ignore[attr-defined]
        quarantined_count=record.quarantined_count,  # type: ignore[attr-defined]
        error_summary=record.error_summary,  # type: ignore[attr-defined]
        checkpoint_before=record.checkpoint_before,  # type: ignore[attr-defined]
        checkpoint_after=record.checkpoint_after,  # type: ignore[attr-defined]
        next_attempt_at=record.next_attempt_at,  # type: ignore[attr-defined]
        started_at=record.started_at,  # type: ignore[attr-defined]
        completed_at=record.completed_at,  # type: ignore[attr-defined]
        created_at=record.created_at,  # type: ignore[attr-defined]
    )


@router.get("/health", response_model=HealthResponse, tags=["system"])
def versioned_health(settings: Settings = Depends(get_runtime_settings)) -> HealthResponse:
    return HealthResponse(status="ok", version=settings.api_version)


@router.post(
    "/tenants/bootstrap",
    response_model=TenantResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["tenants"],
)
def bootstrap_tenant(
    body: TenantBootstrapRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_runtime_settings),
    correlation_id: str = Depends(get_correlation_id),
) -> TenantResponse:
    if settings.environment not in {"development", "test"}:
        raise ApiError(404, "not_found", "Resource not found.")
    _authorize(principal, Permission.ADMINISTER_TENANTS, tenant_id=body.tenant_id)
    tenant = service.bootstrap_tenant(
        session,
        tenant_id=body.tenant_id,
        name=body.name,
        actor_subject=principal.subject,
        correlation_id=correlation_id,
    )
    return TenantResponse(id=UUID(tenant.id), name=tenant.name, created_at=tenant.created_at)


@router.get("/session", response_model=SessionResponse, tags=["authentication"])
def session_details(principal: RequestPrincipal = Depends(get_principal)) -> SessionResponse:
    return SessionResponse(
        subject=principal.subject,
        tenant_id=principal.tenant_id,
        roles=sorted(principal.roles, key=str),
        permissions=sorted(principal.permissions, key=str),
        authentication_method=principal.authentication_method,
    )


@router.post(
    "/auth/browser-session",
    response_model=BrowserSessionResponse,
    tags=["authentication"],
)
def exchange_development_browser_session(
    request: Request,
    response: Response,
    principal: RequestPrincipal = Depends(get_principal),
    settings: Settings = Depends(get_runtime_settings),
) -> BrowserSessionResponse:
    """Exchange an already-validated local bearer for a short-lived browser cookie.

    This exists only to make local development ergonomics safe enough for the
    React client. Production browser sessions must be established by the
    approved OIDC/BFF boundary, never by accepting a pasted token in the UI.
    """

    authorization = request.headers.get("authorization", "")
    if (
        not settings.local_browser_token_exchange_enabled
        or settings.environment not in {"development", "test"}
        or not authorization.lower().startswith("bearer ")
    ):
        raise ApiError(404, "not_found", "Resource not found.")
    token = authorization.split(" ", maxsplit=1)[1].strip()
    if not token:
        raise ApiError(401, "authentication_required", "A bearer token is required.")
    csrf_token = secrets.token_urlsafe(32)
    # The dashboard is served at `/`, so its non-secret double-submit token
    # must be readable there. The authenticated bearer cookie remains narrowed
    # to the versioned API path and is always HttpOnly.
    response.set_cookie(
        key=settings.browser_session_cookie_name,
        value=token,
        max_age=settings.browser_session_max_age_seconds,
        secure=settings.browser_cookie_secure,
        httponly=True,
        samesite="strict",
        path="/api/v1",
    )
    response.set_cookie(
        key=settings.browser_csrf_cookie_name,
        value=csrf_token,
        max_age=settings.browser_session_max_age_seconds,
        secure=settings.browser_cookie_secure,
        httponly=False,
        samesite="strict",
        path="/",
    )
    return BrowserSessionResponse(
        subject=principal.subject,
        expires_in_seconds=settings.browser_session_max_age_seconds,
    )


@router.post(
    "/auth/browser-session/logout", status_code=status.HTTP_204_NO_CONTENT, tags=["authentication"]
)
def clear_browser_session(
    response: Response,
    settings: Settings = Depends(get_runtime_settings),
) -> Response:
    if not settings.browser_session_enabled:
        raise ApiError(404, "not_found", "Resource not found.")
    response.delete_cookie(
        key=settings.browser_session_cookie_name,
        secure=settings.browser_cookie_secure,
        samesite="strict",
        path="/api/v1",
    )
    response.delete_cookie(
        key=settings.browser_csrf_cookie_name,
        secure=settings.browser_cookie_secure,
        samesite="strict",
        path="/",
    )
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.post(
    "/applications",
    response_model=ApplicationResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["applications"],
)
def create_application(
    body: ApplicationCreateRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> ApplicationResponse:
    _authorize(principal, Permission.CONFIGURE_POLICY, tenant_id=principal.tenant_id)
    try:
        record = service.create_application(
            session,
            tenant_id=principal.tenant_id,
            request=body,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Resource not found.") from exc
    except ConflictError as exc:
        raise ApiError(409, "conflict", str(exc)) from exc
    return _application_response(record)


@router.post(
    "/findings",
    response_model=FindingSummary,
    status_code=status.HTTP_201_CREATED,
    tags=["findings"],
)
def ingest_finding(
    body: FindingIngestRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> FindingSummary:
    finding = body.finding
    _authorize(
        principal,
        Permission.INGEST_FINDINGS,
        tenant_id=finding.tenant_id,
        business_unit=finding.business_unit,
        application_id=finding.application_id,
        repository_id=finding.repository_id,
    )
    try:
        record = service.ingest_finding(
            session,
            finding=finding,
            connector_id=body.connector_id,
            idempotency_key=body.idempotency_key,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Related resource not found.") from exc
    except ConflictError as exc:
        raise ApiError(409, "conflict", str(exc)) from exc
    return finding_summary(record)


@router.get("/findings", response_model=FindingPage, tags=["findings"])
def list_findings(
    query: PaginationQuery = Depends(),
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> FindingPage:
    _authorize(
        principal,
        Permission.VIEW_FINDING,
        tenant_id=principal.tenant_id,
        business_unit=query.business_unit,
        application_id=query.application_id,
    )
    records, total = service.list_findings(
        session,
        tenant_id=principal.tenant_id,
        query=query,
        allowed_application_ids=principal.application_ids,
        allowed_repository_ids=principal.repository_ids,
        allowed_business_units=principal.business_units,
    )
    return FindingPage(
        items=[finding_summary(record) for record in records],
        limit=query.limit,
        offset=query.offset,
        total=total,
    )


@router.get("/findings/{finding_id}", response_model=FindingDetail, tags=["findings"])
def read_finding(
    finding_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> FindingDetail:
    try:
        record = service.get_finding(session, finding_id=finding_id, tenant_id=principal.tenant_id)
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Finding not found.") from exc
    _authorize(
        principal,
        Permission.VIEW_FINDING,
        tenant_id=principal.tenant_id,
        business_unit=record.business_unit,
        application_id=UUID(record.application_id) if record.application_id else None,
        repository_id=UUID(record.repository_id) if record.repository_id else None,
    )
    return finding_detail(record)


@router.get(
    "/findings/{finding_id}/raw-evidence",
    response_model=RawEvidenceMetadataResponse,
    tags=["findings"],
)
def raw_evidence_metadata(
    finding_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> RawEvidenceMetadataResponse:
    try:
        record = service.get_finding(session, finding_id=finding_id, tenant_id=principal.tenant_id)
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Finding not found.") from exc
    try:
        _authorize(
            principal,
            Permission.VIEW_RAW_EVIDENCE,
            tenant_id=principal.tenant_id,
            business_unit=record.business_unit,
            application_id=UUID(record.application_id) if record.application_id else None,
            repository_id=UUID(record.repository_id) if record.repository_id else None,
        )
    except ApiError:
        service.audit.append(
            session,
            tenant_id=principal.tenant_id,
            actor_subject=principal.subject,
            action="evidence.read",
            resource_type="finding",
            resource_id=str(finding_id),
            outcome="denied",
            policy_decision="evidence.read.denied.v1",
            correlation_id=correlation_id,
            metadata={},
        )
        session.commit()
        raise
    source = (
        session.get(SourceFindingModel, record.source_finding_id)
        if record.source_finding_id
        else None
    )
    evidence = (
        session.get(EvidenceBlobModel, source.raw_evidence_id)
        if source and source.raw_evidence_id
        else None
    )
    if evidence is None:
        raise ApiError(
            404, "evidence_not_available", "Raw evidence is not available in this environment."
        )
    service.audit.append(
        session,
        tenant_id=principal.tenant_id,
        actor_subject=principal.subject,
        action="evidence.read",
        resource_type="evidence",
        resource_id=evidence.id,
        outcome="allowed",
        policy_decision="evidence.metadata.read.v1",
        correlation_id=correlation_id,
        metadata={"classification": evidence.classification},
    )
    return RawEvidenceMetadataResponse(
        evidence_id=UUID(evidence.id),
        storage_key=evidence.storage_key,
        reference_sha256=evidence.reference_sha256,
        content_sha256=evidence.content_sha256,
        content_length=evidence.content_length,
        classification=evidence.classification,
        retention_until=evidence.retention_until,
        raw_content_available=evidence.content_sha256 is not None,
    )


@router.post(
    "/findings/{finding_id}/transitions",
    response_model=WorkflowTransitionResponse,
    tags=["workflow"],
)
def transition_finding(
    finding_id: UUID,
    body: WorkflowTransitionRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> WorkflowTransitionResponse:
    try:
        record = service.get_finding(session, finding_id=finding_id, tenant_id=principal.tenant_id)
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Finding not found.") from exc
    _authorize(
        principal,
        Permission.CHANGE_STATUS,
        tenant_id=principal.tenant_id,
        business_unit=record.business_unit,
        application_id=UUID(record.application_id) if record.application_id else None,
        repository_id=UUID(record.repository_id) if record.repository_id else None,
    )
    policy_decision = "workflow.transition.allowed.v1"
    if body.target_status in {FindingStatus.RISK_ACCEPTED, FindingStatus.FALSE_POSITIVE_APPROVED}:
        _authorize(
            principal,
            Permission.APPROVE_EXCEPTION,
            tenant_id=principal.tenant_id,
            business_unit=record.business_unit,
            application_id=UUID(record.application_id) if record.application_id else None,
            repository_id=UUID(record.repository_id) if record.repository_id else None,
        )
        policy_decision = "exception.approval.allowed.v1"
    try:
        previous, target = service.transition_finding(
            session,
            record=record,
            target_status=body.target_status,
            reason=body.reason,
            evidence_references=body.evidence_references,
            idempotency_key=body.idempotency_key,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
            policy_decision=policy_decision,
        )
    except InvalidWorkflowTransition as exc:
        raise ApiError(
            409, "invalid_state_transition", "The requested workflow transition is not allowed."
        ) from exc
    return WorkflowTransitionResponse(
        finding_id=finding_id,
        previous_status=previous,
        new_status=target,
        policy_decision=policy_decision,
        correlation_id=correlation_id,
    )


@router.post(
    "/connectors",
    response_model=ConnectorResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["connectors"],
)
def create_connector(
    body: ConnectorCreateRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> ConnectorResponse:
    _authorize(principal, Permission.CONFIGURE_CONNECTORS, tenant_id=principal.tenant_id)
    if not connector_service.is_supported_adapter(body.adapter_type):
        raise ApiError(422, "validation_error", "Connector adapter is not supported.")
    try:
        record = service.create_connector(
            session,
            tenant_id=principal.tenant_id,
            request=body,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Tenant not found.") from exc
    except ConflictError as exc:
        raise ApiError(409, "conflict", str(exc)) from exc
    return _connector_response(record)


@router.get(
    "/connectors/{connector_id}/health",
    response_model=ConnectorHealthResponse,
    tags=["connectors"],
)
async def connector_health(
    connector_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    correlation_id: str = Depends(get_correlation_id),
) -> ConnectorHealthResponse:
    _authorize(principal, Permission.CONFIGURE_CONNECTORS, tenant_id=principal.tenant_id)
    try:
        health = await connector_service.test_connection(
            session, tenant_id=principal.tenant_id, connector_id=connector_id
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Connector not found.") from exc
    except ConnectorOperationError as exc:
        raise ApiError(422, "connector_unavailable", "Connector is not available.") from exc
    service.audit.append(
        session,
        tenant_id=principal.tenant_id,
        actor_subject=principal.subject,
        action="connector.connection_tested",
        resource_type="connector",
        resource_id=str(connector_id),
        outcome="allowed" if health.healthy else "denied",
        policy_decision="connector.connection_tested.v1",
        correlation_id=correlation_id,
        metadata={"healthy": health.healthy, "status": health.status},
    )
    return ConnectorHealthResponse(
        connector_id=connector_id,
        healthy=health.healthy,
        status=health.status,
        detail=health.detail,
        observed_at=health.observed_at,
    )


@router.post(
    "/connectors/{connector_id}/syncs",
    response_model=ConnectorSyncJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["connectors"],
)
async def synchronize_connector(
    connector_id: UUID,
    body: ConnectorSyncRequest,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_runtime_settings),
    correlation_id: str = Depends(get_correlation_id),
) -> ConnectorSyncJobResponse:
    _authorize(principal, Permission.TRIGGER_SYNCHRONIZATION, tenant_id=principal.tenant_id)
    try:
        job = connector_service.create_sync_job(
            session,
            tenant_id=principal.tenant_id,
            connector_id=connector_id,
            idempotency_key=body.idempotency_key,
            actor_subject=principal.subject,
            correlation_id=correlation_id,
        )
        job = await connector_service.run_sync_job(
            session,
            settings=settings,
            tenant_id=principal.tenant_id,
            job=job,
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Connector not found.") from exc
    except ConnectorNotEnabledError as exc:
        raise ApiError(409, "connector_disabled", "Connector is disabled.") from exc
    except ConnectorOperationError as exc:
        raise ApiError(422, "connector_unavailable", "Connector is not available.") from exc
    return _connector_sync_response(job)


@router.get(
    "/connectors/{connector_id}/syncs/{sync_job_id}",
    response_model=ConnectorSyncJobResponse,
    tags=["connectors"],
)
def read_connector_sync(
    connector_id: UUID,
    sync_job_id: UUID,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> ConnectorSyncJobResponse:
    _authorize(principal, Permission.TRIGGER_SYNCHRONIZATION, tenant_id=principal.tenant_id)
    try:
        job = connector_service.get_sync_job(
            session,
            tenant_id=principal.tenant_id,
            connector_id=connector_id,
            job_id=sync_job_id,
        )
    except ResourceNotFound as exc:
        raise ApiError(404, "not_found", "Connector synchronization job not found.") from exc
    return _connector_sync_response(job)


@router.post(
    "/connectors/{connector_id}/webhooks/{event_id}",
    response_model=ConnectorWebhookResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["connectors"],
)
async def receive_connector_webhook(
    connector_id: UUID,
    event_id: str,
    request: Request,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_runtime_settings),
    correlation_id: str = Depends(get_correlation_id),
) -> ConnectorWebhookResponse:
    if not 1 <= len(event_id) <= 256:
        raise ApiError(422, "validation_error", "Request validation failed.")
    record = session.get(ConnectorConfigurationModel, str(connector_id))
    if record is None or not record.enabled:
        raise ApiError(404, "not_found", "Resource not found.")
    webhook_secret = settings.resolve_connector_secret(record.webhook_secret_reference)
    body = await request.body()
    if len(body) > settings.request_max_bytes:
        raise ApiError(413, "request_too_large", "Request body exceeds the configured limit.")
    try:
        verify_hmac_sha256_webhook(
            body=body,
            signature=request.headers.get("X-SecureFlow-Signature"),
            timestamp=request.headers.get("X-SecureFlow-Timestamp"),
            secret=webhook_secret,
            max_age_seconds=settings.connector_webhook_max_age_seconds,
        )
    except WebhookVerificationError as exc:
        raise ApiError(
            401, "webhook_authentication_failed", "Webhook authentication failed."
        ) from exc
    try:
        receipt, processed, quarantined = await connector_service.process_webhook(
            session,
            settings=settings,
            tenant_id=UUID(record.tenant_id),
            connector_id=connector_id,
            event_id=event_id,
            body=body,
            correlation_id=correlation_id,
        )
    except ConflictError as exc:
        raise ApiError(409, "conflict", "Webhook event conflicts with an earlier receipt.") from exc
    except ConnectorNotEnabledError as exc:
        raise ApiError(404, "not_found", "Resource not found.") from exc
    except ConnectorOperationError as exc:
        raise ApiError(422, "webhook_rejected", "Webhook could not be accepted.") from exc
    return ConnectorWebhookResponse(
        event_id=event_id,
        status=receipt.status,
        findings_processed=processed,
        quarantined_count=quarantined,
    )


@router.get("/audit-logs", response_model=list[AuditEventResponse], tags=["audit"])
def list_audit_logs(
    limit: int = 100,
    principal: RequestPrincipal = Depends(get_principal),
    session: Session = Depends(get_session),
) -> list[AuditEventResponse]:
    _authorize(principal, Permission.VIEW_AUDIT_LOGS, tenant_id=principal.tenant_id)
    safe_limit = min(max(limit, 1), 250)
    records = list(
        session.scalars(
            select(AuditEventModel)
            .where(AuditEventModel.tenant_id == str(principal.tenant_id))
            .order_by(AuditEventModel.occurred_at.desc(), AuditEventModel.id.desc())
            .limit(safe_limit)
        )
    )
    return [
        AuditEventResponse(
            id=UUID(record.id),
            tenant_id=UUID(record.tenant_id),
            actor_subject=record.actor_subject,
            action=record.action,
            resource_type=record.resource_type,
            resource_id=record.resource_id,
            outcome=record.outcome,
            policy_decision=record.policy_decision,
            correlation_id=record.correlation_id,
            metadata=record.metadata_json,
            previous_event_hash=record.previous_event_hash,
            event_hash=record.event_hash,
            occurred_at=record.occurred_at,
        )
        for record in records
    ]


@router.get("/dashboard/overview", response_model=DashboardOverview, tags=["dashboard"])
def dashboard_overview(
    principal: RequestPrincipal = Depends(get_principal), session: Session = Depends(get_session)
) -> DashboardOverview:
    _authorize(principal, Permission.VIEW_FINDING, tenant_id=principal.tenant_id)
    statement = select(FindingModel).where(FindingModel.tenant_id == str(principal.tenant_id))
    scoped_predicates = []
    if principal.application_ids:
        scoped_predicates.append(
            FindingModel.application_id.in_([str(value) for value in principal.application_ids])
        )
    if principal.repository_ids:
        scoped_predicates.append(
            FindingModel.repository_id.in_([str(value) for value in principal.repository_ids])
        )
    if principal.business_units:
        scoped_predicates.append(FindingModel.business_unit.in_(principal.business_units))
    if scoped_predicates:
        statement = statement.where(*scoped_predicates)
    base = statement.subquery()
    total_open = (
        session.scalar(
            select(func.count())
            .select_from(base)
            .where(base.c.status.not_in([FindingStatus.CLOSED.value]))
        )
        or 0
    )
    critical_high = (
        session.scalar(
            select(func.count())
            .select_from(base)
            .where(base.c.severity_normalized.in_(["critical", "high"]))
        )
        or 0
    )
    exposed = (
        session.scalar(
            select(func.count())
            .select_from(base)
            .where(base.c.facts["internet_exposed"].as_boolean())
        )
        or 0
    )
    source_rows = session.execute(
        select(base.c.source_tool, func.count()).group_by(base.c.source_tool)
    ).all()
    return DashboardOverview(
        total_open_findings=int(total_open),
        critical_high_findings=int(critical_high),
        exploitable_findings=0,
        internet_exposed_findings=int(exposed),
        confirmed_attack_path_findings=0,
        findings_breaching_sla=0,
        risk_by_source_tool={str(tool): int(count) for tool, count in source_rows},
    )
