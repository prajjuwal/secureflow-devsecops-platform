"""Transactional application services: authorization sits at the HTTP/use-case boundary."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import UTC, datetime
from uuid import UUID

from devsecops_domain.canonical import CanonicalFindingV1
from devsecops_domain.enums import ExploitabilityState, FindingStatus, Severity
from devsecops_domain.workflow import assert_transition_allowed
from devsecops_risk.engine import RiskInput, calculate_risk
from devsecops_security.redaction import redact_value
from sqlalchemy import Select, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from devsecops_api.models import (
    ApplicationModel,
    AuditEventModel,
    ConnectorConfigurationModel,
    EvidenceBlobModel,
    FindingModel,
    FindingSourceLinkModel,
    FindingTransitionModel,
    IngestionReceiptModel,
    OutboxEventModel,
    RepositoryModel,
    SourceFindingModel,
    TenantModel,
)
from devsecops_api.schemas import (
    ApplicationCreateRequest,
    ConnectorCreateRequest,
    FindingDetail,
    FindingSummary,
    PaginationQuery,
)


class ResourceNotFound(LookupError):
    pass


class ConflictError(ValueError):
    pass


def _stable_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _hash(value: object) -> str:
    return hashlib.sha256(_stable_json(value).encode("utf-8")).hexdigest()


def _canonical_audit_timestamp(value: datetime) -> str:
    """Return the timestamp representation used in an audit hash.

    SQLite does not round-trip timezone information from a timezone-aware
    ``DateTime`` column. Treat a reloaded naïve value as UTC so development
    verification uses the same canonical representation as PostgreSQL.
    """

    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    else:
        value = value.astimezone(UTC)
    return value.isoformat(timespec="microseconds")


class AuditService:
    """Append a redacted, hash-chained audit event in the caller's transaction."""

    def append(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        actor_subject: str,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        policy_decision: str,
        correlation_id: str,
        metadata: dict[str, object] | None = None,
    ) -> AuditEventModel:
        # Flush first so a second protected action in the same transaction chains to this event.
        session.flush()
        if session.get_bind().dialect.name == "postgresql":
            # Serialize tenant-local writes until the request transaction commits or rolls back.
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:tenant_id))"),
                {"tenant_id": str(tenant_id)},
            )
        previous = session.scalar(
            select(AuditEventModel)
            .where(AuditEventModel.tenant_id == str(tenant_id))
            .order_by(AuditEventModel.occurred_at.desc(), AuditEventModel.id.desc())
            .limit(1)
        )
        redacted_metadata = redact_value(metadata or {})
        previous_hash = previous.event_hash if previous else None
        occurred_at = datetime.now(UTC)
        payload = {
            "tenant_id": str(tenant_id),
            "actor_subject": actor_subject,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "outcome": outcome,
            "policy_decision": policy_decision,
            "correlation_id": correlation_id,
            "metadata": redacted_metadata,
            "previous_event_hash": previous_hash,
            "occurred_at": _canonical_audit_timestamp(occurred_at),
        }
        event = AuditEventModel(
            tenant_id=str(tenant_id),
            actor_subject=actor_subject,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            policy_decision=policy_decision,
            correlation_id=correlation_id,
            metadata_json=redacted_metadata,
            previous_event_hash=previous_hash,
            event_hash=_hash(payload),
            occurred_at=occurred_at,
        )
        session.add(event)
        session.flush()
        return event

    def verify_tenant_chain(self, session: Session, tenant_id: UUID) -> bool:
        """Verify ordered hash links before exports or incident review."""

        records = list(
            session.scalars(
                select(AuditEventModel).where(AuditEventModel.tenant_id == str(tenant_id))
            )
        )
        previous_hash: str | None = None
        remaining = list(records)
        while remaining:
            candidates = [
                record for record in remaining if record.previous_event_hash == previous_hash
            ]
            if len(candidates) != 1:
                return False
            record = candidates[0]
            payload = {
                "tenant_id": record.tenant_id,
                "actor_subject": record.actor_subject,
                "action": record.action,
                "resource_type": record.resource_type,
                "resource_id": record.resource_id,
                "outcome": record.outcome,
                "policy_decision": record.policy_decision,
                "correlation_id": record.correlation_id,
                "metadata": record.metadata_json,
                "previous_event_hash": previous_hash,
                "occurred_at": _canonical_audit_timestamp(record.occurred_at),
            }
            if _hash(payload) != record.event_hash:
                return False
            previous_hash = record.event_hash
            remaining.remove(record)
        return True


class OutboxService:
    def append(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        event_type: str,
        aggregate_type: str,
        aggregate_id: UUID,
        idempotency_key: str,
        correlation_id: str,
        payload: dict[str, object],
    ) -> OutboxEventModel:
        existing = session.scalar(
            select(OutboxEventModel).where(
                OutboxEventModel.tenant_id == str(tenant_id),
                OutboxEventModel.idempotency_key == idempotency_key,
            )
        )
        if existing:
            return existing
        event = OutboxEventModel(
            tenant_id=str(tenant_id),
            event_type=event_type,
            event_version="1.0",
            aggregate_type=aggregate_type,
            aggregate_id=str(aggregate_id),
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
            payload=redact_value(payload),
        )
        session.add(event)
        return event


class FoundationService:
    def __init__(
        self, audit: AuditService | None = None, outbox: OutboxService | None = None
    ) -> None:
        self.audit = audit or AuditService()
        self.outbox = outbox or OutboxService()

    def bootstrap_tenant(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        name: str,
        actor_subject: str,
        correlation_id: str,
    ) -> TenantModel:
        existing = session.get(TenantModel, str(tenant_id))
        if existing:
            if existing.name != name:
                raise ConflictError("tenant ID already exists with a different name")
            return existing
        tenant = TenantModel(id=str(tenant_id), name=name)
        session.add(tenant)
        self.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action="tenant.bootstrapped",
            resource_type="tenant",
            resource_id=str(tenant_id),
            outcome="allowed",
            policy_decision="tenant.bootstrap.local.v1",
            correlation_id=correlation_id,
            metadata={"name": name},
        )
        return tenant

    def create_application(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        request: ApplicationCreateRequest,
        actor_subject: str,
        correlation_id: str,
    ) -> ApplicationModel:
        if session.get(TenantModel, str(tenant_id)) is None:
            raise ResourceNotFound("tenant does not exist")
        duplicate = session.scalar(
            select(ApplicationModel).where(
                ApplicationModel.tenant_id == str(tenant_id), ApplicationModel.name == request.name
            )
        )
        if duplicate:
            raise ConflictError("an application with this name already exists in the tenant")
        application = ApplicationModel(
            tenant_id=str(tenant_id),
            name=request.name,
            business_unit=request.business_unit,
            owner_subject=request.owner_subject,
            criticality=request.criticality,
        )
        session.add(application)
        session.flush()
        self.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action="application.created",
            resource_type="application",
            resource_id=application.id,
            outcome="allowed",
            policy_decision="application.configure.v1",
            correlation_id=correlation_id,
            metadata={"name": request.name, "business_unit": request.business_unit},
        )
        return application

    def ingest_finding(
        self,
        session: Session,
        *,
        finding: CanonicalFindingV1,
        connector_id: UUID | None,
        idempotency_key: str,
        actor_subject: str,
        correlation_id: str,
    ) -> FindingModel:
        if session.get(TenantModel, str(finding.tenant_id)) is None:
            raise ResourceNotFound("tenant does not exist")
        connector_value = str(connector_id) if connector_id else None
        receipt = session.scalar(
            select(IngestionReceiptModel).where(
                IngestionReceiptModel.tenant_id == str(finding.tenant_id),
                IngestionReceiptModel.idempotency_key == idempotency_key,
            )
        )
        if receipt:
            return self._resolve_ingestion_replay(session, receipt, finding, connector_value)
        reservation = IngestionReceiptModel(
            tenant_id=str(finding.tenant_id),
            idempotency_key=idempotency_key,
            connector_id=connector_value,
            source_tool=finding.source_tool,
            source_finding_id=finding.source_finding_id,
        )
        try:
            with session.begin_nested():
                session.add(reservation)
                session.flush()
        except IntegrityError as exc:
            receipt = session.scalar(
                select(IngestionReceiptModel).where(
                    IngestionReceiptModel.tenant_id == str(finding.tenant_id),
                    IngestionReceiptModel.idempotency_key == idempotency_key,
                )
            )
            if receipt:
                return self._resolve_ingestion_replay(session, receipt, finding, connector_value)
            raise ConflictError("idempotency key reservation failed; retry the request") from exc
        if finding.application_id:
            application = session.get(ApplicationModel, str(finding.application_id))
            if application is None or application.tenant_id != str(finding.tenant_id):
                raise ResourceNotFound("application does not exist in this tenant")
        if finding.repository_id:
            repository = session.get(RepositoryModel, str(finding.repository_id))
            if repository is None or repository.tenant_id != str(finding.tenant_id):
                raise ResourceNotFound("repository does not exist in this tenant")
        if connector_id:
            connector = session.get(ConnectorConfigurationModel, str(connector_id))
            if connector is None or connector.tenant_id != str(finding.tenant_id):
                raise ResourceNotFound("connector does not exist in this tenant")
        snapshot = finding.model_dump(mode="json")
        source = session.scalar(
            select(SourceFindingModel).where(
                SourceFindingModel.tenant_id == str(finding.tenant_id),
                SourceFindingModel.source_tool == finding.source_tool,
                SourceFindingModel.source_finding_id == finding.source_finding_id,
            )
        )
        raw_evidence_id: str | None = None
        if finding.raw_payload_reference:
            evidence = session.scalar(
                select(EvidenceBlobModel).where(
                    EvidenceBlobModel.tenant_id == str(finding.tenant_id),
                    EvidenceBlobModel.storage_key == finding.raw_payload_reference,
                )
            )
            if evidence is None:
                evidence = EvidenceBlobModel(
                    tenant_id=str(finding.tenant_id),
                    storage_key=finding.raw_payload_reference,
                    reference_sha256=hashlib.sha256(
                        finding.raw_payload_reference.encode("utf-8")
                    ).hexdigest(),
                    encryption_key_version="unconfigured-reference-only",
                )
                session.add(evidence)
                session.flush()
            raw_evidence_id = evidence.id
        if source is None:
            source = SourceFindingModel(
                tenant_id=str(finding.tenant_id),
                connector_id=connector_value,
                source_tool=finding.source_tool,
                source_finding_id=finding.source_finding_id,
                source_scan_id=finding.source_scan_id,
                source_project_id=finding.source_project_id,
                native_fingerprint=_hash(
                    {"tool": finding.source_tool, "id": finding.source_finding_id}
                ),
                raw_evidence_id=raw_evidence_id,
                normalized_snapshot=snapshot,
                idempotency_key=idempotency_key,
            )
            session.add(source)
            session.flush()
        else:
            source.source_scan_id = finding.source_scan_id
            source.source_project_id = finding.source_project_id
            source.raw_evidence_id = raw_evidence_id or source.raw_evidence_id
            source.normalized_snapshot = snapshot
            source.idempotency_key = idempotency_key
            source.last_ingested_at = datetime.now(UTC)

        severity = Severity(str(finding.severity_normalized))
        assessment = finding.exploitability_assessment
        risk = calculate_risk(
            RiskInput(
                severity=severity,
                cvss_score=finding.cvss_score,
                scanner_confidence=finding.confidence,
                exploitability=ExploitabilityState(assessment.state)
                if assessment
                else ExploitabilityState.UNKNOWN,
                reachable=finding.reachable,
                runtime_observed=finding.runtime_observed,
                internet_exposed=finding.internet_exposed,
                exploit_maturity=finding.exploit_maturity,
                asset_criticality=finding.asset_criticality,
                data_sensitivity=finding.data_sensitivity,
                blast_radius=finding.blast_radius,
                attack_path_completeness=(
                    1.0
                    if any(path.path_kind == "confirmed" for path in finding.exploitability_path)
                    else None
                ),
                source_count=max(1, len(finding.source_coverage)),
                sla_breached=finding.sla_breached,
                control_effectiveness=finding.control_effectiveness,
                fix_available=finding.fix_available,
            )
        )
        risk_details = asdict(risk)
        risk_details["priority"] = risk.priority.value
        risk_details["reasons_increasing_risk"] = list(risk.reasons_increasing_risk)
        risk_details["reasons_reducing_risk"] = list(risk.reasons_reducing_risk)
        risk_details["missing_evidence"] = list(risk.missing_evidence)
        existing = session.scalar(
            select(FindingModel).where(
                FindingModel.tenant_id == str(finding.tenant_id),
                FindingModel.source_tool == finding.source_tool,
                FindingModel.source_record_id == finding.source_finding_id,
            )
        )
        if existing is None:
            record = FindingModel(
                id=str(finding.internal_finding_id),
                tenant_id=str(finding.tenant_id),
                source_finding_id=source.id,
                source_tool=finding.source_tool,
                source_record_id=finding.source_finding_id,
                application_id=str(finding.application_id) if finding.application_id else None,
                repository_id=str(finding.repository_id) if finding.repository_id else None,
                business_unit=finding.business_unit,
                title=finding.title,
                description=finding.description,
                finding_type=finding.finding_type,
                finding_category=finding.finding_category,
                severity_original=finding.severity_original,
                severity_normalized=severity.value,
                confidence=finding.confidence,
                status=FindingStatus(finding.status).value,
                risk_score=risk.risk_score,
                risk_priority=risk.priority.value,
                risk_details=risk_details,
                facts=snapshot,
                correlation_group_id=str(finding.correlation_group_id)
                if finding.correlation_group_id
                else None,
                first_seen=finding.first_seen,
                last_seen=finding.last_seen,
                resolved_at=finding.resolved_at,
            )
            session.add(record)
            session.flush()
            session.add(
                FindingSourceLinkModel(
                    tenant_id=str(finding.tenant_id),
                    finding_id=record.id,
                    source_finding_id=source.id,
                )
            )
            action = "finding.ingested"
        else:
            record = existing
            record.source_finding_id = source.id
            record.application_id = str(finding.application_id) if finding.application_id else None
            record.repository_id = str(finding.repository_id) if finding.repository_id else None
            record.business_unit = finding.business_unit
            record.title = finding.title
            record.description = finding.description
            record.finding_type = finding.finding_type
            record.finding_category = finding.finding_category
            record.severity_original = finding.severity_original
            record.severity_normalized = severity.value
            record.confidence = finding.confidence
            record.risk_score = risk.risk_score
            record.risk_priority = risk.priority.value
            record.risk_details = risk_details
            record.facts = snapshot
            record.last_seen = finding.last_seen
            action = "finding.reingested"

        aggregate_id = UUID(record.id)
        reservation.finding_id = record.id
        self.audit.append(
            session,
            tenant_id=finding.tenant_id,
            actor_subject=actor_subject,
            action=action,
            resource_type="finding",
            resource_id=record.id,
            outcome="allowed",
            policy_decision="ingestion.allowed.v1",
            correlation_id=correlation_id,
            metadata={
                "source_tool": finding.source_tool,
                "source_finding_id": finding.source_finding_id,
            },
        )
        self.outbox.append(
            session,
            tenant_id=finding.tenant_id,
            event_type="finding.ingested",
            aggregate_type="finding",
            aggregate_id=aggregate_id,
            idempotency_key=f"finding.ingested:{idempotency_key}",
            correlation_id=correlation_id,
            payload={"finding_id": record.id, "source_finding_id": source.id},
        )
        return record

    @staticmethod
    def _resolve_ingestion_replay(
        session: Session,
        receipt: IngestionReceiptModel,
        finding: CanonicalFindingV1,
        connector_id: str | None,
    ) -> FindingModel:
        if (
            receipt.connector_id != connector_id
            or receipt.source_tool != finding.source_tool
            or receipt.source_finding_id != finding.source_finding_id
        ):
            raise ConflictError(
                "idempotency key was already used for a different ingestion request"
            )
        if not receipt.finding_id:
            raise ConflictError("idempotency request is still being finalized; retry the request")
        record = session.scalar(
            select(FindingModel).where(
                FindingModel.id == receipt.finding_id,
                FindingModel.tenant_id == str(finding.tenant_id),
            )
        )
        if record is None:
            raise ConflictError("idempotency receipt references a missing finding")
        return record

    def get_finding(self, session: Session, *, finding_id: UUID, tenant_id: UUID) -> FindingModel:
        record = session.scalar(
            select(FindingModel).where(
                FindingModel.id == str(finding_id), FindingModel.tenant_id == str(tenant_id)
            )
        )
        if record is None:
            raise ResourceNotFound("finding does not exist")
        return record

    def list_findings(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        query: PaginationQuery,
        allowed_application_ids: frozenset[UUID] = frozenset(),
        allowed_repository_ids: frozenset[UUID] = frozenset(),
        allowed_business_units: frozenset[str] = frozenset(),
    ) -> tuple[list[FindingModel], int]:
        statement: Select[FindingModel] = select(FindingModel).where(
            FindingModel.tenant_id == str(tenant_id)
        )
        if query.severity:
            statement = statement.where(FindingModel.severity_normalized == query.severity)
        if query.status:
            statement = statement.where(FindingModel.status == query.status.value)
        if query.source_tool:
            statement = statement.where(FindingModel.source_tool == query.source_tool)
        if query.application_id:
            statement = statement.where(FindingModel.application_id == str(query.application_id))
        if query.business_unit:
            statement = statement.where(FindingModel.business_unit == query.business_unit)
        scoped_predicates = []
        if allowed_application_ids:
            scoped_predicates.append(
                FindingModel.application_id.in_([str(item) for item in allowed_application_ids])
            )
        if allowed_repository_ids:
            scoped_predicates.append(
                FindingModel.repository_id.in_([str(item) for item in allowed_repository_ids])
            )
        if allowed_business_units:
            scoped_predicates.append(FindingModel.business_unit.in_(allowed_business_units))
        if scoped_predicates:
            statement = statement.where(*scoped_predicates)
        total = session.scalar(select(func.count()).select_from(statement.subquery())) or 0
        records = list(
            session.scalars(
                statement.order_by(FindingModel.risk_score.desc(), FindingModel.id)
                .offset(query.offset)
                .limit(query.limit)
            )
        )
        return records, int(total)

    def transition_finding(
        self,
        session: Session,
        *,
        record: FindingModel,
        target_status: FindingStatus,
        reason: str,
        evidence_references: list[str],
        idempotency_key: str,
        actor_subject: str,
        correlation_id: str,
        policy_decision: str,
    ) -> tuple[FindingStatus, FindingStatus]:
        outbox_key = f"finding.transitioned:{record.id}:{idempotency_key}"
        replay = session.scalar(
            select(OutboxEventModel).where(
                OutboxEventModel.tenant_id == record.tenant_id,
                OutboxEventModel.idempotency_key == outbox_key,
            )
        )
        if replay:
            previous = FindingStatus(str(replay.payload["previous_status"]))
            target = FindingStatus(str(replay.payload["new_status"]))
            return previous, target
        previous_status = FindingStatus(record.status)
        assert_transition_allowed(previous_status, target_status)
        record.status = target_status.value
        if target_status == FindingStatus.CLOSED:
            record.resolved_at = datetime.now(UTC)
        session.add(
            FindingTransitionModel(
                tenant_id=record.tenant_id,
                finding_id=record.id,
                actor_subject=actor_subject,
                previous_status=previous_status.value,
                new_status=target_status.value,
                reason=reason,
                evidence_references=evidence_references,
                policy_decision=policy_decision,
                correlation_id=correlation_id,
            )
        )
        self.audit.append(
            session,
            tenant_id=UUID(record.tenant_id),
            actor_subject=actor_subject,
            action="finding.transitioned",
            resource_type="finding",
            resource_id=record.id,
            outcome="allowed",
            policy_decision=policy_decision,
            correlation_id=correlation_id,
            metadata={
                "previous_status": previous_status.value,
                "new_status": target_status.value,
                "reason": reason,
            },
        )
        self.outbox.append(
            session,
            tenant_id=UUID(record.tenant_id),
            event_type="finding.transitioned",
            aggregate_type="finding",
            aggregate_id=UUID(record.id),
            idempotency_key=outbox_key,
            correlation_id=correlation_id,
            payload={
                "finding_id": record.id,
                "previous_status": previous_status.value,
                "new_status": target_status.value,
            },
        )
        return previous_status, target_status

    def create_connector(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        request: ConnectorCreateRequest,
        actor_subject: str,
        correlation_id: str,
    ) -> ConnectorConfigurationModel:
        if session.get(TenantModel, str(tenant_id)) is None:
            raise ResourceNotFound("tenant does not exist")
        duplicate = session.scalar(
            select(ConnectorConfigurationModel).where(
                ConnectorConfigurationModel.tenant_id == str(tenant_id),
                ConnectorConfigurationModel.name == request.name,
            )
        )
        if duplicate:
            raise ConflictError("connector name already exists in this tenant")
        connector = ConnectorConfigurationModel(
            tenant_id=str(tenant_id),
            name=request.name,
            adapter_type=request.adapter_type,
            enabled=request.enabled,
            endpoint_allowlist=request.endpoint_allowlist,
            credential_reference=request.credential_reference,
            webhook_secret_reference=request.webhook_secret_reference,
            proxy_reference=request.proxy_reference,
            tls_verify=request.tls_verify,
            non_secret_configuration=request.non_secret_configuration,
        )
        session.add(connector)
        session.flush()
        self.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action="connector.configured",
            resource_type="connector",
            resource_id=connector.id,
            outcome="allowed",
            policy_decision="connector.configure.v1",
            correlation_id=correlation_id,
            metadata={"adapter_type": connector.adapter_type, "enabled": connector.enabled},
        )
        return connector


def finding_summary(record: FindingModel) -> FindingSummary:
    return FindingSummary(
        id=UUID(record.id),
        tenant_id=UUID(record.tenant_id),
        source_tool=record.source_tool,
        source_finding_id=record.source_record_id,
        application_id=UUID(record.application_id) if record.application_id else None,
        repository_id=UUID(record.repository_id) if record.repository_id else None,
        business_unit=record.business_unit,
        title=record.title,
        finding_type=record.finding_type,
        finding_category=record.finding_category,
        severity_normalized=record.severity_normalized,
        confidence=record.confidence,
        status=FindingStatus(record.status),
        risk_score=record.risk_score,
        risk_priority=record.risk_priority,
        first_seen=record.first_seen,
        last_seen=record.last_seen,
    )


def finding_detail(record: FindingModel) -> FindingDetail:
    safe_facts = dict(record.facts)
    safe_facts.pop("raw_payload_reference", None)
    return FindingDetail(
        **finding_summary(record).model_dump(),
        severity_original=record.severity_original,
        description=record.description,
        risk_details=record.risk_details,
        facts=safe_facts,
        correlation_group_id=UUID(record.correlation_group_id)
        if record.correlation_group_id
        else None,
        resolved_at=record.resolved_at,
    )
