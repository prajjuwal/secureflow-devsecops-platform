"""Phase 3 governance and graph application services.

Every mutation is tenant scoped, auditable, and emits an outbox record. The
services preserve uncertainty: correlation and relationship paths never suppress
findings or assert exploitability by themselves.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from devsecops_domain.enums import ExceptionStatus, Severity
from devsecops_graph import (
    CorrelatableFinding,
    GraphEdge,
    derive_relationship_paths,
    propose_correlation_groups,
)
from devsecops_policy import PolicyDocument, PolicyEngine, PolicyInput
from devsecops_security.rbac import RequestPrincipal
from sqlalchemy import select
from sqlalchemy.orm import Session

from devsecops_api.models import (
    AssetRelationshipModel,
    AttackPathAssessmentModel,
    CorrelationGroupModel,
    CorrelationMembershipModel,
    FindingModel,
    PolicyDefinitionModel,
    PolicyExceptionModel,
    TenantModel,
)
from devsecops_api.phase3_schemas import (
    AssetRelationshipCreateRequest,
    AttackPathEvaluateRequest,
    PolicyExceptionCreateRequest,
)
from devsecops_api.services import AuditService, ConflictError, OutboxService, ResourceNotFound


class GovernanceValidationError(ValueError):
    """A semantic request error that should be represented as an HTTP 422."""


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _edge_snapshot(edge: GraphEdge) -> dict[str, Any]:
    return {
        "edge_type": edge.edge_type,
        "source_ref": edge.source,
        "destination_ref": edge.destination,
        "evidence_reference": edge.evidence_reference,
        "source_tool": edge.source_tool,
        "confidence": edge.confidence,
        "observed_at": _as_utc(edge.observed_at).isoformat(),
        "fresh_until": _as_utc(edge.fresh_until).isoformat() if edge.fresh_until else None,
    }


class GovernanceGraphService:
    def __init__(
        self,
        audit: AuditService | None = None,
        outbox: OutboxService | None = None,
        policy: PolicyEngine | None = None,
    ) -> None:
        self.audit = audit or AuditService()
        self.outbox = outbox or OutboxService()
        self.policy = policy or PolicyEngine(version="policy.v2")

    @staticmethod
    def _require_tenant(session: Session, tenant_id: UUID) -> None:
        if session.get(TenantModel, str(tenant_id)) is None:
            raise ResourceNotFound("tenant does not exist")

    @staticmethod
    def get_finding(session: Session, *, tenant_id: UUID, finding_id: UUID) -> FindingModel:
        record = session.scalar(
            select(FindingModel).where(
                FindingModel.id == str(finding_id), FindingModel.tenant_id == str(tenant_id)
            )
        )
        if record is None:
            raise ResourceNotFound("finding does not exist")
        return record

    def upsert_relationship(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        request: AssetRelationshipCreateRequest,
        actor_subject: str,
        correlation_id: str,
    ) -> AssetRelationshipModel:
        self._require_tenant(session, tenant_id)
        record = session.scalar(
            select(AssetRelationshipModel).where(
                AssetRelationshipModel.tenant_id == str(tenant_id),
                AssetRelationshipModel.edge_type == request.edge_type,
                AssetRelationshipModel.source_ref == request.source_ref,
                AssetRelationshipModel.destination_ref == request.destination_ref,
                AssetRelationshipModel.evidence_reference == request.evidence_reference,
                AssetRelationshipModel.source_tool == request.source_tool,
            )
        )
        if record is None:
            record = AssetRelationshipModel(
                tenant_id=str(tenant_id),
                edge_type=request.edge_type,
                source_ref=request.source_ref,
                destination_ref=request.destination_ref,
                evidence_reference=request.evidence_reference,
                source_tool=request.source_tool,
                confidence=request.confidence,
                observed_at=_as_utc(request.observed_at),
                fresh_until=_as_utc(request.fresh_until) if request.fresh_until else None,
            )
            session.add(record)
            action = "asset_relationship.created"
        else:
            record.confidence = request.confidence
            record.observed_at = _as_utc(request.observed_at)
            record.fresh_until = _as_utc(request.fresh_until) if request.fresh_until else None
            action = "asset_relationship.updated"
        session.flush()
        self.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action=action,
            resource_type="asset_relationship",
            resource_id=record.id,
            outcome="allowed",
            policy_decision="graph.relationship.configure.v1",
            correlation_id=correlation_id,
            metadata={
                "edge_type": record.edge_type,
                "source_ref": record.source_ref,
                "destination_ref": record.destination_ref,
                "confidence": record.confidence,
            },
        )
        self.outbox.append(
            session,
            tenant_id=tenant_id,
            event_type=action,
            aggregate_type="asset_relationship",
            aggregate_id=UUID(record.id),
            idempotency_key=f"{action}:{record.id}:{correlation_id}",
            correlation_id=correlation_id,
            payload={"relationship_id": record.id, "edge_type": record.edge_type},
        )
        return record

    def evaluate_attack_paths(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        request: AttackPathEvaluateRequest,
        actor_subject: str,
        correlation_id: str,
    ) -> list[AttackPathAssessmentModel]:
        relationships = list(
            session.scalars(
                select(AssetRelationshipModel).where(
                    AssetRelationshipModel.tenant_id == str(tenant_id)
                )
            )
        )
        edges = [
            GraphEdge(
                tenant_id=tenant_id,
                edge_type=record.edge_type,
                source=record.source_ref,
                destination=record.destination_ref,
                evidence_reference=record.evidence_reference,
                source_tool=record.source_tool,
                confidence=record.confidence,
                observed_at=record.observed_at,
                fresh_until=record.fresh_until,
            )
            for record in relationships
        ]
        results = derive_relationship_paths(
            edges,
            source_ref=request.source_ref,
            destination_ref=request.destination_ref,
            max_depth=request.max_depth,
            max_paths=request.max_paths,
        )
        assessments: list[AttackPathAssessmentModel] = []
        for result in results:
            assessment = AttackPathAssessmentModel(
                tenant_id=str(tenant_id),
                source_ref=request.source_ref,
                destination_ref=request.destination_ref,
                outcome=result.outcome,
                confidence=result.confidence,
                nodes=list(result.node_ids),
                edges=[_edge_snapshot(edge) for edge in result.edges],
                evidence_references=list(result.evidence_references),
                limitations=list(result.limitations),
                requested_by=actor_subject,
            )
            session.add(assessment)
            assessments.append(assessment)
        session.flush()
        self.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action="attack_path.evaluated",
            resource_type="asset_relationship_graph",
            resource_id=f"{request.source_ref}->{request.destination_ref}",
            outcome="allowed",
            policy_decision="graph.traversal.evidence_only.v1",
            correlation_id=correlation_id,
            metadata={
                "result_count": len(assessments),
                "outcomes": [assessment.outcome for assessment in assessments],
                "max_depth": request.max_depth,
            },
        )
        for index, assessment in enumerate(assessments):
            self.outbox.append(
                session,
                tenant_id=tenant_id,
                event_type="attack_path.evaluated",
                aggregate_type="attack_path_assessment",
                aggregate_id=UUID(assessment.id),
                idempotency_key=f"attack_path.evaluated:{correlation_id}:{index}",
                correlation_id=correlation_id,
                payload={"assessment_id": assessment.id, "outcome": assessment.outcome},
            )
        return assessments

    def run_correlation(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        actor_subject: str,
        correlation_id: str,
    ) -> list[CorrelationGroupModel]:
        findings = list(
            session.scalars(select(FindingModel).where(FindingModel.tenant_id == str(tenant_id)))
        )
        proposals = propose_correlation_groups(
            [
                CorrelatableFinding(
                    finding_id=record.id,
                    source_tool=record.source_tool,
                    facts={**record.facts, "finding_category": record.finding_category},
                )
                for record in findings
            ]
        )
        records_by_id = {record.id: record for record in findings}
        proposal_fingerprints = {proposal.fingerprint for proposal in proposals}
        previous_active_groups = list(
            session.scalars(
                select(CorrelationGroupModel).where(
                    CorrelationGroupModel.tenant_id == str(tenant_id),
                    CorrelationGroupModel.status == "active",
                )
            )
        )
        # Correlation facts are mutable after re-ingestion. A group that no longer
        # qualifies must not remain displayed as the current relationship.
        for stale_group in previous_active_groups:
            if stale_group.fingerprint in proposal_fingerprints:
                continue
            stale_group.status = "stale"
            for finding in findings:
                if finding.correlation_group_id == stale_group.id:
                    finding.correlation_group_id = None
            self.audit.append(
                session,
                tenant_id=tenant_id,
                actor_subject=actor_subject,
                action="correlation_group.stale",
                resource_type="correlation_group",
                resource_id=stale_group.id,
                outcome="allowed",
                policy_decision="correlation.reconciliation.v1",
                correlation_id=correlation_id,
                metadata={
                    "reason": "current findings no longer meet correlation evidence threshold"
                },
            )
            self.outbox.append(
                session,
                tenant_id=tenant_id,
                event_type="correlation_group.stale",
                aggregate_type="correlation_group",
                aggregate_id=UUID(stale_group.id),
                idempotency_key=f"correlation_group.stale:{stale_group.id}:{correlation_id}",
                correlation_id=correlation_id,
                payload={"group_id": stale_group.id},
            )
        groups: list[CorrelationGroupModel] = []
        for proposal in proposals:
            group = session.scalar(
                select(CorrelationGroupModel).where(
                    CorrelationGroupModel.tenant_id == str(tenant_id),
                    CorrelationGroupModel.fingerprint == proposal.fingerprint,
                )
            )
            if group is None:
                group = CorrelationGroupModel(
                    tenant_id=str(tenant_id),
                    fingerprint=proposal.fingerprint,
                    canonical_finding_id=proposal.canonical_finding_id,
                    confidence=proposal.confidence,
                    reasons=list(proposal.reasons),
                )
                session.add(group)
                session.flush()
                action = "correlation_group.created"
            else:
                group.canonical_finding_id = proposal.canonical_finding_id
                group.confidence = proposal.confidence
                group.reasons = list(proposal.reasons)
                group.status = "active"
                action = "correlation_group.updated"
            for finding_id in proposal.member_finding_ids:
                member = session.scalar(
                    select(CorrelationMembershipModel).where(
                        CorrelationMembershipModel.correlation_group_id == group.id,
                        CorrelationMembershipModel.finding_id == finding_id,
                    )
                )
                relationship = (
                    "canonical" if finding_id == proposal.canonical_finding_id else "related"
                )
                if member is None:
                    session.add(
                        CorrelationMembershipModel(
                            tenant_id=str(tenant_id),
                            correlation_group_id=group.id,
                            finding_id=finding_id,
                            relationship=relationship,
                            confidence=proposal.confidence,
                            reasons=list(proposal.reasons),
                        )
                    )
                else:
                    member.relationship = relationship
                    member.confidence = proposal.confidence
                    member.reasons = list(proposal.reasons)
                records_by_id[finding_id].correlation_group_id = group.id
            session.flush()
            self.audit.append(
                session,
                tenant_id=tenant_id,
                actor_subject=actor_subject,
                action=action,
                resource_type="correlation_group",
                resource_id=group.id,
                outcome="allowed",
                policy_decision="correlation.evidence_threshold.v1",
                correlation_id=correlation_id,
                metadata={
                    "member_count": len(proposal.member_finding_ids),
                    "confidence": proposal.confidence,
                    "reasons": list(proposal.reasons),
                },
            )
            self.outbox.append(
                session,
                tenant_id=tenant_id,
                event_type=action,
                aggregate_type="correlation_group",
                aggregate_id=UUID(group.id),
                idempotency_key=f"{action}:{group.id}:{correlation_id}",
                correlation_id=correlation_id,
                payload={"group_id": group.id, "member_count": len(proposal.member_finding_ids)},
            )
            groups.append(group)
        return groups

    def get_correlation_group(
        self, session: Session, *, tenant_id: UUID, group_id: UUID
    ) -> CorrelationGroupModel:
        group = session.scalar(
            select(CorrelationGroupModel).where(
                CorrelationGroupModel.id == str(group_id),
                CorrelationGroupModel.tenant_id == str(tenant_id),
            )
        )
        if group is None:
            raise ResourceNotFound("correlation group does not exist")
        return group

    def list_group_members(
        self, session: Session, *, tenant_id: UUID, group_id: str
    ) -> list[CorrelationMembershipModel]:
        return list(
            session.scalars(
                select(CorrelationMembershipModel)
                .where(
                    CorrelationMembershipModel.tenant_id == str(tenant_id),
                    CorrelationMembershipModel.correlation_group_id == group_id,
                )
                .order_by(
                    CorrelationMembershipModel.relationship, CorrelationMembershipModel.finding_id
                )
            )
        )

    def create_policy(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        document: PolicyDocument,
        actor_subject: str,
        correlation_id: str,
    ) -> PolicyDefinitionModel:
        self._require_tenant(session, tenant_id)
        existing = session.scalar(
            select(PolicyDefinitionModel).where(
                PolicyDefinitionModel.tenant_id == str(tenant_id),
                PolicyDefinitionModel.policy_key == document.key,
                PolicyDefinitionModel.version == document.version,
            )
        )
        if existing is not None:
            if existing.document == document.model_dump(mode="json"):
                return existing
            raise ConflictError("policy key and version already exist with different content")
        record = PolicyDefinitionModel(
            tenant_id=str(tenant_id),
            policy_key=document.key,
            version=document.version,
            name=document.name,
            description=document.description,
            enabled=document.enabled,
            document=document.model_dump(mode="json"),
            created_by=actor_subject,
        )
        session.add(record)
        session.flush()
        self.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action="policy.created",
            resource_type="policy",
            resource_id=record.id,
            outcome="allowed",
            policy_decision="policy.configure.v1",
            correlation_id=correlation_id,
            metadata={
                "policy_key": document.key,
                "version": document.version,
                "enabled": document.enabled,
            },
        )
        self.outbox.append(
            session,
            tenant_id=tenant_id,
            event_type="policy.created",
            aggregate_type="policy",
            aggregate_id=UUID(record.id),
            idempotency_key=f"policy.created:{record.id}",
            correlation_id=correlation_id,
            payload={"policy_key": document.key, "version": document.version},
        )
        return record

    def get_policy(
        self, session: Session, *, tenant_id: UUID, policy_key: str
    ) -> PolicyDefinitionModel:
        record = session.scalar(
            select(PolicyDefinitionModel)
            .where(
                PolicyDefinitionModel.tenant_id == str(tenant_id),
                PolicyDefinitionModel.policy_key == policy_key,
                PolicyDefinitionModel.enabled.is_(True),
            )
            .order_by(PolicyDefinitionModel.created_at.desc(), PolicyDefinitionModel.id.desc())
            .limit(1)
        )
        if record is None:
            raise ResourceNotFound("enabled policy does not exist")
        return record

    def evaluate_policy_for_finding(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        finding: FindingModel,
        policy_key: str,
        action: str,
        principal: RequestPrincipal,
    ) -> tuple[PolicyDefinitionModel, Any, Any]:
        policy_record = self.get_policy(session, tenant_id=tenant_id, policy_key=policy_key)
        document = PolicyDocument.model_validate(policy_record.document)
        facts = finding.facts
        approved_exception = session.scalar(
            select(PolicyExceptionModel.id).where(
                PolicyExceptionModel.tenant_id == str(tenant_id),
                PolicyExceptionModel.finding_id == finding.id,
                PolicyExceptionModel.policy_key == policy_key,
                PolicyExceptionModel.status == ExceptionStatus.APPROVED.value,
                PolicyExceptionModel.expires_at > datetime.now(UTC),
            )
        )
        context = PolicyInput(
            action=action,
            severity=Severity(finding.severity_normalized),
            production_exposed=facts.get("internet_exposed")
            if isinstance(facts.get("internet_exposed"), bool)
            else None,
            asset_criticality=facts.get("asset_criticality")
            if isinstance(facts.get("asset_criticality"), str)
            else None,
            risk_score=finding.risk_score,
            tags=frozenset(str(tag) for tag in facts.get("tags", []) if isinstance(tag, str)),
            has_human_approval=approved_exception is not None,
        )
        # Evaluation is advisory unless a later route executes the same action.
        decision = self.policy.evaluate_document(principal, context, document)
        sla = self.policy.evaluate_sla(
            document,
            severity=Severity(finding.severity_normalized),
            first_seen=finding.first_seen,
        )
        return policy_record, decision, sla

    def create_exception(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        request: PolicyExceptionCreateRequest,
        actor_subject: str,
        correlation_id: str,
    ) -> PolicyExceptionModel:
        finding = self.get_finding(session, tenant_id=tenant_id, finding_id=request.finding_id)
        expiry = _as_utc(request.expires_at)
        now = datetime.now(UTC)
        if expiry <= now:
            raise GovernanceValidationError("exception expiry must be in the future")
        if expiry > now + timedelta(days=366):
            raise GovernanceValidationError("exception expiry may not exceed 366 days")
        policy_record = self.get_policy(session, tenant_id=tenant_id, policy_key=request.policy_key)
        existing = session.scalar(
            select(PolicyExceptionModel).where(
                PolicyExceptionModel.tenant_id == str(tenant_id),
                PolicyExceptionModel.idempotency_key == request.idempotency_key,
            )
        )
        if existing is not None:
            if (
                existing.finding_id == str(request.finding_id)
                and existing.policy_key == request.policy_key
                and existing.requested_by == actor_subject
                and existing.justification == request.justification
                and existing.evidence_references == request.evidence_references
                and _as_utc(existing.expires_at) == expiry
            ):
                return existing
            raise ConflictError(
                "idempotency key was already used for a different exception request"
            )
        record = PolicyExceptionModel(
            tenant_id=str(tenant_id),
            finding_id=finding.id,
            policy_definition_id=policy_record.id,
            policy_key=request.policy_key,
            idempotency_key=request.idempotency_key,
            justification=request.justification,
            evidence_references=request.evidence_references,
            requested_by=actor_subject,
            expires_at=expiry,
        )
        session.add(record)
        session.flush()
        self.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action="exception.requested",
            resource_type="policy_exception",
            resource_id=record.id,
            outcome="allowed",
            policy_decision="exception.request.allowed.v1",
            correlation_id=correlation_id,
            metadata={
                "finding_id": finding.id,
                "policy_key": request.policy_key,
                "expires_at": expiry.isoformat(),
            },
        )
        self.outbox.append(
            session,
            tenant_id=tenant_id,
            event_type="exception.requested",
            aggregate_type="policy_exception",
            aggregate_id=UUID(record.id),
            idempotency_key=f"exception.requested:{record.id}",
            correlation_id=correlation_id,
            payload={"exception_id": record.id, "finding_id": finding.id},
        )
        return record

    def get_exception(
        self, session: Session, *, tenant_id: UUID, exception_id: UUID
    ) -> PolicyExceptionModel:
        record = session.scalar(
            select(PolicyExceptionModel).where(
                PolicyExceptionModel.id == str(exception_id),
                PolicyExceptionModel.tenant_id == str(tenant_id),
            )
        )
        if record is None:
            raise ResourceNotFound("policy exception does not exist")
        return record

    def decide_exception(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        record: PolicyExceptionModel,
        decision: ExceptionStatus,
        reason: str,
        actor_subject: str,
        correlation_id: str,
    ) -> PolicyExceptionModel:
        now = datetime.now(UTC)
        if _as_utc(record.expires_at) <= now:
            raise ConflictError("policy exception has expired")
        if record.requested_by == actor_subject:
            raise GovernanceValidationError("the requester cannot decide their own exception")
        if decision in {ExceptionStatus.APPROVED, ExceptionStatus.REJECTED}:
            if record.status != ExceptionStatus.REQUESTED.value:
                raise ConflictError("only a requested exception can be approved or rejected")
        elif decision == ExceptionStatus.REVOKED:
            if record.status != ExceptionStatus.APPROVED.value:
                raise ConflictError("only an approved exception can be revoked")
        else:
            raise GovernanceValidationError("unsupported exception decision")
        record.status = decision.value
        record.decided_by = actor_subject
        record.decided_at = now
        record.decision_reason = reason
        self.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action=f"exception.{decision.value}",
            resource_type="policy_exception",
            resource_id=record.id,
            outcome="allowed",
            policy_decision=f"exception.{decision.value}.allowed.v1",
            correlation_id=correlation_id,
            metadata={"finding_id": record.finding_id, "policy_key": record.policy_key},
        )
        self.outbox.append(
            session,
            tenant_id=tenant_id,
            event_type=f"exception.{decision.value}",
            aggregate_type="policy_exception",
            aggregate_id=UUID(record.id),
            idempotency_key=f"exception.{decision.value}:{record.id}",
            correlation_id=correlation_id,
            payload={"exception_id": record.id, "status": record.status},
        )
        return record

    def list_exceptions(
        self, session: Session, *, tenant_id: UUID, limit: int = 250
    ) -> list[PolicyExceptionModel]:
        return list(
            session.scalars(
                select(PolicyExceptionModel)
                .where(PolicyExceptionModel.tenant_id == str(tenant_id))
                .order_by(PolicyExceptionModel.requested_at.desc(), PolicyExceptionModel.id.desc())
                .limit(limit)
            )
        )

    def expire_due_exceptions(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        correlation_id: str,
    ) -> int:
        now = datetime.now(UTC)
        records = list(
            session.scalars(
                select(PolicyExceptionModel).where(
                    PolicyExceptionModel.tenant_id == str(tenant_id),
                    PolicyExceptionModel.status.in_(
                        [ExceptionStatus.REQUESTED.value, ExceptionStatus.APPROVED.value]
                    ),
                    PolicyExceptionModel.expires_at <= now,
                )
            )
        )
        for record in records:
            record.status = ExceptionStatus.EXPIRED.value
            record.decided_by = "system:exception-expiry"
            record.decided_at = now
            record.decision_reason = "The configured exception expiry time elapsed."
            self.audit.append(
                session,
                tenant_id=tenant_id,
                actor_subject="system:exception-expiry",
                action="exception.expired",
                resource_type="policy_exception",
                resource_id=record.id,
                outcome="allowed",
                policy_decision="exception.expiry.v1",
                correlation_id=correlation_id,
                metadata={"finding_id": record.finding_id, "policy_key": record.policy_key},
            )
        return len(records)
