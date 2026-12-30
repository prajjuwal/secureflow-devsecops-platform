"""Persistence orchestration for bounded agent runs and remediation proposals.

The agent SDK validates pure contracts. This service supplies tenant-scoped
persistence, idempotency, audit, and outbox behavior without adding a code
executor, repository client, or live LLM provider.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

from devsecops_agents import (
    ApprovalRecord,
    DataClassification,
    LLMGateway,
    LLMGatewayError,
    LLMProviderUnavailable,
    LLMTask,
    MalformedLLMOutput,
    PatchChange,
    ProposalState,
    RemediationGuardrailError,
    RemediationProposal,
    RemediationProposalService,
    UnsafeLLMContext,
    ValidationCheck,
    ValidationPlan,
    ValidationResult,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from devsecops_api.agent_schemas import (
    RemediationProposalCreateRequest,
    ValidationResultRequest,
)
from devsecops_api.models import AgentRunModel, FindingModel, RemediationProposalModel
from devsecops_api.services import ConflictError, FoundationService, ResourceNotFound


class AgentWorkflowError(ValueError):
    """A requested proposal transition violates a bounded workflow invariant."""


class AgentWorkflowService:
    """Tenant-aware persistence façade for proposal-only remediation flows."""

    def __init__(self, foundation: FoundationService | None = None) -> None:
        self.foundation = foundation or FoundationService()
        self.proposals = RemediationProposalService()

    @staticmethod
    def get_finding(session: Session, *, tenant_id: UUID, finding_id: UUID) -> FindingModel:
        finding = session.scalar(
            select(FindingModel).where(
                FindingModel.id == str(finding_id), FindingModel.tenant_id == str(tenant_id)
            )
        )
        if finding is None:
            raise ResourceNotFound("finding not found")
        return finding

    def create_proposal(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        finding_id: UUID,
        request: RemediationProposalCreateRequest,
        actor_subject: str,
        correlation_id: str,
    ) -> RemediationProposalModel:
        self.get_finding(session, tenant_id=tenant_id, finding_id=finding_id)
        fingerprint = self._fingerprint(request)
        existing = session.scalar(
            select(RemediationProposalModel).where(
                RemediationProposalModel.tenant_id == str(tenant_id),
                RemediationProposalModel.idempotency_key == request.idempotency_key,
            )
        )
        if existing is not None:
            if existing.request_fingerprint != fingerprint or existing.finding_id != str(
                finding_id
            ):
                raise ConflictError("idempotency key was already used for a different proposal")
            return existing
        try:
            proposal = self.proposals.create_draft(
                tenant_id=tenant_id,
                finding_id=finding_id,
                author_subject=actor_subject,
                title=request.title,
                rationale=request.rationale,
                evidence_references=tuple(request.evidence_references),
                changes=tuple(
                    PatchChange(
                        path=change.path,
                        unified_diff=change.unified_diff,
                        rationale=change.rationale,
                    )
                    for change in request.changes
                ),
                validation_plan=ValidationPlan(
                    repository_snapshot_reference=request.validation_plan.repository_snapshot_reference,
                    checks=frozenset(request.validation_plan.checks),
                    sandbox_image_digest=request.validation_plan.sandbox_image_digest,
                ),
                expires_after=timedelta(hours=request.expires_after_hours),
            )
        except RemediationGuardrailError as exc:
            raise AgentWorkflowError(str(exc)) from exc
        record = self._new_proposal_record(
            proposal=proposal,
            idempotency_key=request.idempotency_key,
            request_fingerprint=fingerprint,
        )
        session.add(record)
        session.flush()
        self._audit_proposal(
            session,
            tenant_id=tenant_id,
            record=record,
            actor_subject=actor_subject,
            action="remediation_proposal.drafted",
            policy_decision="remediation.proposal.create.v1",
            correlation_id=correlation_id,
        )
        return record

    def submit_proposal(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        proposal_id: UUID,
        actor_subject: str,
        correlation_id: str,
    ) -> RemediationProposalModel:
        record = self.get_proposal(session, tenant_id=tenant_id, proposal_id=proposal_id)
        try:
            proposal = self.proposals.submit(
                self._proposal_from_record(record), actor_subject=actor_subject
            )
        except RemediationGuardrailError as exc:
            raise AgentWorkflowError(str(exc)) from exc
        self._apply_proposal(record, proposal)
        self._audit_proposal(
            session,
            tenant_id=tenant_id,
            record=record,
            actor_subject=actor_subject,
            action="remediation_proposal.submitted",
            policy_decision="remediation.proposal.submit.v1",
            correlation_id=correlation_id,
        )
        return record

    def decide_proposal(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        proposal_id: UUID,
        reviewer_subject: str,
        reviewer_roles: frozenset[str],
        approved: bool,
        reason: str,
        correlation_id: str,
    ) -> RemediationProposalModel:
        record = self.get_proposal(session, tenant_id=tenant_id, proposal_id=proposal_id)
        try:
            proposal = self.proposals.decide(
                self._proposal_from_record(record),
                reviewer_subject=reviewer_subject,
                reviewer_roles=reviewer_roles,
                approved=approved,
                reason=reason,
            )
        except RemediationGuardrailError as exc:
            raise AgentWorkflowError(str(exc)) from exc
        self._apply_proposal(record, proposal)
        self._audit_proposal(
            session,
            tenant_id=tenant_id,
            record=record,
            actor_subject=reviewer_subject,
            action="remediation_proposal.approved" if approved else "remediation_proposal.rejected",
            policy_decision="remediation.proposal.review.v1",
            correlation_id=correlation_id,
        )
        return record

    def record_validation(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        proposal_id: UUID,
        request: ValidationResultRequest,
        actor_subject: str,
        correlation_id: str,
    ) -> RemediationProposalModel:
        record = self.get_proposal(session, tenant_id=tenant_id, proposal_id=proposal_id)
        proposal = self._proposal_from_record(record)
        try:
            updated = self.proposals.record_validation(
                proposal,
                validation=ValidationResult(
                    plan=proposal.validation_plan,
                    passed=request.passed,
                    summary=request.summary,
                    artifact_references=tuple(request.artifact_references),
                    completed_at=self._utc(request.completed_at),
                ),
            )
        except RemediationGuardrailError as exc:
            raise AgentWorkflowError(str(exc)) from exc
        self._apply_proposal(record, updated)
        self._audit_proposal(
            session,
            tenant_id=tenant_id,
            record=record,
            actor_subject=actor_subject,
            action="remediation_proposal.validation_recorded",
            policy_decision="remediation.validation.record.v1",
            correlation_id=correlation_id,
        )
        return record

    def get_proposal(
        self, session: Session, *, tenant_id: UUID, proposal_id: UUID
    ) -> RemediationProposalModel:
        record = session.scalar(
            select(RemediationProposalModel).where(
                RemediationProposalModel.id == str(proposal_id),
                RemediationProposalModel.tenant_id == str(tenant_id),
            )
        )
        if record is None:
            raise ResourceNotFound("remediation proposal not found")
        return record

    def list_proposals(
        self, session: Session, *, tenant_id: UUID, finding_id: UUID | None = None
    ) -> list[RemediationProposalModel]:
        statement = select(RemediationProposalModel).where(
            RemediationProposalModel.tenant_id == str(tenant_id)
        )
        if finding_id is not None:
            statement = statement.where(RemediationProposalModel.finding_id == str(finding_id))
        return list(
            session.scalars(
                statement.order_by(
                    RemediationProposalModel.created_at.desc(), RemediationProposalModel.id.desc()
                )
            )
        )

    def expire_due_proposals(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        correlation_id: str,
        now: datetime | None = None,
    ) -> int:
        current = self._utc(now or datetime.now(UTC))
        records = list(
            session.scalars(
                select(RemediationProposalModel).where(
                    RemediationProposalModel.tenant_id == str(tenant_id),
                    RemediationProposalModel.state.in_(
                        [
                            ProposalState.DRAFT.value,
                            ProposalState.PENDING_APPROVAL.value,
                            ProposalState.APPROVED.value,
                        ]
                    ),
                    RemediationProposalModel.expires_at <= current,
                )
            )
        )
        expired = 0
        for record in records:
            try:
                proposal = self.proposals.expire(self._proposal_from_record(record), now=current)
            except RemediationGuardrailError:
                continue
            self._apply_proposal(record, proposal)
            self._audit_proposal(
                session,
                tenant_id=tenant_id,
                record=record,
                actor_subject="system:proposal-expiry",
                action="remediation_proposal.expired",
                policy_decision="remediation.proposal.expiry.v1",
                correlation_id=correlation_id,
            )
            expired += 1
        return expired

    def run_recommendation_agent(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        finding: FindingModel,
        actor_subject: str,
        correlation_id: str,
    ) -> AgentRunModel:
        references = self._finding_evidence_references(finding)
        run = AgentRunModel(
            tenant_id=str(tenant_id),
            finding_id=finding.id,
            agent_name="remediation_advisor",
            agent_version="agent.remediation.v1",
            status="failed",
            initiated_by=actor_subject,
            correlation_id=correlation_id,
            policy_decision="agent.llm.default_deny.v1",
            evidence_references=references,
            output={},
            warnings=[],
            completed_at=datetime.now(UTC),
        )
        context: dict[str, object] = {
            "title": finding.title,
            "description": finding.description,
            "finding_type": finding.finding_type,
            "finding_category": finding.finding_category,
            "risk_score": finding.risk_score,
            "risk_priority": finding.risk_priority,
            "risk_details": finding.risk_details,
        }
        gateway = LLMGateway()
        try:
            llm_request = gateway.prepare_request(
                tenant_id=tenant_id,
                task=LLMTask.RECOMMEND_REMEDIATION,
                source="authorized-finding-summary",
                classification=self._llm_classification_for_finding(finding),
                context=context,
                evidence_references=tuple(references),
            )
            recommendation = gateway.invoke(llm_request)
        except UnsafeLLMContext:
            run.status = "blocked"
            run.policy_decision = "agent.llm.context_rejected.v1"
            run.warnings = ["context_rejected"]
        except LLMProviderUnavailable:
            run.status = "unavailable"
            run.policy_decision = "agent.llm.provider_unavailable.v1"
            run.warnings = ["provider_unavailable"]
        except (MalformedLLMOutput, LLMGatewayError):
            run.status = "failed"
            run.policy_decision = "agent.llm.output_rejected.v1"
            run.warnings = ["structured_output_rejected"]
        else:
            run.status = "completed"
            run.policy_decision = "agent.llm.recommendation.validated.v1"
            run.output = {
                "schema_version": recommendation.schema_version,
                "summary": recommendation.summary,
                "rationale": recommendation.rationale,
                "steps": list(recommendation.steps),
                "evidence_references": list(recommendation.evidence_references),
                "confidence": recommendation.confidence,
                "requires_human_approval": True,
            }
        session.add(run)
        session.flush()
        self.foundation.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action="agent.run",
            resource_type="agent_run",
            resource_id=run.id,
            outcome="allowed" if run.status != "failed" else "denied",
            policy_decision=run.policy_decision,
            correlation_id=correlation_id,
            metadata={"agent_name": run.agent_name, "status": run.status},
        )
        self.foundation.outbox.append(
            session,
            tenant_id=tenant_id,
            event_type="agent.run.recorded",
            aggregate_type="agent_run",
            aggregate_id=UUID(run.id),
            idempotency_key=f"agent.run:{run.id}",
            correlation_id=correlation_id,
            payload={"agent_run_id": run.id, "finding_id": finding.id, "status": run.status},
        )
        return run

    @staticmethod
    def _fingerprint(request: RemediationProposalCreateRequest) -> str:
        payload = request.model_dump(mode="json", exclude={"idempotency_key"})
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    @staticmethod
    def _utc(value: datetime) -> datetime:
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    @staticmethod
    def _finding_evidence_references(finding: FindingModel) -> list[str]:
        references: list[str] = []
        evidence = finding.facts.get("evidence", [])
        if isinstance(evidence, list):
            for item in evidence:
                if isinstance(item, dict) and isinstance(item.get("reference"), str):
                    reference = item["reference"].strip()
                    if reference and reference not in references:
                        references.append(reference)
        # Synthetic/local records without a source reference cannot cross the LLM boundary.
        return references[:50]

    @staticmethod
    def _llm_classification_for_finding(finding: FindingModel) -> DataClassification:
        """Derive—not accept—a conservative classification for LLM-bound context.

        Finding descriptions and risk context are not independently classified in
        the current canonical record.  Treat them as restricted unless the
        persisted top-level evidence makes a lower *minimum* classification
        explicit.  A caller must never be able to relabel this material through
        an API request in order to bypass the gateway's default-deny policy.
        """

        declared: DataClassification | None = None
        ranking = {
            DataClassification.PUBLIC: 0,
            DataClassification.INTERNAL: 1,
            DataClassification.CONFIDENTIAL: 2,
            DataClassification.RESTRICTED: 3,
        }
        evidence = finding.facts.get("evidence", [])
        if not isinstance(evidence, list):
            return DataClassification.RESTRICTED
        for item in evidence:
            if not isinstance(item, dict):
                continue
            value = item.get("classification")
            try:
                candidate = DataClassification(str(value))
            except ValueError:
                continue
            if declared is None or ranking[candidate] > ranking[declared]:
                declared = candidate
        return declared or DataClassification.RESTRICTED

    @staticmethod
    def _new_proposal_record(
        *, proposal: RemediationProposal, idempotency_key: str, request_fingerprint: str
    ) -> RemediationProposalModel:
        return RemediationProposalModel(
            id=str(proposal.id),
            tenant_id=str(proposal.tenant_id),
            finding_id=str(proposal.finding_id),
            idempotency_key=idempotency_key,
            request_fingerprint=request_fingerprint,
            author_subject=proposal.author_subject,
            title=proposal.title,
            rationale=proposal.rationale,
            evidence_references=list(proposal.evidence_references),
            changes=[
                {
                    "path": change.path,
                    "unified_diff": change.unified_diff,
                    "rationale": change.rationale,
                }
                for change in proposal.changes
            ],
            validation_plan={
                "repository_snapshot_reference": (
                    proposal.validation_plan.repository_snapshot_reference
                ),
                "checks": sorted(check.value for check in proposal.validation_plan.checks),
                "sandbox_image_digest": proposal.validation_plan.sandbox_image_digest,
            },
            state=proposal.state.value,
            approval=None,
            validation_result=None,
            created_at=proposal.created_at,
            expires_at=proposal.expires_at,
        )

    @staticmethod
    def _proposal_from_record(record: RemediationProposalModel) -> RemediationProposal:
        try:
            plan = ValidationPlan(
                repository_snapshot_reference=str(
                    record.validation_plan["repository_snapshot_reference"]
                ),
                checks=frozenset(
                    ValidationCheck(value) for value in record.validation_plan["checks"]
                ),
                sandbox_image_digest=str(record.validation_plan["sandbox_image_digest"]),
            )
            approval = None
            if record.approval is not None:
                approval = ApprovalRecord(
                    reviewer_subject=str(record.approval["reviewer_subject"]),
                    reviewer_roles=frozenset(
                        str(item) for item in record.approval["reviewer_roles"]
                    ),
                    decision=ProposalState(str(record.approval["decision"])),
                    reason=str(record.approval["reason"]),
                    decided_at=AgentWorkflowService._utc(
                        datetime.fromisoformat(str(record.approval["decided_at"]))
                    ),
                )
            validation = None
            if record.validation_result is not None:
                validation = ValidationResult(
                    plan=plan,
                    passed=bool(record.validation_result["passed"]),
                    summary=str(record.validation_result["summary"]),
                    artifact_references=tuple(
                        str(value) for value in record.validation_result["artifact_references"]
                    ),
                    completed_at=AgentWorkflowService._utc(
                        datetime.fromisoformat(str(record.validation_result["completed_at"]))
                    ),
                )
            return RemediationProposal(
                id=UUID(record.id),
                tenant_id=UUID(record.tenant_id),
                finding_id=UUID(record.finding_id),
                author_subject=record.author_subject,
                title=record.title,
                rationale=record.rationale,
                evidence_references=tuple(record.evidence_references),
                changes=tuple(
                    PatchChange(
                        path=str(change["path"]),
                        unified_diff=str(change["unified_diff"]),
                        rationale=str(change["rationale"]),
                    )
                    for change in record.changes
                ),
                validation_plan=plan,
                state=ProposalState(record.state),
                created_at=AgentWorkflowService._utc(record.created_at),
                expires_at=AgentWorkflowService._utc(record.expires_at),
                approval=approval,
                validation=validation,
            )
        except (KeyError, TypeError, ValueError, RemediationGuardrailError) as exc:
            raise AgentWorkflowError("stored remediation proposal is invalid") from exc

    @staticmethod
    def _apply_proposal(record: RemediationProposalModel, proposal: RemediationProposal) -> None:
        record.state = proposal.state.value
        record.approval = (
            {
                "reviewer_subject": proposal.approval.reviewer_subject,
                "reviewer_roles": sorted(proposal.approval.reviewer_roles),
                "decision": proposal.approval.decision.value,
                "reason": proposal.approval.reason,
                "decided_at": proposal.approval.decided_at.isoformat(),
            }
            if proposal.approval
            else None
        )
        record.validation_result = (
            {
                "passed": proposal.validation.passed,
                "summary": proposal.validation.summary,
                "artifact_references": list(proposal.validation.artifact_references),
                "completed_at": proposal.validation.completed_at.isoformat(),
            }
            if proposal.validation
            else None
        )

    def _audit_proposal(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        record: RemediationProposalModel,
        actor_subject: str,
        action: str,
        policy_decision: str,
        correlation_id: str,
    ) -> None:
        self.foundation.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action=action,
            resource_type="remediation_proposal",
            resource_id=record.id,
            outcome="allowed",
            policy_decision=policy_decision,
            correlation_id=correlation_id,
            metadata={"finding_id": record.finding_id, "state": record.state},
        )
        self.foundation.outbox.append(
            session,
            tenant_id=tenant_id,
            event_type=action,
            aggregate_type="remediation_proposal",
            aggregate_id=UUID(record.id),
            idempotency_key=f"{action}:{record.id}:{record.state}",
            correlation_id=correlation_id,
            payload={
                "proposal_id": record.id,
                "finding_id": record.finding_id,
                "state": record.state,
            },
        )
