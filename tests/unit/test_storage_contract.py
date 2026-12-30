"""Persistence-model tests for tenant-safe source finding identity."""

from __future__ import annotations

from uuid import uuid4

from sqlalchemy import UniqueConstraint

from devsecops_api.database import Database
from devsecops_api.models import EvidenceBlobModel, FindingModel, IngestionReceiptModel, TenantModel
from devsecops_api.services import AuditService


def test_finding_identity_constraint_uses_the_external_source_record_identifier() -> None:
    constraint = next(
        item
        for item in FindingModel.__table__.constraints
        if isinstance(item, UniqueConstraint) and item.name == "uq_finding_source_identity"
    )

    assert tuple(column.name for column in constraint.columns) == (
        "tenant_id",
        "source_tool",
        "source_record_id",
    )


def test_evidence_storage_key_constraint_includes_tenant_scope() -> None:
    constraint = next(
        item
        for item in EvidenceBlobModel.__table__.constraints
        if isinstance(item, UniqueConstraint) and item.name == "uq_evidence_tenant_storage_key"
    )

    assert tuple(column.name for column in constraint.columns) == ("tenant_id", "storage_key")


def test_ingestion_receipt_idempotency_constraint_is_tenant_scoped() -> None:
    constraint = next(
        item
        for item in IngestionReceiptModel.__table__.constraints
        if isinstance(item, UniqueConstraint) and item.name == "uq_ingestion_receipt_idempotency"
    )

    assert tuple(column.name for column in constraint.columns) == ("tenant_id", "idempotency_key")


def test_audit_hash_chain_verifies_after_a_sqlite_reload() -> None:
    database = Database("sqlite://")
    database.create_schema()
    audit = AuditService()
    tenant_id = uuid4()

    with database.session() as session:
        session.add(TenantModel(id=str(tenant_id), name="Audit test tenant"))
        session.flush()
        audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject="test-subject",
            action="finding.ingested",
            resource_type="finding",
            resource_id=str(uuid4()),
            outcome="allowed",
            policy_decision="test.policy.v1",
            correlation_id=str(uuid4()),
            metadata={"source_tool": "mock"},
        )
        audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject="test-subject",
            action="finding.transitioned",
            resource_type="finding",
            resource_id=str(uuid4()),
            outcome="allowed",
            policy_decision="test.policy.v1",
            correlation_id=str(uuid4()),
            metadata={"status": "triaged"},
        )

    with database.session() as session:
        assert audit.verify_tenant_chain(session, tenant_id)

    database.dispose()
