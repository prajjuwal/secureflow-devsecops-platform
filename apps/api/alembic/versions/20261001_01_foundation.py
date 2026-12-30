"""Phase 1 tenant-scoped governance foundation.

Revision ID: 20261001_01
Revises:
Create Date: 2026-10-01
"""

from alembic import op
import sqlalchemy as sa

revision = "20261001_01"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tenants",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(256), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "applications",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("business_unit", sa.String(256)),
        sa.Column("owner_subject", sa.String(256)),
        sa.Column("criticality", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "name", name="uq_application_tenant_name"),
    )
    op.create_table(
        "repositories",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("application_id", sa.String(36), sa.ForeignKey("applications.id", ondelete="SET NULL")),
        sa.Column("url", sa.String(2048), nullable=False),
        sa.Column("default_branch", sa.String(512)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "url", name="uq_repository_tenant_url"),
    )
    op.create_table(
        "evidence_blobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("storage_key", sa.String(512), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("encryption_key_version", sa.String(128), nullable=False),
        sa.Column("classification", sa.String(32), nullable=False),
        sa.Column("retention_until", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "storage_key", name="uq_evidence_tenant_storage_key"),
    )
    op.create_table(
        "source_findings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("connector_id", sa.String(36)),
        sa.Column("source_tool", sa.String(100), nullable=False),
        sa.Column("source_finding_id", sa.String(256), nullable=False),
        sa.Column("source_scan_id", sa.String(256)),
        sa.Column("source_project_id", sa.String(256)),
        sa.Column("native_fingerprint", sa.String(256)),
        sa.Column("raw_evidence_id", sa.String(36), sa.ForeignKey("evidence_blobs.id", ondelete="SET NULL")),
        sa.Column("normalized_snapshot", sa.JSON(), nullable=False),
        sa.Column("idempotency_key", sa.String(256), nullable=False),
        sa.Column("first_ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "connector_id", "idempotency_key", name="uq_source_finding_idempotency"),
        sa.UniqueConstraint("tenant_id", "source_tool", "source_finding_id", name="uq_source_finding_identity"),
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_finding_id", sa.String(36), sa.ForeignKey("source_findings.id", ondelete="SET NULL")),
        sa.Column("source_tool", sa.String(100), nullable=False),
        sa.Column("source_record_id", sa.String(256), nullable=False),
        sa.Column("application_id", sa.String(36), sa.ForeignKey("applications.id", ondelete="SET NULL")),
        sa.Column("repository_id", sa.String(36), sa.ForeignKey("repositories.id", ondelete="SET NULL")),
        sa.Column("business_unit", sa.String(256)),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("finding_type", sa.String(100), nullable=False),
        sa.Column("finding_category", sa.String(100), nullable=False),
        sa.Column("severity_original", sa.String(100), nullable=False),
        sa.Column("severity_normalized", sa.String(32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("status", sa.String(64), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("risk_priority", sa.String(32), nullable=False),
        sa.Column("risk_details", sa.JSON(), nullable=False),
        sa.Column("facts", sa.JSON(), nullable=False),
        sa.Column("correlation_group_id", sa.String(36)),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "source_tool", "source_record_id", name="uq_finding_source_identity"),
        sa.CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="ck_finding_risk_score"),
    )
    op.create_table(
        "finding_source_links",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", sa.String(36), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_finding_id", sa.String(36), sa.ForeignKey("source_findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("relationship", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("finding_id", "source_finding_id", name="uq_finding_source_link"),
    )
    op.create_table(
        "finding_state_transitions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", sa.String(36), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_subject", sa.String(256), nullable=False),
        sa.Column("previous_status", sa.String(64), nullable=False),
        sa.Column("new_status", sa.String(64), nullable=False),
        sa.Column("reason", sa.String(2000), nullable=False),
        sa.Column("evidence_references", sa.JSON(), nullable=False),
        sa.Column("policy_decision", sa.String(256), nullable=False),
        sa.Column("correlation_id", sa.String(36), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "connector_configurations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("adapter_type", sa.String(100), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("endpoint_allowlist", sa.JSON(), nullable=False),
        sa.Column("credential_reference", sa.String(512)),
        sa.Column("proxy_reference", sa.String(512)),
        sa.Column("tls_verify", sa.Boolean(), nullable=False),
        sa.Column("non_secret_configuration", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "name", name="uq_connector_tenant_name"),
    )
    op.create_table(
        "asset_relationships",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("edge_type", sa.String(100), nullable=False),
        sa.Column("source_ref", sa.String(512), nullable=False),
        sa.Column("destination_ref", sa.String(512), nullable=False),
        sa.Column("evidence_reference", sa.String(512), nullable=False),
        sa.Column("source_tool", sa.String(100), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fresh_until", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "outbox_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_type", sa.String(128), nullable=False),
        sa.Column("event_version", sa.String(32), nullable=False),
        sa.Column("aggregate_type", sa.String(100), nullable=False),
        sa.Column("aggregate_id", sa.String(36), nullable=False),
        sa.Column("idempotency_key", sa.String(256), nullable=False),
        sa.Column("correlation_id", sa.String(36), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_outbox_idempotency"),
    )
    op.create_table(
        "audit_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_subject", sa.String(256), nullable=False),
        sa.Column("action", sa.String(128), nullable=False),
        sa.Column("resource_type", sa.String(100), nullable=False),
        sa.Column("resource_id", sa.String(512), nullable=False),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("policy_decision", sa.String(512), nullable=False),
        sa.Column("correlation_id", sa.String(36), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("previous_event_hash", sa.String(64)),
        sa.Column("event_hash", sa.String(64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
    )
    for table, columns in {
        "applications": ["tenant_id"],
        "repositories": ["tenant_id", "application_id"],
        "evidence_blobs": ["tenant_id"],
        "source_findings": ["tenant_id", "connector_id"],
        "findings": ["tenant_id", "source_finding_id", "source_tool", "application_id", "repository_id", "business_unit", "finding_type", "finding_category", "severity_normalized", "status", "risk_priority", "correlation_group_id"],
        "finding_source_links": ["tenant_id"],
        "finding_state_transitions": ["tenant_id", "finding_id"],
        "connector_configurations": ["tenant_id"],
        "asset_relationships": ["tenant_id"],
        "outbox_events": ["tenant_id"],
        "audit_events": ["tenant_id"],
    }.items():
        for column in columns:
            op.create_index(f"ix_{table}_{column}", table, [column])


def downgrade() -> None:
    for table in [
        "audit_events", "outbox_events", "asset_relationships", "connector_configurations",
        "finding_state_transitions", "finding_source_links", "findings", "source_findings",
        "evidence_blobs", "repositories", "applications", "tenants",
    ]:
        op.drop_table(table)
