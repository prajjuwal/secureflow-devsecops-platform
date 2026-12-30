"""Add Phase 3 correlation, governance, and evidence-backed graph records.

Revision ID: 20261201_03_governance_graph
Revises: 20261201_02_connectors_evidence
Create Date: 2026-12-01
"""

import sqlalchemy as sa
from alembic import op

revision = "20261201_03_governance_graph"
down_revision = "20261201_02_connectors_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "correlation_groups",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column(
            "canonical_finding_id",
            sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="SET NULL"),
        ),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "fingerprint", name="uq_correlation_group_fingerprint"),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name="ck_correlation_group_confidence"
        ),
    )
    op.create_index("ix_correlation_groups_tenant_id", "correlation_groups", ["tenant_id"])
    op.create_index(
        "ix_correlation_groups_canonical_finding_id",
        "correlation_groups",
        ["canonical_finding_id"],
    )

    op.create_table(
        "correlation_memberships",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "correlation_group_id",
            sa.String(length=36),
            sa.ForeignKey("correlation_groups.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("relationship", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "correlation_group_id", "finding_id", name="uq_correlation_membership_finding"
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name="ck_correlation_membership_confidence"
        ),
    )
    op.create_index(
        "ix_correlation_memberships_tenant_id", "correlation_memberships", ["tenant_id"]
    )
    op.create_index(
        "ix_correlation_memberships_correlation_group_id",
        "correlation_memberships",
        ["correlation_group_id"],
    )
    op.create_index(
        "ix_correlation_memberships_finding_id", "correlation_memberships", ["finding_id"]
    )

    op.create_table(
        "policy_definitions",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("policy_key", sa.String(length=128), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("description", sa.String(length=2000), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("document", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "tenant_id", "policy_key", "version", name="uq_policy_definition_version"
        ),
    )
    op.create_index("ix_policy_definitions_tenant_id", "policy_definitions", ["tenant_id"])

    op.create_table(
        "policy_exceptions",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "policy_definition_id",
            sa.String(length=36),
            sa.ForeignKey("policy_definitions.id", ondelete="SET NULL"),
        ),
        sa.Column("policy_key", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("evidence_references", sa.JSON(), nullable=False),
        sa.Column("requested_by", sa.String(length=256), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_by", sa.String(length=256)),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("decision_reason", sa.String(length=2000)),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_policy_exception_idempotency"),
    )
    op.create_index("ix_policy_exceptions_tenant_id", "policy_exceptions", ["tenant_id"])
    op.create_index("ix_policy_exceptions_finding_id", "policy_exceptions", ["finding_id"])
    op.create_index(
        "ix_policy_exceptions_policy_definition_id",
        "policy_exceptions",
        ["policy_definition_id"],
    )

    op.create_table(
        "attack_path_assessments",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_ref", sa.String(length=512), nullable=False),
        sa.Column("destination_ref", sa.String(length=512), nullable=False),
        sa.Column("outcome", sa.String(length=64), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("nodes", sa.JSON(), nullable=False),
        sa.Column("edges", sa.JSON(), nullable=False),
        sa.Column("evidence_references", sa.JSON(), nullable=False),
        sa.Column("limitations", sa.JSON(), nullable=False),
        sa.Column("requested_by", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name="ck_attack_path_assessment_confidence"
        ),
    )
    op.create_index(
        "ix_attack_path_assessments_tenant_id", "attack_path_assessments", ["tenant_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_attack_path_assessments_tenant_id", table_name="attack_path_assessments")
    op.drop_table("attack_path_assessments")
    op.drop_index("ix_policy_exceptions_policy_definition_id", table_name="policy_exceptions")
    op.drop_index("ix_policy_exceptions_finding_id", table_name="policy_exceptions")
    op.drop_index("ix_policy_exceptions_tenant_id", table_name="policy_exceptions")
    op.drop_table("policy_exceptions")
    op.drop_index("ix_policy_definitions_tenant_id", table_name="policy_definitions")
    op.drop_table("policy_definitions")
    op.drop_index("ix_correlation_memberships_finding_id", table_name="correlation_memberships")
    op.drop_index(
        "ix_correlation_memberships_correlation_group_id", table_name="correlation_memberships"
    )
    op.drop_index("ix_correlation_memberships_tenant_id", table_name="correlation_memberships")
    op.drop_table("correlation_memberships")
    op.drop_index("ix_correlation_groups_canonical_finding_id", table_name="correlation_groups")
    op.drop_index("ix_correlation_groups_tenant_id", table_name="correlation_groups")
    op.drop_table("correlation_groups")
