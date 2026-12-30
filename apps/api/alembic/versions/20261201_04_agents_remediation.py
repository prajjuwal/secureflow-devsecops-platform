"""Add bounded agent-run and human-governed remediation proposal records.

Revision ID: 20261201_04_agents_remediation
Revises: 20261201_03_governance_graph
Create Date: 2026-12-01
"""

import sqlalchemy as sa
from alembic import op


revision = "20261201_04_agents_remediation"
down_revision = "20261201_03_governance_graph"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agent_runs",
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
            sa.ForeignKey("findings.id", ondelete="SET NULL"),
        ),
        sa.Column("agent_name", sa.String(length=128), nullable=False),
        sa.Column("agent_version", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("initiated_by", sa.String(length=256), nullable=False),
        sa.Column("correlation_id", sa.String(length=36), nullable=False),
        sa.Column("policy_decision", sa.String(length=512), nullable=False),
        sa.Column("evidence_references", sa.JSON(), nullable=False),
        sa.Column("output", sa.JSON(), nullable=False),
        sa.Column("warnings", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_agent_runs_tenant_id", "agent_runs", ["tenant_id"])
    op.create_index("ix_agent_runs_finding_id", "agent_runs", ["finding_id"])

    op.create_table(
        "remediation_proposals",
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
        sa.Column("idempotency_key", sa.String(length=256), nullable=False),
        sa.Column("request_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("author_subject", sa.String(length=256), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("evidence_references", sa.JSON(), nullable=False),
        sa.Column("changes", sa.JSON(), nullable=False),
        sa.Column("validation_plan", sa.JSON(), nullable=False),
        sa.Column("state", sa.String(length=64), nullable=False),
        sa.Column("approval", sa.JSON()),
        sa.Column("validation_result", sa.JSON()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "tenant_id", "idempotency_key", name="uq_remediation_proposal_idempotency"
        ),
    )
    op.create_index("ix_remediation_proposals_tenant_id", "remediation_proposals", ["tenant_id"])
    op.create_index("ix_remediation_proposals_finding_id", "remediation_proposals", ["finding_id"])


def downgrade() -> None:
    op.drop_index("ix_remediation_proposals_finding_id", table_name="remediation_proposals")
    op.drop_index("ix_remediation_proposals_tenant_id", table_name="remediation_proposals")
    op.drop_table("remediation_proposals")
    op.drop_index("ix_agent_runs_finding_id", table_name="agent_runs")
    op.drop_index("ix_agent_runs_tenant_id", table_name="agent_runs")
    op.drop_table("agent_runs")
