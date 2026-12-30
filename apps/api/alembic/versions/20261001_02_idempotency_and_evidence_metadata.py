"""Add durable ingestion replay records and clarify evidence reference hashing.

Revision ID: 20261001_02
Revises: 20261001_01
Create Date: 2026-10-01
"""

from alembic import op
import sqlalchemy as sa


revision = "20261001_02"
down_revision = "20261001_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The source finding's last idempotency key is informational; durable replay
    # semantics belong to the separate tenant-scoped receipt table below.
    with op.batch_alter_table("source_findings") as batch_op:
        batch_op.drop_constraint("uq_source_finding_idempotency", type_="unique")

    # No raw bytes are stored in Phase 1, so this is a hash of the opaque
    # reference rather than a content digest.
    with op.batch_alter_table("evidence_blobs") as batch_op:
        batch_op.alter_column(
            "sha256",
            new_column_name="reference_sha256",
            existing_type=sa.String(length=64),
        )

    op.create_table(
        "ingestion_receipts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("idempotency_key", sa.String(256), nullable=False),
        sa.Column("connector_id", sa.String(36)),
        sa.Column("source_tool", sa.String(100), nullable=False),
        sa.Column("source_finding_id", sa.String(256), nullable=False),
        sa.Column("finding_id", sa.String(36), sa.ForeignKey("findings.id", ondelete="CASCADE")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_ingestion_receipt_idempotency"),
    )
    op.create_index("ix_ingestion_receipts_tenant_id", "ingestion_receipts", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_ingestion_receipts_tenant_id", table_name="ingestion_receipts")
    op.drop_table("ingestion_receipts")

    with op.batch_alter_table("evidence_blobs") as batch_op:
        batch_op.alter_column(
            "reference_sha256",
            new_column_name="sha256",
            existing_type=sa.String(length=64),
        )

    with op.batch_alter_table("source_findings") as batch_op:
        batch_op.create_unique_constraint(
            "uq_source_finding_idempotency",
            ["tenant_id", "connector_id", "idempotency_key"],
        )
