"""Add durable connector operations and encrypted-evidence metadata.

Revision ID: 20261201_02_connectors_evidence
Revises: 20261001_02
Create Date: 2026-12-01
"""

from alembic import op
import sqlalchemy as sa


revision = "20261201_02_connectors_evidence"
down_revision = "20261001_02"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("evidence_blobs") as batch_op:
        batch_op.add_column(sa.Column("content_sha256", sa.String(length=64)))
        batch_op.add_column(sa.Column("content_length", sa.Integer()))

    with op.batch_alter_table("connector_configurations") as batch_op:
        batch_op.add_column(sa.Column("webhook_secret_reference", sa.String(length=512)))

    op.create_table(
        "connector_sync_checkpoints",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "connector_id",
            sa.String(length=36),
            sa.ForeignKey("connector_configurations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("cursor", sa.String(length=2048)),
        sa.Column("observed_at", sa.DateTime(timezone=True)),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "tenant_id", "connector_id", name="uq_connector_sync_checkpoint_connector"
        ),
    )
    op.create_index(
        "ix_connector_sync_checkpoints_tenant_id", "connector_sync_checkpoints", ["tenant_id"]
    )
    op.create_index(
        "ix_connector_sync_checkpoints_connector_id",
        "connector_sync_checkpoints",
        ["connector_id"],
    )

    op.create_table(
        "connector_sync_jobs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "connector_id",
            sa.String(length=36),
            sa.ForeignKey("connector_configurations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("triggered_by", sa.String(length=256), nullable=False),
        sa.Column("correlation_id", sa.String(length=36), nullable=False),
        sa.Column("checkpoint_before", sa.JSON(), nullable=False),
        sa.Column("checkpoint_after", sa.JSON(), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("findings_processed", sa.Integer(), nullable=False),
        sa.Column("quarantined_count", sa.Integer(), nullable=False),
        sa.Column("error_summary", sa.String(length=1000)),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True)),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "tenant_id", "connector_id", "idempotency_key", name="uq_connector_sync_job_idempotency"
        ),
    )
    op.create_index("ix_connector_sync_jobs_tenant_id", "connector_sync_jobs", ["tenant_id"])
    op.create_index(
        "ix_connector_sync_jobs_connector_id", "connector_sync_jobs", ["connector_id"]
    )

    op.create_table(
        "connector_webhook_receipts",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "connector_id",
            sa.String(length=36),
            sa.ForeignKey("connector_configurations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("event_id", sa.String(length=256), nullable=False),
        sa.Column("body_sha256", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("error_summary", sa.String(length=1000)),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint(
            "tenant_id", "connector_id", "event_id", name="uq_connector_webhook_event"
        ),
    )
    op.create_index(
        "ix_connector_webhook_receipts_tenant_id", "connector_webhook_receipts", ["tenant_id"]
    )
    op.create_index(
        "ix_connector_webhook_receipts_connector_id",
        "connector_webhook_receipts",
        ["connector_id"],
    )

    op.create_table(
        "connector_quarantine_records",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "connector_id",
            sa.String(length=36),
            sa.ForeignKey("connector_configurations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_identifier", sa.String(length=256)),
        sa.Column("evidence_id", sa.String(length=36), sa.ForeignKey("evidence_blobs.id", ondelete="SET NULL")),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.String(length=1000), nullable=False),
        sa.Column("event_id", sa.String(length=256)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_connector_quarantine_records_tenant_id", "connector_quarantine_records", ["tenant_id"]
    )
    op.create_index(
        "ix_connector_quarantine_records_connector_id",
        "connector_quarantine_records",
        ["connector_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_connector_quarantine_records_connector_id", table_name="connector_quarantine_records")
    op.drop_index("ix_connector_quarantine_records_tenant_id", table_name="connector_quarantine_records")
    op.drop_table("connector_quarantine_records")
    op.drop_index("ix_connector_webhook_receipts_connector_id", table_name="connector_webhook_receipts")
    op.drop_index("ix_connector_webhook_receipts_tenant_id", table_name="connector_webhook_receipts")
    op.drop_table("connector_webhook_receipts")
    op.drop_index("ix_connector_sync_jobs_connector_id", table_name="connector_sync_jobs")
    op.drop_index("ix_connector_sync_jobs_tenant_id", table_name="connector_sync_jobs")
    op.drop_table("connector_sync_jobs")
    op.drop_index("ix_connector_sync_checkpoints_connector_id", table_name="connector_sync_checkpoints")
    op.drop_index("ix_connector_sync_checkpoints_tenant_id", table_name="connector_sync_checkpoints")
    op.drop_table("connector_sync_checkpoints")
    with op.batch_alter_table("connector_configurations") as batch_op:
        batch_op.drop_column("webhook_secret_reference")
    with op.batch_alter_table("evidence_blobs") as batch_op:
        batch_op.drop_column("content_length")
        batch_op.drop_column("content_sha256")
