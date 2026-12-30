"""Persist verified webhook recovery state and encrypted payload references.

Revision ID: 20261201_05_webhook_retries
Revises: 20261201_04_agents_remediation
Create Date: 2026-12-01
"""

import sqlalchemy as sa
from alembic import op

revision = "20261201_05_webhook_retries"
down_revision = "20261201_04_agents_remediation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("connector_webhook_receipts") as batch_op:
        batch_op.add_column(
            sa.Column(
                "body_evidence_id",
                sa.String(length=36),
            )
        )
        batch_op.create_foreign_key(
            "fk_connector_webhook_receipt_body_evidence",
            "evidence_blobs",
            ["body_evidence_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.add_column(
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(sa.Column("next_attempt_at", sa.DateTime(timezone=True)))
        batch_op.add_column(sa.Column("processing_started_at", sa.DateTime(timezone=True)))
    op.create_index(
        "ix_connector_webhook_receipts_body_evidence_id",
        "connector_webhook_receipts",
        ["body_evidence_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_connector_webhook_receipts_body_evidence_id",
        table_name="connector_webhook_receipts",
    )
    with op.batch_alter_table("connector_webhook_receipts") as batch_op:
        batch_op.drop_constraint("fk_connector_webhook_receipt_body_evidence", type_="foreignkey")
        batch_op.drop_column("processing_started_at")
        batch_op.drop_column("next_attempt_at")
        batch_op.drop_column("attempt_count")
        batch_op.drop_column("body_evidence_id")
