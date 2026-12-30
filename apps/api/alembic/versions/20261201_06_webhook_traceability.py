"""Retain inbound trace identifiers across webhook recovery.

Revision ID: 20261201_06_webhook_traceability
Revises: 20261201_05_webhook_retries
Create Date: 2026-12-01
"""

import sqlalchemy as sa
from alembic import op

revision = "20261201_06_webhook_traceability"
down_revision = "20261201_05_webhook_retries"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing receipts predate propagated callback correlation IDs. They remain
    # nullable; the worker creates a new trace only for those legacy records.
    with op.batch_alter_table("connector_webhook_receipts") as batch_op:
        batch_op.add_column(sa.Column("correlation_id", sa.String(length=36)))


def downgrade() -> None:
    with op.batch_alter_table("connector_webhook_receipts") as batch_op:
        batch_op.drop_column("correlation_id")
