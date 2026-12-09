"""Prevent concurrent running recovery records for the same system."""

import sqlalchemy as sa
from alembic import op


revision = "4b8c2f6d1a90"
down_revision = "d6e8f91a2c43"
branch_labels = None
depends_on = None


def upgrade():
    op.create_index(
        "uq_recovery_log_running_system_id",
        "recovery_log",
        ["system_id"],
        unique=True,
        postgresql_where=sa.text("recovery_status = 'running'"),
        sqlite_where=sa.text("recovery_status = 'running'"),
    )


def downgrade():
    op.drop_index(
        "uq_recovery_log_running_system_id",
        table_name="recovery_log",
    )
