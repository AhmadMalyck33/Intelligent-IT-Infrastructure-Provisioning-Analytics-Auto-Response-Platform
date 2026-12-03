"""Track responses triggered directly by Splunk alerts.

Revision ID: c1f8d2a93b54
Revises: 5c222c1af183
"""
import sqlalchemy as sa
from alembic import op


revision = "c1f8d2a93b54"
down_revision = "5c222c1af183"
branch_labels = None
depends_on = None


def upgrade():
    op.alter_column(
        "auto_response_log",
        "attack_run_id",
        existing_type=sa.Integer(),
        nullable=True,
    )
    op.add_column(
        "auto_response_log",
        sa.Column("splunk_event_id", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "uq_auto_response_log_splunk_event_id",
        "auto_response_log",
        ["splunk_event_id"],
        unique=True,
    )


def downgrade():
    op.drop_index(
        "uq_auto_response_log_splunk_event_id",
        table_name="auto_response_log",
    )
    op.drop_column("auto_response_log", "splunk_event_id")
    op.alter_column(
        "auto_response_log",
        "attack_run_id",
        existing_type=sa.Integer(),
        nullable=False,
    )
