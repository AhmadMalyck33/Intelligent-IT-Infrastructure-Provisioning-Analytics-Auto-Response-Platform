"""Add per-step provisioning execution logs.

Revision ID: 7e2a41c9b653
Revises: dc4f6c1a8b27
"""
import sqlalchemy as sa
from alembic import op


revision = "7e2a41c9b653"
down_revision = "dc4f6c1a8b27"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "provisioning_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=False),
        sa.Column("system_id", sa.Integer(), nullable=True),
        sa.Column("machine_name", sa.String(length=120), nullable=False),
        sa.Column("step_name", sa.String(length=120), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("message", sa.String(length=500), nullable=True),
        sa.Column("error_type", sa.String(length=100), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "attempt >= 1",
            name="ck_provisioning_logs_attempt_positive",
        ),
        sa.CheckConstraint(
            "status IN ('started', 'succeeded', 'failed', 'skipped')",
            name="ck_provisioning_logs_status",
        ),
        sa.ForeignKeyConstraint(["system_id"], ["systems.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_provisioning_logs_execution_created",
        "provisioning_logs",
        ["execution_id", "created_at"],
        unique=False,
    )


def downgrade():
    op.drop_index(
        "ix_provisioning_logs_execution_created",
        table_name="provisioning_logs",
    )
    op.drop_table("provisioning_logs")
