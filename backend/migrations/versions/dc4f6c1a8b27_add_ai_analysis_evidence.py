"""Persist AI analysis with its source log evidence.

Revision ID: dc4f6c1a8b27
Revises: c1f8d2a93b54
"""
import sqlalchemy as sa
from alembic import op


revision = "dc4f6c1a8b27"
down_revision = "c1f8d2a93b54"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "ai_rules",
        sa.Column("source_log_sample_id", sa.Integer(), nullable=True),
    )
    op.add_column(
        "ai_rules",
        sa.Column("remediation", sa.Text(), nullable=True),
    )
    op.add_column(
        "ai_rules",
        sa.Column("analysis_result", sa.JSON(), nullable=True),
    )
    op.create_foreign_key(
        "fk_ai_rules_source_log_sample_id_log_samples",
        "ai_rules",
        "log_samples",
        ["source_log_sample_id"],
        ["id"],
    )
    op.create_index(
        "uq_ai_rules_source_log_sample_id",
        "ai_rules",
        ["source_log_sample_id"],
        unique=True,
    )


def downgrade():
    op.drop_index(
        "uq_ai_rules_source_log_sample_id",
        table_name="ai_rules",
    )
    op.drop_constraint(
        "fk_ai_rules_source_log_sample_id_log_samples",
        "ai_rules",
        type_="foreignkey",
    )
    op.drop_column("ai_rules", "analysis_result")
    op.drop_column("ai_rules", "remediation")
    op.drop_column("ai_rules", "source_log_sample_id")
