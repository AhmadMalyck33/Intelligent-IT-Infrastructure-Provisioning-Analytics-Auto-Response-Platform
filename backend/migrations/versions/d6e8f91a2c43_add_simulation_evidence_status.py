"""Persist simulation execution and telemetry evidence separately."""

import sqlalchemy as sa
from alembic import op


revision = "d6e8f91a2c43"
down_revision = "ab41d63e20f7"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "attack_runs",
        sa.Column("execution_id", sa.String(length=32), nullable=True),
    )
    op.create_unique_constraint(
        "uq_attack_runs_execution_id",
        "attack_runs",
        ["execution_id"],
    )
    op.add_column(
        "attack_runs",
        sa.Column(
            "evidence_status",
            sa.String(length=32),
            server_default="legacy_unverified",
            nullable=False,
        ),
    )
    op.add_column(
        "attack_runs",
        sa.Column("evidence_details", sa.JSON(), nullable=True),
    )


def downgrade():
    op.drop_column("attack_runs", "evidence_details")
    op.drop_column("attack_runs", "evidence_status")
    op.drop_constraint(
        "uq_attack_runs_execution_id",
        "attack_runs",
        type_="unique",
    )
    op.drop_column("attack_runs", "execution_id")
