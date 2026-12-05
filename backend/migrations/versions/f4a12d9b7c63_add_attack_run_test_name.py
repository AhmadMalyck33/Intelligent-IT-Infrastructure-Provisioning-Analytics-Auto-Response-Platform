"""Add a test name to attack-run records.

Revision ID: f4a12d9b7c63
Revises: 7e2a41c9b653
"""
import sqlalchemy as sa
from alembic import op


revision = "f4a12d9b7c63"
down_revision = "7e2a41c9b653"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "attack_runs",
        sa.Column("test_name", sa.String(length=120), nullable=True),
    )


def downgrade():
    op.drop_column("attack_runs", "test_name")
