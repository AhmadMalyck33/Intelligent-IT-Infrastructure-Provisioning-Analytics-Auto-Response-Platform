"""Add a safe failure category to attack runs."""

import sqlalchemy as sa
from alembic import op


revision = "c8d11a4e7b20"
down_revision = "f4a12d9b7c63"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "attack_runs",
        sa.Column("failure_reason", sa.Text(), nullable=True),
    )


def downgrade():
    op.drop_column("attack_runs", "failure_reason")
