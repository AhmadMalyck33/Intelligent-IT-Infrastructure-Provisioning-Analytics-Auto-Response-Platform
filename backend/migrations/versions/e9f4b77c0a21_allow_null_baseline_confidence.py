"""Allow unavailable baseline confidence to remain null."""

from alembic import op
import sqlalchemy as sa


revision = "e9f4b77c0a21"
down_revision = "4b8c2f6d1a90"
branch_labels = None
depends_on = None


def upgrade():
    op.alter_column(
        "baseline_comparisons",
        "baseline_confidence_score",
        existing_type=sa.Float(),
        existing_nullable=False,
        nullable=True,
    )


def downgrade():
    op.alter_column(
        "baseline_comparisons",
        "baseline_confidence_score",
        existing_type=sa.Float(),
        existing_nullable=True,
        nullable=False,
    )
