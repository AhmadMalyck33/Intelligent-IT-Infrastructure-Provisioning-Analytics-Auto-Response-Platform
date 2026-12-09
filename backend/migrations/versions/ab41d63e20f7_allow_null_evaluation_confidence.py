"""Allow unavailable evaluation confidence scores to be null."""

import sqlalchemy as sa
from alembic import op


revision = "ab41d63e20f7"
down_revision = "c8d11a4e7b20"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("evaluations") as batch_op:
        batch_op.alter_column(
            "confidence_score",
            existing_type=sa.Float(),
            nullable=True,
        )


def downgrade():
    connection = op.get_bind()
    has_null_scores = connection.execute(
        sa.text(
            "SELECT 1 FROM evaluations "
            "WHERE confidence_score IS NULL LIMIT 1"
        )
    ).first()
    if has_null_scores:
        raise RuntimeError(
            "Cannot require evaluation confidence scores while null values exist"
        )

    with op.batch_alter_table("evaluations") as batch_op:
        batch_op.alter_column(
            "confidence_score",
            existing_type=sa.Float(),
            nullable=False,
        )
