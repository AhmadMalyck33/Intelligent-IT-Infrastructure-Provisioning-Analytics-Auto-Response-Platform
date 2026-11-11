
"""Add unique Splunk event index

Revision ID: 5c222c1af183
Revises: 829cf5e869b9
"""

from alembic import op


# Revision identifiers
revision = "5c222c1af183"
down_revision = "829cf5e869b9"
branch_labels = None
depends_on = None


def upgrade():
    """
    Prevent duplicate Splunk events within the same attack run.
    """

    op.execute("""
        CREATE UNIQUE INDEX uq_log_samples_splunk_event
        ON log_samples (
            attack_run_id,
            (parsed_data ->> '_splunk_event_id')
        )
        WHERE parsed_data ->> '_splunk_event_id' IS NOT NULL;
    """)


def downgrade():
    """
    Remove the unique index if the migration is rolled back.
    """

    op.execute("""
        DROP INDEX IF EXISTS uq_log_samples_splunk_event;
    """)
