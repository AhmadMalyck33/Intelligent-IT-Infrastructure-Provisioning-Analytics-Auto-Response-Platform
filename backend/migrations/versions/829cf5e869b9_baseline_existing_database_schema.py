"""Create the initial application schema.

Revision ID: 829cf5e869b9
Revises:
Create Date: 2026-11-10 23:42:05.353946

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '829cf5e869b9'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "systems",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("hostname", sa.String(length=120), nullable=True),
        sa.Column("ip_address", sa.String(length=45), nullable=True),
        sa.Column("os_type", sa.String(length=100), nullable=True),
        sa.Column("environment", sa.String(length=50), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("configuration_state", sa.JSON(), nullable=False),
        sa.Column("last_evaluated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )
    op.create_table(
        "attack_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("system_id", sa.Integer(), nullable=False),
        sa.Column("technique_id", sa.String(length=50), nullable=False),
        sa.Column("technique_name", sa.String(length=150), nullable=False),
        sa.Column("attack_name", sa.String(length=150), nullable=True),
        sa.Column("execution_status", sa.String(length=30), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_ip", sa.String(length=45), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["system_id"], ["systems.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "ai_rules",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("attack_run_id", sa.Integer(), nullable=False),
        sa.Column("rule_name", sa.String(length=150), nullable=False),
        sa.Column("rule_type", sa.String(length=50), nullable=False),
        sa.Column("detection_query", sa.Text(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=True),
        sa.Column("generated_by", sa.String(length=100), nullable=False),
        sa.Column("model_name", sa.String(length=100), nullable=True),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["attack_run_id"], ["attack_runs.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "evaluations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("attack_run_id", sa.Integer(), nullable=False),
        sa.Column("ai_rule_id", sa.Integer(), nullable=False),
        sa.Column("detection_success", sa.Boolean(), nullable=False),
        sa.Column("detection_rate", sa.Float(), nullable=False),
        sa.Column("false_positive_rate", sa.Float(), nullable=False),
        sa.Column("time_to_detect", sa.Float(), nullable=True),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("evaluation_status", sa.String(length=30), nullable=False),
        sa.Column("evaluation_details", sa.JSON(), nullable=True),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["ai_rule_id"], ["ai_rules.id"]),
        sa.ForeignKeyConstraint(["attack_run_id"], ["attack_runs.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "baseline_comparisons",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("evaluation_id", sa.Integer(), nullable=False),
        sa.Column("baseline_rule_name", sa.String(length=150), nullable=False),
        sa.Column("baseline_detection_query", sa.Text(), nullable=True),
        sa.Column("baseline_detection_rate", sa.Float(), nullable=False),
        sa.Column("baseline_false_positive_rate", sa.Float(), nullable=False),
        sa.Column("baseline_time_to_detect", sa.Float(), nullable=True),
        sa.Column("baseline_confidence_score", sa.Float(), nullable=False),
        sa.Column("detection_rate_difference", sa.Float(), nullable=True),
        sa.Column("false_positive_rate_difference", sa.Float(), nullable=True),
        sa.Column("time_to_detect_difference", sa.Float(), nullable=True),
        sa.Column("comparison_details", sa.JSON(), nullable=True),
        sa.Column("compared_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["evaluation_id"], ["evaluations.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "log_samples",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("attack_run_id", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=100), nullable=False),
        sa.Column("event_type", sa.String(length=100), nullable=True),
        sa.Column("log_level", sa.String(length=30), nullable=True),
        sa.Column("raw_log", sa.Text(), nullable=False),
        sa.Column("parsed_data", sa.JSON(), nullable=True),
        sa.Column(
            "timestamp",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["attack_run_id"], ["attack_runs.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "auto_response_log",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("attack_run_id", sa.Integer(), nullable=False),
        sa.Column("evaluation_id", sa.Integer(), nullable=True),
        sa.Column("system_id", sa.Integer(), nullable=False),
        sa.Column("response_type", sa.String(length=100), nullable=False),
        sa.Column("target", sa.String(length=150), nullable=True),
        sa.Column("action_description", sa.Text(), nullable=True),
        sa.Column("trigger_reason", sa.Text(), nullable=True),
        sa.Column("confidence_score", sa.Float(), nullable=True),
        sa.Column("execution_status", sa.String(length=30), nullable=False),
        sa.Column("is_reversible", sa.Boolean(), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result_details", sa.JSON(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["attack_run_id"], ["attack_runs.id"]),
        sa.ForeignKeyConstraint(["evaluation_id"], ["evaluations.id"]),
        sa.ForeignKeyConstraint(["system_id"], ["systems.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "recovery_log",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("system_id", sa.Integer(), nullable=False),
        sa.Column("attack_run_id", sa.Integer(), nullable=True),
        sa.Column("recovery_type", sa.String(length=100), nullable=False),
        sa.Column("snapshot_identifier", sa.String(length=150), nullable=True),
        sa.Column("recovery_method", sa.String(length=100), nullable=False),
        sa.Column("recovery_status", sa.String(length=30), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("recovery_details", sa.JSON(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["attack_run_id"], ["attack_runs.id"]),
        sa.ForeignKeyConstraint(["system_id"], ["systems.id"]),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade():
    op.drop_table("recovery_log")
    op.drop_table("auto_response_log")
    op.drop_table("log_samples")
    op.drop_table("baseline_comparisons")
    op.drop_table("evaluations")
    op.drop_table("ai_rules")
    op.drop_table("attack_runs")
    op.drop_table("systems")
