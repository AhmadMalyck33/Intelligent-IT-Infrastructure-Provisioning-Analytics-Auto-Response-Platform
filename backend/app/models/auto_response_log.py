
from app.extensions import db


class AutoResponseLog(db.Model):
    __tablename__ = "auto_response_log"

    id = db.Column(db.Integer, primary_key=True)

    # Related attack run
    attack_run_id = db.Column(
        db.Integer,
        db.ForeignKey("attack_runs.id"),
        nullable=False
    )

    # Related evaluation (optional)
    evaluation_id = db.Column(
        db.Integer,
        db.ForeignKey("evaluations.id"),
        nullable=True
    )

    # Target system
    system_id = db.Column(
        db.Integer,
        db.ForeignKey("systems.id"),
        nullable=False
    )

    # Response information
    response_type = db.Column(
        db.String(100),
        nullable=False
    )

    target = db.Column(
        db.String(150),
        nullable=True
    )

    action_description = db.Column(
        db.Text,
        nullable=True
    )

    trigger_reason = db.Column(
        db.Text,
        nullable=True
    )

    confidence_score = db.Column(
        db.Float,
        nullable=True
    )

    # Execution details
    execution_status = db.Column(
        db.String(30),
        nullable=False,
        default="pending"
    )

    is_reversible = db.Column(
        db.Boolean,
        nullable=False,
        default=True
    )

    executed_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    completed_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    result_details = db.Column(
        db.JSON,
        nullable=True
    )

    # Timestamp
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now()
    )

    # Relationships
    attack_run = db.relationship(
        "AttackRun",
        back_populates="auto_response_logs"
    )

    evaluation = db.relationship(
        "Evaluation",
        back_populates="auto_response_logs"
    )

    system = db.relationship(
        "System",
        back_populates="auto_response_logs"
    )

    def __repr__(self):
        return f"<AutoResponseLog {self.id}>"
