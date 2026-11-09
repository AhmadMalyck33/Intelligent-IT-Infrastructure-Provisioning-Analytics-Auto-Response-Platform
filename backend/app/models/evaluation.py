
from app.extensions import db


class Evaluation(db.Model):
    __tablename__ = "evaluations"

    id = db.Column(db.Integer, primary_key=True)

    # Related attack run
    attack_run_id = db.Column(
        db.Integer,
        db.ForeignKey("attack_runs.id"),
        nullable=False
    )

    # Related AI detection rule
    ai_rule_id = db.Column(
        db.Integer,
        db.ForeignKey("ai_rules.id"),
        nullable=False
    )

    # Detection results
    detection_success = db.Column(
        db.Boolean,
        nullable=False,
        default=False
    )

    detection_rate = db.Column(
        db.Float,
        nullable=False,
        default=0.0
    )

    false_positive_rate = db.Column(
        db.Float,
        nullable=False,
        default=0.0
    )

    time_to_detect = db.Column(
        db.Float,
        nullable=True
    )

    # Overall confidence score
    confidence_score = db.Column(
        db.Float,
        nullable=False,
        default=0.0
    )

    # Evaluation status and details
    evaluation_status = db.Column(
        db.String(30),
        nullable=False,
        default="pending"
    )

    evaluation_details = db.Column(
        db.JSON,
        nullable=True
    )

    # Timestamps
    evaluated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now()
    )

    # Relationships
    attack_run = db.relationship(
        "AttackRun",
        back_populates="evaluations"
    )

    ai_rule = db.relationship(
        "AIRule",
        back_populates="evaluations"
    )

    baseline_comparisons = db.relationship(
        "BaselineComparison",
        back_populates="evaluation"
    )

    auto_response_logs = db.relationship(
        "AutoResponseLog",
        back_populates="evaluation"
    )

    def __repr__(self):
        return f"<Evaluation {self.id}>"
