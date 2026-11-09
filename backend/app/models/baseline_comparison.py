
from app.extensions import db


class BaselineComparison(db.Model):
    __tablename__ = "baseline_comparisons"

    id = db.Column(db.Integer, primary_key=True)

    # Related evaluation
    evaluation_id = db.Column(
        db.Integer,
        db.ForeignKey("evaluations.id"),
        nullable=False
    )

    # Baseline detection rule
    baseline_rule_name = db.Column(
        db.String(150),
        nullable=False
    )

    baseline_detection_query = db.Column(
        db.Text,
        nullable=True
    )

    # Baseline detection metrics
    baseline_detection_rate = db.Column(
        db.Float,
        nullable=False,
        default=0.0
    )

    baseline_false_positive_rate = db.Column(
        db.Float,
        nullable=False,
        default=0.0
    )

    baseline_time_to_detect = db.Column(
        db.Float,
        nullable=True
    )

    baseline_confidence_score = db.Column(
        db.Float,
        nullable=False,
        default=0.0
    )

    # Comparison results
    detection_rate_difference = db.Column(
        db.Float,
        nullable=True
    )

    false_positive_rate_difference = db.Column(
        db.Float,
        nullable=True
    )

    time_to_detect_difference = db.Column(
        db.Float,
        nullable=True
    )

    comparison_details = db.Column(
        db.JSON,
        nullable=True
    )

    # Timestamps
    compared_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now()
    )

    # Relationship
    evaluation = db.relationship(
        "Evaluation",
        back_populates="baseline_comparisons"
    )

    def __repr__(self):
        return f"<BaselineComparison {self.id}>"
