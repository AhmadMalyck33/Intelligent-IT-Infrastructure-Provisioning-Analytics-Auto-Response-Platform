
from app.extensions import db


class AIRule(db.Model):
    __tablename__ = "ai_rules"
    __table_args__ = (
        db.Index(
            "uq_ai_rules_source_log_sample_id",
            "source_log_sample_id",
            unique=True,
        ),
    )

    id = db.Column(db.Integer, primary_key=True)

    # Related attack run
    attack_run_id = db.Column(
        db.Integer,
        db.ForeignKey("attack_runs.id"),
        nullable=False
    )

    source_log_sample_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "log_samples.id",
            name="fk_ai_rules_source_log_sample_id_log_samples",
        ),
        nullable=True,
    )

    # AI-generated detection rule information
    rule_name = db.Column(db.String(150), nullable=False)
    rule_type = db.Column(db.String(50), nullable=False)

    detection_query = db.Column(db.Text, nullable=False)
    explanation = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=True)
    analysis_result = db.Column(db.JSON, nullable=True)

    # AI model information
    generated_by = db.Column(
        db.String(100),
        nullable=False,
        default="Ollama"
    )

    model_name = db.Column(
        db.String(100),
        nullable=True
    )

    status = db.Column(
        db.String(30),
        nullable=False,
        default="candidate"
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now()
    )

    # Relationships
    attack_run = db.relationship(
        "AttackRun",
        back_populates="ai_rules"
    )

    evaluations = db.relationship(
        "Evaluation",
        back_populates="ai_rule"
    )

    def __repr__(self):
        return f"<AIRule {self.rule_name}>"
