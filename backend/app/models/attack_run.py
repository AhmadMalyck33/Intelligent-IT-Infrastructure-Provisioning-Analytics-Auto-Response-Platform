
from app.extensions import db


class AttackRun(db.Model):
    __tablename__ = "attack_runs"

    id = db.Column(db.Integer, primary_key=True)

    # Target system
    system_id = db.Column(
        db.Integer,
        db.ForeignKey("systems.id"),
        nullable=False
    )

    # Attack identification
    technique_id = db.Column(db.String(50), nullable=False)
    technique_name = db.Column(db.String(150), nullable=False)
    attack_name = db.Column(db.String(150), nullable=True)
    test_name = db.Column(db.String(120), nullable=True)

    # Execution details
    execution_status = db.Column(
        db.String(30),
        nullable=False,
        default="pending"
    )

    failure_reason = db.Column(db.Text, nullable=True)

    execution_id = db.Column(db.String(32), nullable=True, unique=True)
    evidence_status = db.Column(
        db.String(32),
        nullable=False,
        default="pending",
        server_default="legacy_unverified",
    )
    evidence_details = db.Column(db.JSON, nullable=True)

    started_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    completed_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    source_ip = db.Column(db.String(45), nullable=True)

    description = db.Column(db.Text, nullable=True)

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now()
    )

    # Relationships
    system = db.relationship(
        "System",
        back_populates="attack_runs"
    )

    log_samples = db.relationship(
        "LogSample",
        back_populates="attack_run"
    )

    ai_rules = db.relationship(
        "AIRule",
        back_populates="attack_run"
    )

    evaluations = db.relationship(
        "Evaluation",
        back_populates="attack_run"
    )

    auto_response_logs = db.relationship(
        "AutoResponseLog",
        back_populates="attack_run"
    )

    recovery_logs = db.relationship(
        "RecoveryLog",
        back_populates="attack_run"
    )

    def __repr__(self):
        return f"<AttackRun {self.technique_id}>"
