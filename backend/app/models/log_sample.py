
from app.extensions import db


class LogSample(db.Model):
    __tablename__ = "log_samples"

    id = db.Column(db.Integer, primary_key=True)

    # Related attack run
    attack_run_id = db.Column(
        db.Integer,
        db.ForeignKey("attack_runs.id"),
        nullable=False
    )

    # Log information
    source = db.Column(db.String(100), nullable=False)
    event_type = db.Column(db.String(100), nullable=True)
    log_level = db.Column(db.String(30), nullable=True)

    raw_log = db.Column(db.Text, nullable=False)
    parsed_data = db.Column(db.JSON, nullable=True)

    # Timestamps
    timestamp = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now()
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now()
    )

    # Relationship
    attack_run = db.relationship(
        "AttackRun",
        back_populates="log_samples"
    )

    def __repr__(self):
        return f"<LogSample {self.id}>"
