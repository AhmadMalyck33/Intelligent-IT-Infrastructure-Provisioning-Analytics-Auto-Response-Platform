
from app.extensions import db
from sqlalchemy import Index, text


class LogSample(db.Model):
    __tablename__ = "log_samples"
    __table_args__ = (
        Index(
            "uq_log_samples_splunk_event",
            "attack_run_id",
            text("(parsed_data ->> '_splunk_event_id')"),
            unique=True,
            postgresql_where=text(
                "parsed_data ->> '_splunk_event_id' IS NOT NULL"
            ),
        ),
    )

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
