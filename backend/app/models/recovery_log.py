
from sqlalchemy import Index, text

from app.extensions import db


class RecoveryLog(db.Model):
    __tablename__ = "recovery_log"
    __table_args__ = (
        Index(
            "uq_recovery_log_running_system_id",
            "system_id",
            unique=True,
            postgresql_where=text("recovery_status = 'running'"),
            sqlite_where=text("recovery_status = 'running'"),
        ),
    )

    id = db.Column(db.Integer, primary_key=True)

    # Target system
    system_id = db.Column(
        db.Integer,
        db.ForeignKey("systems.id"),
        nullable=False
    )

    # Related attack run (optional)
    attack_run_id = db.Column(
        db.Integer,
        db.ForeignKey("attack_runs.id"),
        nullable=True
    )

    # Recovery information
    recovery_type = db.Column(
        db.String(100),
        nullable=False
    )

    snapshot_identifier = db.Column(
        db.String(150),
        nullable=True
    )

    recovery_method = db.Column(
        db.String(100),
        nullable=False
    )

    recovery_status = db.Column(
        db.String(30),
        nullable=False,
        default="pending"
    )

    reason = db.Column(
        db.Text,
        nullable=True
    )

    # Recovery timestamps
    started_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    completed_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    recovery_details = db.Column(
        db.JSON,
        nullable=True
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now()
    )

    # Relationships
    system = db.relationship(
        "System",
        back_populates="recovery_logs"
    )

    attack_run = db.relationship(
        "AttackRun",
        back_populates="recovery_logs"
    )

    def __repr__(self):
        return f"<RecoveryLog {self.id}>"
