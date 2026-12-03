from sqlalchemy import CheckConstraint, Index

from app.extensions import db


class ProvisioningLog(db.Model):
    __tablename__ = "provisioning_logs"
    __table_args__ = (
        CheckConstraint(
            "attempt >= 1",
            name="ck_provisioning_logs_attempt_positive",
        ),
        CheckConstraint(
            "status IN ('started', 'succeeded', 'failed', 'skipped')",
            name="ck_provisioning_logs_status",
        ),
        Index(
            "ix_provisioning_logs_execution_created",
            "execution_id",
            "created_at",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    execution_id = db.Column(db.String(36), nullable=False)
    system_id = db.Column(
        db.Integer,
        db.ForeignKey("systems.id"),
        nullable=True,
    )
    machine_name = db.Column(db.String(120), nullable=False)
    step_name = db.Column(db.String(120), nullable=False)
    status = db.Column(db.String(20), nullable=False)
    attempt = db.Column(db.Integer, nullable=False, default=1)
    message = db.Column(db.String(500), nullable=True)
    error_type = db.Column(db.String(100), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now(),
    )
