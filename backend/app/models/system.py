
from app.extensions import db


class System(db.Model):
    __tablename__ = "systems"

    id = db.Column(db.Integer, primary_key=True)

    # System identification
    name = db.Column(db.String(120), nullable=False, unique=True)
    hostname = db.Column(db.String(120), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)

    # Operating system and environment
    os_type = db.Column(db.String(100), nullable=True)
    environment = db.Column(
        db.String(50),
        nullable=False,
        default="lab"
    )

    # Current system condition
    status = db.Column(
        db.String(30),
        nullable=False,
        default="unknown"
    )

    # Flexible configuration information
    configuration_state = db.Column(
        db.JSON,
        nullable=False,
        default=dict
    )

    # Evaluation history
    last_evaluated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    # Timestamps
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now()
    )

    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now(),
        onupdate=db.func.now()
    )

    # Relationships
    attack_runs = db.relationship(
        "AttackRun",
        back_populates="system"
    )

    auto_response_logs = db.relationship(
        "AutoResponseLog",
        back_populates="system"
    )

    recovery_logs = db.relationship(
        "RecoveryLog",
        back_populates="system"
    )

    def __repr__(self):
        return f"<System {self.name}>"
