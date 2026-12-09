
import ipaddress
from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from app.api.errors import api_error
from app.extensions import db
from app.models import RecoveryLog, AttackRun, System
from app.services.snapshot_recovery_service import (
    BaselineRestoreConfirmationRequired,
    RecoveryApprovalRequired,
    RecoveryExecutionError,
    RecoveryRequestError,
    SnapshotRecoveryService,
)


recovery_bp = Blueprint(
    "recovery",
    __name__,
    url_prefix="/api/recovery"
)


ALLOWED_STATUSES = {
    "pending",
    "running",
    "completed",
    "failed",
    "cancelled"
}


def serialize_recovery(recovery):
    return {
        "id": recovery.id,
        "system_id": recovery.system_id,
        "attack_run_id": recovery.attack_run_id,
        "recovery_type": recovery.recovery_type,
        "snapshot_identifier": recovery.snapshot_identifier,
        "recovery_method": recovery.recovery_method,
        "recovery_status": recovery.recovery_status,
        "reason": recovery.reason,
        "started_at": (
            recovery.started_at.isoformat()
            if recovery.started_at else None
        ),
        "completed_at": (
            recovery.completed_at.isoformat()
            if recovery.completed_at else None
        ),
        "recovery_details": recovery.recovery_details,
        "created_at": (
            recovery.created_at.isoformat()
            if recovery.created_at else None
        )
    }


def validate_datetime(data, field):
    value = data.get(field)

    if value is None:
        return None, None

    if not isinstance(value, str):
        return None, f"{field} must be an ISO datetime string or null"

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed, None

    except ValueError:
        return None, f"{field} must be a valid ISO datetime"


def validate_recovery_data(data, creating=True):
    if not isinstance(data, dict):
        return None, "Request body must be a JSON object"

    if creating:
        required_fields = [
            "system_id",
            "recovery_type",
            "recovery_method"
        ]

        for field in required_fields:
            if field not in data:
                return None, f"{field} is required"

    validated = {}

    # Required system ID
    if "system_id" in data:
        value = data["system_id"]

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value <= 0
        ):
            return None, "system_id must be a positive integer"

        validated["system_id"] = value

    # Optional attack run ID
    if "attack_run_id" in data:
        value = data["attack_run_id"]

        if value is not None:
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                return None, "attack_run_id must be a positive integer or null"

        validated["attack_run_id"] = value

    # Required string fields
    for field in ["recovery_type", "recovery_method"]:
        if field in data:
            value = data[field]

            if not isinstance(value, str) or not value.strip():
                return None, f"{field} must be a non-empty string"

            validated[field] = value.strip()

    # Optional string fields
    for field in ["snapshot_identifier", "reason"]:
        if field in data:
            value = data[field]

            if value is not None and not isinstance(value, str):
                return None, f"{field} must be a string or null"

            validated[field] = (
                value.strip() if isinstance(value, str) else None
            )

    # Recovery status
    if "recovery_status" in data:
        value = data["recovery_status"]

        if not isinstance(value, str) or value not in ALLOWED_STATUSES:
            return None, (
                "recovery_status must be one of: "
                + ", ".join(sorted(ALLOWED_STATUSES))
            )

        validated["recovery_status"] = value

    # Recovery timestamps
    for field in ["started_at", "completed_at"]:
        if field in data:
            parsed, error = validate_datetime(data, field)

            if error:
                return None, error

            validated[field] = parsed

    # Recovery details
    if "recovery_details" in data:
        value = data["recovery_details"]

        if value is not None and not isinstance(value, dict):
            return None, "recovery_details must be an object or null"

        if (
            isinstance(value, dict)
            and "restoration_executed" in value
            and value["restoration_executed"] is not False
        ):
            return None, (
                "Only the verified recovery executor can record a restoration"
            )

        validated["recovery_details"] = value

    if validated.get("recovery_status", "pending") != "pending":
        return None, (
            "Recovery status is controlled by the verified recovery executor"
        )

    if any(
        validated.get(field) is not None
        for field in ("started_at", "completed_at")
    ):
        return None, (
            "Recovery timestamps are controlled by the verified recovery executor"
        )

    return validated, None


def validate_relationships(data):
    system = db.session.get(System, data["system_id"])

    if not system:
        return None, "System not found", 404

    attack_run_id = data.get("attack_run_id")

    if attack_run_id is not None:
        attack_run = db.session.get(AttackRun, attack_run_id)

        if not attack_run:
            return None, "Attack run not found", 404

        if attack_run.system_id != system.id:
            return None, "Attack run does not belong to the specified system", 400

    return None, None, None


@recovery_bp.route("/restore-approved", methods=["POST"])
def restore_approved_snapshot():
    try:
        remote_address = ipaddress.ip_address(request.remote_addr)
    except (TypeError, ValueError):
        return jsonify({"error": "Recovery is available only to local clients"}), 403

    if not remote_address.is_loopback:
        return jsonify({"error": "Recovery is available only to local clients"}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    restore_to_baseline = data.get("restore_to_baseline", False)
    if not isinstance(restore_to_baseline, bool):
        return jsonify({"error": "restore_to_baseline must be a boolean"}), 400

    try:
        recovery = SnapshotRecoveryService.execute_approved_restore(
            data.get("system_id"),
            data.get("snapshot_identifier"),
            data.get("approval_confirmation"),
            restore_to_baseline=restore_to_baseline,
        )
    except BaselineRestoreConfirmationRequired:
        current_app.logger.info(
            "Recovery restore was blocked pending explicit baseline selection"
        )
        return api_error(
            "baseline_restore_confirmation_required",
            "A retained per-run snapshot exists. Set restore_to_baseline=true "
            "to explicitly restore the registered baseline.",
            409,
        )
    except RecoveryApprovalRequired:
        current_app.logger.exception("Recovery approval was rejected")
        return api_error(
            "recovery_approval_required",
            "The recovery request does not meet the approval requirements.",
            403,
        )
    except RecoveryRequestError:
        current_app.logger.exception("Recovery request was rejected")
        return api_error(
            "invalid_recovery_request",
            "The recovery request is invalid.",
            400,
        )
    except LookupError:
        current_app.logger.exception("Recovery resource was not found")
        return api_error(
            "resource_not_found",
            "The requested resource was not found.",
            404,
        )
    except RecoveryExecutionError as error:
        db.session.rollback()
        current_app.logger.exception("Snapshot recovery execution failed")
        return jsonify({
            "error": "recovery_failed",
            "message": "The recovery operation could not be completed.",
            "recovery_id": error.recovery_id,
        }), 500
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Could not store recovery result")
        return api_error(
            "database_error",
            "The recovery result could not be stored.",
            500,
        )

    return jsonify({
        "message": "Snapshot restored and post-restore checks completed",
        "recovery": serialize_recovery(recovery),
    }), 201


@recovery_bp.route("/", methods=["POST"])
def create_recovery():
    data, error = validate_recovery_data(
        request.get_json(silent=True)
    )

    if error:
        return jsonify({"error": error}), 400

    _, relationship_error, status_code = validate_relationships(data)

    if relationship_error:
        return jsonify({"error": relationship_error}), status_code

    try:
        recovery = RecoveryLog(**data)

        db.session.add(recovery)
        db.session.commit()

        return jsonify({
            "message": "Recovery log created successfully",
            "recovery": serialize_recovery(recovery)
        }), 201

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database operation failed"}), 500


@recovery_bp.route("/", methods=["GET"])
def get_all_recoveries():
    try:
        recoveries = RecoveryLog.query.order_by(
            RecoveryLog.id.desc()
        ).all()

        return jsonify({
            "total": len(recoveries),
            "recoveries": [
                serialize_recovery(item)
                for item in recoveries
            ]
        }), 200

    except SQLAlchemyError:
        return jsonify({"error": "Database operation failed"}), 500


@recovery_bp.route("/<int:recovery_id>", methods=["GET"])
def get_recovery(recovery_id):
    recovery = db.session.get(RecoveryLog, recovery_id)

    if not recovery:
        return jsonify({"error": "Recovery log not found"}), 404

    return jsonify(serialize_recovery(recovery)), 200


@recovery_bp.route("/system/<int:system_id>", methods=["GET"])
def get_recoveries_by_system(system_id):
    if not db.session.get(System, system_id):
        return jsonify({"error": "System not found"}), 404

    recoveries = RecoveryLog.query.filter_by(
        system_id=system_id
    ).all()

    return jsonify({
        "total": len(recoveries),
        "recoveries": [
            serialize_recovery(item)
            for item in recoveries
        ]
    }), 200


@recovery_bp.route("/attack-run/<int:attack_run_id>", methods=["GET"])
def get_recoveries_by_attack_run(attack_run_id):
    if not db.session.get(AttackRun, attack_run_id):
        return jsonify({"error": "Attack run not found"}), 404

    recoveries = RecoveryLog.query.filter_by(
        attack_run_id=attack_run_id
    ).all()

    return jsonify({
        "total": len(recoveries),
        "recoveries": [
            serialize_recovery(item)
            for item in recoveries
        ]
    }), 200


@recovery_bp.route("/<int:recovery_id>", methods=["PUT"])
def update_recovery(recovery_id):
    recovery = db.session.get(RecoveryLog, recovery_id)

    if not recovery:
        return jsonify({"error": "Recovery log not found"}), 404

    data, error = validate_recovery_data(
        request.get_json(silent=True),
        creating=False
    )

    if error:
        return jsonify({"error": error}), 400

    relationship_data = {
        "system_id": data.get("system_id", recovery.system_id),
        "attack_run_id": data.get("attack_run_id", recovery.attack_run_id)
    }

    _, relationship_error, status_code = validate_relationships(
        relationship_data
    )

    if relationship_error:
        return jsonify({"error": relationship_error}), status_code

    try:
        for field, value in data.items():
            setattr(recovery, field, value)

        if data.get("recovery_status") == "running":
            if recovery.started_at is None:
                recovery.started_at = datetime.now(timezone.utc)

        if data.get("recovery_status") == "completed":
            if recovery.completed_at is None:
                recovery.completed_at = datetime.now(timezone.utc)

        db.session.commit()

        return jsonify({
            "message": "Recovery log updated successfully",
            "recovery": serialize_recovery(recovery)
        }), 200

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database operation failed"}), 500
