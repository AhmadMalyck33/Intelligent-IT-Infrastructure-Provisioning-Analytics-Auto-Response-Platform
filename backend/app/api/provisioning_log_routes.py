import ipaddress
import re
import uuid

from flask import Blueprint, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import ProvisioningLog, System


provisioning_log_bp = Blueprint(
    "provisioning_logs",
    __name__,
    url_prefix="/api/provisioning-logs",
)

ALLOWED_STATUSES = {"started", "succeeded", "failed", "skipped"}
SAFE_MACHINE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
SAFE_STEP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,119}$")
INTERRUPTIBLE_PROVISIONING_STEPS = (
    "preflight",
    "capacity-recheck",
    "vm-ownership-check",
    "vagrant-up",
    "vm-resume-verification",
    "vm-resume",
    "test-account-password",
    "ansible-configuration",
    "vm-verification",
    "recovery-baseline",
    "dashboard-registration",
    "cleanup",
)
SENSITIVE_ASSIGNMENT = re.compile(
    r"\b(password|token|secret|private[_ -]?key|authorization)\b\s*[:=]",
    re.IGNORECASE,
)


def _serialize(log):
    return {
        "id": log.id,
        "execution_id": log.execution_id,
        "system_id": log.system_id,
        "machine_name": log.machine_name,
        "step_name": log.step_name,
        "status": log.status,
        "attempt": log.attempt,
        "message": log.message,
        "error_type": log.error_type,
        "created_at": log.created_at.isoformat() if log.created_at else None,
    }


def _is_loopback_request():
    try:
        address = ipaddress.ip_address(request.remote_addr)
    except (TypeError, ValueError):
        return False
    return address.is_loopback


@provisioning_log_bp.route("/reconcile", methods=["POST"])
def reconcile_interrupted_provisioning_logs():
    if not _is_loopback_request():
        return jsonify({"error": "Provisioning logs accept local clients only"}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    execution_id = data.get("execution_id")
    try:
        parsed_execution_id = uuid.UUID(execution_id)
    except (AttributeError, TypeError, ValueError):
        return jsonify({"error": "execution_id must be a UUID"}), 400
    if str(parsed_execution_id) != execution_id:
        return jsonify({"error": "execution_id must be a canonical UUID"}), 400

    interrupted_logs = ProvisioningLog.query.filter(
        ProvisioningLog.status == "started",
        ProvisioningLog.execution_id != execution_id,
        ProvisioningLog.step_name.in_(INTERRUPTIBLE_PROVISIONING_STEPS),
    ).with_for_update().all()
    for log in interrupted_logs:
        log.status = "failed"
        log.error_type = "ProvisioningInterrupted"
        detail = (
            "Previous provisioner exited before this stage reported a "
            "terminal status; verify the VM before retrying."
        )
        log.message = f"{log.message or ''} {detail}".strip()[:500]

    try:
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Unable to reconcile interrupted provisioning logs"}), 500

    return jsonify({"reconciled": len(interrupted_logs)}), 200


@provisioning_log_bp.route("/", methods=["POST"])
def create_provisioning_log():
    if not _is_loopback_request():
        return jsonify({"error": "Provisioning logs accept local clients only"}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    execution_id = data.get("execution_id")
    try:
        parsed_execution_id = uuid.UUID(execution_id)
    except (AttributeError, TypeError, ValueError):
        return jsonify({"error": "execution_id must be a UUID"}), 400
    if str(parsed_execution_id) != execution_id:
        return jsonify({"error": "execution_id must be a canonical UUID"}), 400

    machine_name = data.get("machine_name")
    if (
        not isinstance(machine_name, str)
        or SAFE_MACHINE_NAME.fullmatch(machine_name) is None
    ):
        return jsonify({"error": "machine_name is invalid"}), 400

    step_name = data.get("step_name")
    if (
        not isinstance(step_name, str)
        or SAFE_STEP_NAME.fullmatch(step_name) is None
    ):
        return jsonify({"error": "step_name is invalid"}), 400

    status = data.get("status")
    if not isinstance(status, str) or status not in ALLOWED_STATUSES:
        return jsonify({
            "error": "status must be started, succeeded, failed, or skipped",
        }), 400

    attempt = data.get("attempt", 1)
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        return jsonify({"error": "attempt must be a positive integer"}), 400

    message = data.get("message")
    if message is not None and (
        not isinstance(message, str)
        or len(message) > 500
        or SENSITIVE_ASSIGNMENT.search(message)
    ):
        return jsonify({
            "error": "message must be at most 500 characters and contain no secret assignments",
        }), 400

    error_type = data.get("error_type")
    if error_type is not None and (
        not isinstance(error_type, str)
        or re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,99}", error_type) is None
    ):
        return jsonify({"error": "error_type is invalid"}), 400

    system_id = data.get("system_id")
    if system_id is not None:
        if isinstance(system_id, bool) or not isinstance(system_id, int) or system_id <= 0:
            return jsonify({"error": "system_id must be a positive integer"}), 400
        if db.session.get(System, system_id) is None:
            return jsonify({"error": "System not found"}), 404

    log = ProvisioningLog(
        execution_id=str(parsed_execution_id),
        system_id=system_id,
        machine_name=machine_name,
        step_name=step_name,
        status=status,
        attempt=attempt,
        message=message.strip() if message else None,
        error_type=error_type,
    )
    try:
        db.session.add(log)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Unable to store provisioning log"}), 500

    return jsonify({"provisioning_log": _serialize(log)}), 201


@provisioning_log_bp.route("/", methods=["GET"])
def get_provisioning_logs():
    if not _is_loopback_request():
        return jsonify({"error": "Provisioning logs accept local clients only"}), 403

    execution_id = request.args.get("execution_id")
    query = ProvisioningLog.query
    if execution_id is not None:
        try:
            execution_id = str(uuid.UUID(execution_id))
        except (TypeError, ValueError):
            return jsonify({"error": "execution_id must be a UUID"}), 400
        query = query.filter_by(execution_id=execution_id)

    total = query.count()
    logs = query.order_by(
        ProvisioningLog.created_at.asc(),
        ProvisioningLog.id.asc(),
    ).limit(500).all()
    return jsonify({
        "total": total,
        "returned": len(logs),
        "provisioning_logs": [_serialize(log) for log in logs],
    }), 200
