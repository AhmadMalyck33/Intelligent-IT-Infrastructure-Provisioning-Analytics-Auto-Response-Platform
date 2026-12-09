
import ipaddress

from flask import Blueprint, current_app, request, jsonify
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.api.errors import api_error
from app.models import AttackRun, RecoveryLog, System
from app.services.attack_simulation_service import (
    AttackSimulationError,
    AttackSimulationService,
)
from app.services.simulation_target_service import (
    UnsupportedSimulationTarget,
    resolve_simulation_target,
)


attack_run_bp = Blueprint(
    "attack_runs",
    __name__,
    url_prefix="/api/attack-runs"
)


def attack_run_to_dict(attack_run):
    return {
        "id": attack_run.id,
        "system_id": attack_run.system_id,
        "technique_id": attack_run.technique_id,
        "technique_name": attack_run.technique_name,
        "attack_name": attack_run.attack_name,
        "test_name": attack_run.test_name,
        "execution_status": attack_run.execution_status,
        "failure_reason": attack_run.failure_reason,
        "execution_id": attack_run.execution_id,
        "evidence_status": attack_run.evidence_status,
        "evidence_details": attack_run.evidence_details,
        "started_at": (
            attack_run.started_at.isoformat()
            if attack_run.started_at else None
        ),
        "completed_at": (
            attack_run.completed_at.isoformat()
            if attack_run.completed_at else None
        ),
        "source_ip": attack_run.source_ip,
        "description": attack_run.description,
        "created_at": attack_run.created_at.isoformat()
    }


def recovery_to_dict(recovery):
    if recovery is None:
        return None

    return {
        "id": recovery.id,
        "recovery_status": recovery.recovery_status,
        "snapshot_identifier": recovery.snapshot_identifier,
        "recovery_details": recovery.recovery_details,
    }


def recovery_summary_to_dict(recovery):
    if recovery is None:
        return None

    return {
        "id": recovery.id,
        "recovery_status": recovery.recovery_status,
    }


# Create a new attack run record
@attack_run_bp.route("/", methods=["POST"])
def create_attack_run():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON object is required"
        }), 400

    required_fields = [
        "system_id",
        "technique_id",
        "technique_name"
    ]

    for field in required_fields:
        if field not in data or data[field] is None:
            return jsonify({
                "error": f"{field} is required"
            }), 400

    if (
        isinstance(data["system_id"], bool)
        or not isinstance(data["system_id"], int)
    ):
        return jsonify({
            "error": "system_id must be an integer"
        }), 400

    for field in ["technique_id", "technique_name"]:
        if (
            not isinstance(data[field], str)
            or not data[field].strip()
        ):
            return jsonify({
                "error": f"{field} must be a non-empty string"
            }), 400

    if "test_name" in data and (
        not isinstance(data["test_name"], str)
        or not data["test_name"].strip()
        or len(data["test_name"]) > 120
    ):
        return jsonify({
            "error": "test_name must be a non-empty string of at most 120 characters"
        }), 400

    if data.get("execution_status", "pending") != "pending":
        return jsonify({
            "error": (
                "Only verified simulation execution can change "
                "execution_status."
            )
        }), 400

    system = db.session.get(System, data["system_id"])

    if system is None:
        return jsonify({
            "error": "Target system not found"
        }), 404

    attack_run = AttackRun(
        system_id=data["system_id"],
        technique_id=data["technique_id"].strip(),
        technique_name=data["technique_name"].strip(),
        attack_name=data.get("attack_name"),
        test_name=(
            data["test_name"].strip()
            if "test_name" in data
            else None
        ),
        execution_status="pending",
        source_ip=data.get("source_ip"),
        description=data.get("description")
    )

    try:
        db.session.add(attack_run)
        db.session.commit()

        return jsonify({
            "message": "Attack run record created successfully",
            "attack_run": attack_run_to_dict(attack_run)
        }), 201

    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": "Unable to create attack run record"
        }), 400


@attack_run_bp.route("/simulate", methods=["POST"])
def run_controlled_simulation():
    try:
        requester = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return jsonify({
            "error": "Simulation execution is available only locally"
        }), 403

    if not requester.is_loopback:
        return jsonify({
            "error": "Simulation execution is available only locally"
        }), 403

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON object is required"
        }), 400

    system_id = data.get("system_id")

    if (
        isinstance(system_id, bool)
        or not isinstance(system_id, int)
    ):
        return jsonify({
            "error": "system_id must be an integer"
        }), 400

    scenario = data.get("scenario")

    if (
        not isinstance(scenario, str)
        or scenario not in (
            AttackSimulationService.SUPPORTED_SCENARIOS
            | {AttackSimulationService.SSH_AUTH_SCENARIO}
        )
    ):
        return jsonify({
            "error": "The requested controlled simulation is not supported"
        }), 400

    system = db.session.get(System, system_id)

    if system is None:
        return jsonify({
            "error": "Target system not found"
        }), 404

    try:
        resolve_simulation_target(system)
    except UnsupportedSimulationTarget:
        current_app.logger.exception("Unsupported simulation target")
        return api_error(
            "unsupported_simulation_target",
            "The selected target is not supported.",
            403,
        )

    active_recovery = RecoveryLog.query.filter_by(
        system_id=system.id,
        recovery_status="running",
    ).order_by(RecoveryLog.started_at.desc()).first()
    if active_recovery is not None:
        return jsonify({
            "error": (
                "A previous simulation is still restoring this VM. "
                "Wait for recovery to finish before starting another run."
            ),
            "recovery_id": active_recovery.id,
            "recovery": recovery_summary_to_dict(active_recovery),
        }), 409

    try:
        if scenario == AttackSimulationService.SSH_AUTH_SCENARIO:
            result = AttackSimulationService.run_single_ssh_auth_failure(system)
        else:
            result = AttackSimulationService.run_technique_scenario(
                system,
                scenario,
            )
    except AttackSimulationError as error:
        current_app.logger.exception(
            "Controlled simulation failed for attack run %s",
            error.attack_run.id,
        )
        return jsonify({
            "error": "simulation_failed",
            "message": "The controlled simulation could not be completed.",
            "attack_run": attack_run_to_dict(error.attack_run),
            "failure_reason": error.attack_run.failure_reason,
            "recovery_id": error.recovery_id,
            "recovery": recovery_summary_to_dict(error.recovery),
        }), 502

    recovery = result["recovery"]
    return jsonify({
        "message": (
            "Scenario execution completed and automatic restoration finished."
        ),
        "attack_run": attack_run_to_dict(result["attack_run"]),
        "logs_collected": len(result["log_samples"]),
        "splunk_delivery": result["splunk_delivery"],
        "evidence": result["evidence_details"],
        "recovery": recovery_to_dict(recovery),
    }), 201


# Retrieve all attack runs
@attack_run_bp.route("/", methods=["GET"])
def get_attack_runs():
    attack_runs = AttackRun.query.order_by(
        AttackRun.id.asc()
    ).all()

    return jsonify({
        "total": len(attack_runs),
        "attack_runs": [
            attack_run_to_dict(run)
            for run in attack_runs
        ]
    }), 200


# Retrieve one attack run
@attack_run_bp.route("/<int:attack_run_id>", methods=["GET"])
def get_attack_run(attack_run_id):
    attack_run = db.session.get(
        AttackRun,
        attack_run_id
    )

    if attack_run is None:
        return jsonify({
            "error": "Attack run not found"
        }), 404

    return jsonify({
        "attack_run": attack_run_to_dict(attack_run)
    }), 200


# Update an attack run
@attack_run_bp.route("/<int:attack_run_id>", methods=["PUT"])
def update_attack_run(attack_run_id):
    attack_run = db.session.get(
        AttackRun,
        attack_run_id
    )

    if attack_run is None:
        return jsonify({
            "error": "Attack run not found"
        }), 404

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON object is required"
        }), 400

    if "execution_status" in data:
        return jsonify({
            "error": (
                "Only verified simulation execution can change "
                "execution_status."
            )
        }), 400

    allowed_fields = [
        "technique_id",
        "technique_name",
        "attack_name",
        "test_name",
        "source_ip",
        "description"
    ]

    for field in allowed_fields:
        if field in data:
            value = data[field]

            if field in ["technique_id", "technique_name"]:
                if not isinstance(value, str) or not value.strip():
                    return jsonify({
                        "error": f"{field} must be a non-empty string"
                    }), 400

                value = value.strip()
            elif field == "test_name":
                if (
                    value is not None
                    and (
                        not isinstance(value, str)
                        or not value.strip()
                        or len(value) > 120
                    )
                ):
                    return jsonify({
                        "error": (
                            "test_name must be null or a non-empty string "
                            "of at most 120 characters"
                        )
                    }), 400

                if isinstance(value, str):
                    value = value.strip()

            setattr(attack_run, field, value)

    try:
        db.session.commit()

        return jsonify({
            "message": "Attack run updated successfully",
            "attack_run": attack_run_to_dict(attack_run)
        }), 200

    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": "Unable to update attack run"
        }), 400


# Delete an attack run without dependent records
@attack_run_bp.route("/<int:attack_run_id>", methods=["DELETE"])
def delete_attack_run(attack_run_id):
    attack_run = db.session.get(
        AttackRun,
        attack_run_id
    )

    if attack_run is None:
        return jsonify({
            "error": "Attack run not found"
        }), 404

    try:
        db.session.delete(attack_run)
        db.session.commit()

        return jsonify({
            "message": "Attack run deleted successfully"
        }), 200

    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": (
                "This attack run has associated logs, AI rules, "
                "evaluations, response, or recovery records "
                "and cannot be deleted."
            )
        }), 409
