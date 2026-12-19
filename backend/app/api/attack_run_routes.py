
import ipaddress
import subprocess
from datetime import datetime, timezone

from flask import Blueprint, current_app, request, jsonify, url_for
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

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
from app.services.attack_run_worker import (
    run_attack_inline,
    submit_attack_run,
)
from app.services.attack_run_snapshot_service import (
    AttackRunSnapshotService,
    AttackSnapshotError,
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

    wait_option = request.args.get("wait", "false").casefold()
    if wait_option not in {"true", "false"}:
        return jsonify({"error": "wait must be true or false"}), 400
    wait_for_completion = wait_option == "true"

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
        target = resolve_simulation_target(system)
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
        attack_run = AttackSimulationService.prepare_attack_run(
            system,
            scenario,
        )
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Could not create pending attack run")
        return api_error(
            "attack_run_creation_failed",
            "The controlled simulation could not be queued.",
            500,
        )

    if wait_for_completion:
        try:
            result = run_attack_inline(
                system,
                attack_run,
                scenario,
                target.virtualbox_name,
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
        except Exception:
            current_app.logger.exception(
                "Controlled simulation worker failed for attack run %s",
                attack_run.id,
            )
            db.session.rollback()
            attack_run = db.session.get(AttackRun, attack_run.id)
            if attack_run is not None and attack_run.execution_status in {
                "pending",
                "running",
            }:
                attack_run.execution_status = "failed"
                attack_run.failure_reason = "worker_error"
                attack_run.evidence_status = "execution_unverified"
                attack_run.completed_at = datetime.now(timezone.utc)
                attack_run.evidence_details = {
                    **(attack_run.evidence_details or {}),
                    "verification_status": "execution_unverified",
                    "worker_status": "crashed",
                }
                db.session.commit()
            return api_error(
                "simulation_failed",
                "The controlled simulation could not be completed.",
                502,
            )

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

    app = current_app._get_current_object()
    accepted_attack_run = attack_run_to_dict(attack_run)
    status_url = url_for(
        "attack_runs.get_attack_run_status",
        attack_run_id=attack_run.id,
    )
    try:
        submit_attack_run(
            app,
            attack_run.id,
            system.id,
            scenario,
            target.virtualbox_name,
        )
    except RuntimeError:
        attack_run.execution_status = "failed"
        attack_run.failure_reason = "worker_error"
        attack_run.completed_at = datetime.now(timezone.utc)
        attack_run.evidence_status = "execution_unverified"
        attack_run.evidence_details = {
            **(attack_run.evidence_details or {}),
            "verification_status": "execution_unverified",
            "worker_status": "unavailable",
        }
        db.session.commit()
        return api_error(
            "attack_run_worker_unavailable",
            "The controlled simulation worker is unavailable.",
            503,
        )

    return jsonify({
        "message": "The controlled simulation was accepted for execution.",
        "attack_run": accepted_attack_run,
        "status_url": status_url,
    }), 202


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


@attack_run_bp.route("/<int:attack_run_id>/status", methods=["GET"])
def get_attack_run_status(attack_run_id):
    try:
        requester = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return jsonify({
            "error": "Simulation status is available only locally"
        }), 403
    if not requester.is_loopback:
        return jsonify({
            "error": "Simulation status is available only locally"
        }), 403

    attack_run = db.session.get(AttackRun, attack_run_id)
    if attack_run is None:
        return jsonify({"error": "Attack run not found"}), 404

    recovery = RecoveryLog.query.filter_by(
        attack_run_id=attack_run.id,
    ).order_by(RecoveryLog.id.desc()).first()
    return jsonify({
        "status": attack_run.execution_status,
        "failure_reason": attack_run.failure_reason,
        "attack_run": attack_run_to_dict(attack_run),
        "recovery": recovery_to_dict(recovery),
    }), 200


# Force cleanup for a stuck VM after a failed simulation snapshot/recovery.
@attack_run_bp.route(
    "/system/<int:system_id>/force-cleanup", methods=["POST"]
)
def force_cleanup_vm(system_id):
    system = db.session.get(System, system_id)

    if system is None:
        return jsonify({"error": "Target system not found"}), 404

    try:
        target = resolve_simulation_target(system)
    except UnsupportedSimulationTarget as error:
        return api_error(
            "unsupported_simulation_target",
            str(error),
            403,
        )

    stuck_recovery = RecoveryLog.query.filter_by(
        system_id=system.id,
        recovery_status="running",
    ).order_by(RecoveryLog.started_at.desc()).first()

    if stuck_recovery is None:
        return jsonify({
            "message": "No stuck recovery found for this system.",
            "cleaned_up": False,
        }), 200

    try:
        AttackRunSnapshotService._restore_snapshot(
            {
                "target": target,
                "recovery": stuck_recovery,
                "original_vm_state": (
                    (stuck_recovery.recovery_details or {}).get(
                        "original_vm_state",
                        "running",
                    )
                ),
                "snapshot_name": stuck_recovery.snapshot_identifier,
                "snapshot_uuid": None,
                "snapshot_created": bool(
                    stuck_recovery.snapshot_identifier
                ),
                "snapshot_present": bool(
                    stuck_recovery.snapshot_identifier
                ),
                "marker_path": (
                    f"/home/vagrant/.infrasecure-restore-check-{stuck_recovery.id}"
                ),
                "marker_created": False,
                "restoration_executed": False,
            },
            verify_marker=False,
        )
        AttackRunSnapshotService._restore_power_state(
            {
                "target": target,
                "original_vm_state": (
                    (stuck_recovery.recovery_details or {}).get(
                        "original_vm_state",
                        "running",
                    )
                ),
            }
        )
    except (OSError, subprocess.SubprocessError, AttackSnapshotError):
        current_app.logger.exception(
            "Force cleanup failed for system %s", system_id
        )
        return api_error(
            "force_cleanup_failed",
            "Force cleanup could not complete. Check VirtualBox/Vagrant state manually.",
            502,
        )

    stuck_recovery.recovery_status = "failed"
    stuck_recovery.completed_at = datetime.now(timezone.utc)
    details = dict(stuck_recovery.recovery_details or {})
    details["restoration_executed"] = True
    details["post_restore_verified"] = False
    details["force_cleaned_up"] = True
    stuck_recovery.recovery_details = details
    db.session.commit()

    return jsonify({
        "message": "Force cleanup completed. The VM was restored to its original power state.",
        "cleaned_up": True,
        "recovery_id": stuck_recovery.id,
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
