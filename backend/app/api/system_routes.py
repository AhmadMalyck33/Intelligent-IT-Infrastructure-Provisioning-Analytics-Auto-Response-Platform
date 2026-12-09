
import uuid
import re
from datetime import datetime, timezone
import ipaddress

from flask import Blueprint, current_app, request, jsonify
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.api.errors import api_error
from app.extensions import db
from app.models import ProvisioningLog, System
from app.services.managed_vm_service import (
    ManagedVMConflict,
    ManagedVMError,
    destroy_managed_vm,
    inspect_managed_vm_destruction,
    start_managed_vm_provisioner,
)
from app.services.system_monitor_service import refresh_registered_systems


system_bp = Blueprint("systems", __name__, url_prefix="/api/systems")
_MONITORING_STATE_KEY = "_monitoring"


def system_to_dict(system):
    configuration_state = system.configuration_state
    if not isinstance(configuration_state, dict):
        configuration_state = {}

    monitoring_state = configuration_state.get(_MONITORING_STATE_KEY, {})
    if not isinstance(monitoring_state, dict):
        monitoring_state = {}

    visible_configuration_state = dict(configuration_state)
    visible_configuration_state.pop(_MONITORING_STATE_KEY, None)

    return {
        "id": system.id,
        "name": system.name,
        "hostname": system.hostname,
        "ip_address": system.ip_address,
        "os_type": system.os_type,
        "environment": system.environment,
        "status": system.status,
        "connectivity_status": monitoring_state.get(
            "connectivity_status",
            "unknown",
        ),
        "connectivity_detail": monitoring_state.get("detail"),
        "last_checked_at": monitoring_state.get("last_checked_at"),
        "last_successful_check_at": monitoring_state.get(
            "last_successful_check_at"
        ),
        "configuration_state": visible_configuration_state,
        "last_evaluated_at": (
            system.last_evaluated_at.isoformat()
            if system.last_evaluated_at else None
        ),
        "created_at": system.created_at.isoformat(),
        "updated_at": system.updated_at.isoformat()
    }


# Register a new system
@system_bp.route("/", methods=["POST"])
def create_system():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "A valid JSON object is required"}), 400

    name = data.get("name")

    if not isinstance(name, str) or not name.strip():
        return jsonify({"error": "System name is required"}), 400

    configuration_state = data.get("configuration_state", {})

    if not isinstance(configuration_state, dict):
        return jsonify({
            "error": "configuration_state must be a JSON object"
        }), 400

    if _MONITORING_STATE_KEY in configuration_state:
        return jsonify({
            "error": "configuration_state contains a reserved monitoring key"
        }), 400

    system = System(
        name=name.strip(),
        hostname=data.get("hostname"),
        ip_address=data.get("ip_address"),
        os_type=data.get("os_type"),
        environment=data.get("environment", "lab"),
        status=data.get("status", "unknown"),
        configuration_state=configuration_state
    )

    try:
        db.session.add(system)
        db.session.commit()

        return jsonify({
            "message": "System registered successfully",
            "system": system_to_dict(system)
        }), 201

    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": "A system with this name already exists"
        }), 409


# Register multiple systems in one atomic operation
@system_bp.route("/bulk", methods=["POST"])
def create_systems_bulk():
    data = request.get_json(silent=True)

    if not isinstance(data, list) or not data:
        return jsonify({
            "error": "A non-empty JSON array of systems is required"
        }), 400

    systems = []
    names = set()

    for index, system_data in enumerate(data):
        if not isinstance(system_data, dict):
            return jsonify({
                "error": f"System at index {index} must be a JSON object"
            }), 400

        name = system_data.get("name")

        if not isinstance(name, str) or not name.strip():
            return jsonify({
                "error": f"System name is required at index {index}"
            }), 400

        name = name.strip()

        if name in names:
            return jsonify({
                "error": f"Duplicate system name in request at index {index}"
            }), 409

        names.add(name)

        configuration_state = system_data.get("configuration_state", {})

        if not isinstance(configuration_state, dict):
            return jsonify({
                "error": (
                    "configuration_state must be a JSON object "
                    f"at index {index}"
                )
            }), 400

        if _MONITORING_STATE_KEY in configuration_state:
            return jsonify({
                "error": (
                    "configuration_state contains a reserved monitoring key "
                    f"at index {index}"
                )
            }), 400

        systems.append(System(
            name=name,
            hostname=system_data.get("hostname"),
            ip_address=system_data.get("ip_address"),
            os_type=system_data.get("os_type"),
            environment=system_data.get("environment", "lab"),
            status=system_data.get("status", "unknown"),
            configuration_state=configuration_state
        ))

    try:
        db.session.add_all(systems)
        db.session.commit()

        return jsonify({
            "message": f"{len(systems)} systems registered successfully",
            "total": len(systems),
            "systems": [system_to_dict(system) for system in systems]
        }), 201

    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": "A system with one or more names already exists"
        }), 409


# Get all registered systems
@system_bp.route("/", methods=["GET"])
def get_systems():
    systems = System.query.order_by(System.id.asc()).all()

    return jsonify({
        "total": len(systems),
        "systems": [system_to_dict(system) for system in systems]
    }), 200


# Refresh reachability for registered lab systems only.
@system_bp.route("/monitor", methods=["POST"])
def monitor_systems():
    try:
        requester = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return jsonify({"error": "Monitoring is available only locally"}), 403

    if not requester.is_loopback:
        return jsonify({"error": "Monitoring is available only locally"}), 403

    systems = System.query.order_by(System.id.asc()).all()
    counts = refresh_registered_systems(systems)
    db.session.commit()

    return jsonify({
        **counts,
        "systems": [system_to_dict(system) for system in systems],
    }), 200


# Get one system by ID
@system_bp.route("/<int:system_id>", methods=["GET"])
def get_system(system_id):
    system = db.session.get(System, system_id)

    if system is None:
        return jsonify({"error": "System not found"}), 404

    return jsonify({"system": system_to_dict(system)}), 200


# Update an existing system
@system_bp.route("/<int:system_id>", methods=["PUT"])
def update_system(system_id):
    system = db.session.get(System, system_id)

    if system is None:
        return jsonify({"error": "System not found"}), 404

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "A valid JSON object is required"}), 400

    allowed_fields = [
        "name",
        "hostname",
        "ip_address",
        "os_type",
        "environment",
        "status",
        "configuration_state"
    ]

    for field in allowed_fields:
        if field in data:
            value = data[field]

            if field == "name":
                if not isinstance(value, str) or not value.strip():
                    return jsonify({
                        "error": "System name must be a non-empty string"
                    }), 400
                value = value.strip()

            if field == "configuration_state":
                if not isinstance(value, dict):
                    return jsonify({
                        "error": "configuration_state must be a JSON object"
                    }), 400
                if _MONITORING_STATE_KEY in value:
                    return jsonify({
                        "error": (
                            "configuration_state contains a reserved "
                            "monitoring key"
                        )
                    }), 400

                current_configuration_state = system.configuration_state
                if (
                    isinstance(current_configuration_state, dict)
                    and _MONITORING_STATE_KEY in current_configuration_state
                ):
                    value = dict(value)
                    value[_MONITORING_STATE_KEY] = (
                        current_configuration_state[_MONITORING_STATE_KEY]
                    )

            setattr(system, field, value)

    try:
        db.session.commit()

        return jsonify({
            "message": "System updated successfully",
            "system": system_to_dict(system)
        }), 200

    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": "A system with this name already exists"
        }), 409


# Delete a system
@system_bp.route("/<int:system_id>", methods=["DELETE"])
def delete_system(system_id):
    system = db.session.get(System, system_id)

    if system is None:
        return jsonify({"error": "System not found"}), 404

    try:
        db.session.delete(system)
        db.session.commit()

        return jsonify({
            "message": "System deleted successfully"
        }), 200

    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": (
                "This system has associated attack, response, "
                "or recovery records and cannot be deleted."
            )
        }), 409


@system_bp.route("/virtual-machines/provision", methods=["POST"])
def provision_managed_virtual_machine():
    try:
        requester = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return jsonify({
            "error": "VM provisioning is available only locally"
        }), 403
    if not requester.is_loopback:
        return jsonify({
            "error": "VM provisioning is available only locally"
        }), 403

    try:
        start_managed_vm_provisioner()
    except ManagedVMError:
        current_app.logger.exception("Managed VM provisioning could not start")
        return api_error(
            "vm_provisioning_start_failed",
            "The local VM provisioner could not be started.",
            503,
        )

    return jsonify({
        "status": "started",
        "message": (
            "The guarded provisioner opened in PowerShell. Complete its "
            "password prompt there; after it verifies and registers the VM, "
            "refresh this dashboard."
        ),
    }), 202


@system_bp.route("/<int:system_id>/virtual-machine", methods=["DELETE"])
def destroy_registered_virtual_machine(system_id):
    try:
        requester = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return jsonify({"error": "VM destruction is available only locally"}), 403
    if not requester.is_loopback:
        return jsonify({"error": "VM destruction is available only locally"}), 403

    system = db.session.get(System, system_id)
    if system is None:
        return jsonify({"error": "System not found"}), 404

    configuration_state = system.configuration_state
    if not isinstance(configuration_state, dict):
        configuration_state = {}
    machine_name = configuration_state.get("vagrant_machine")
    if (
        configuration_state.get("managed_by") != "infrasecure-provisioner"
        or configuration_state.get("virtual_machine_state") == "destroyed"
        or not isinstance(machine_name, str)
        or re.fullmatch(r"target(?:0[2-9]|[1-6][0-9]|70)", machine_name) is None
        or system.ip_address != (
            f"192.168.56.{29 + int(machine_name.removeprefix('target'))}"
        )
    ):
        return jsonify({
            "error": "This system is not a registered, active InfraSecure-managed VM"
        }), 409

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "A valid JSON object is required"}), 400
    dry_run = data.get("dry_run", False)
    force_discard_evidence = data.get("force_discard_evidence", False)
    if not isinstance(dry_run, bool) or not isinstance(
        force_discard_evidence,
        bool,
    ):
        return jsonify({
            "error": "dry_run and force_discard_evidence must be booleans"
        }), 400

    if not dry_run:
        expected_confirmation = (
            f"DESTROY {machine_name} AND DISCARD RETAINED EVIDENCE"
            if force_discard_evidence
            else f"DESTROY {machine_name}"
        )
        if data.get("confirmation") != expected_confirmation:
            return jsonify({
                "error": (
                    "Confirmation must exactly match: "
                    f"{expected_confirmation}"
                )
            }), 400

    execution_id = str(uuid.uuid4())

    def record_checks(plan, include_started=False):
        for check in plan["checks"]:
            db.session.add(ProvisioningLog(
                execution_id=execution_id,
                system_id=system.id,
                machine_name=machine_name,
                step_name=f"vm-destroy-check-{check['name']}",
                status=check["status"],
                attempt=1,
                message=check["message"][:500],
                error_type=(
                    "VMDestructionPreflightFailed"
                    if check["status"] == "failed"
                    else None
                ),
            ))
        if include_started:
            db.session.add(ProvisioningLog(
                execution_id=execution_id,
                system_id=system.id,
                machine_name=machine_name,
                step_name="vm-destroy",
                status="started",
                attempt=1,
                message="Dashboard-confirmed VM destruction started",
            ))
        db.session.commit()

    if dry_run:
        try:
            plan = inspect_managed_vm_destruction(
                system,
                force_discard_evidence=force_discard_evidence,
            )
            record_checks(plan)
            db.session.add(ProvisioningLog(
                execution_id=execution_id,
                system_id=system.id,
                machine_name=machine_name,
                step_name="vm-destroy-dry-run",
                status="succeeded",
                attempt=1,
                message=(
                    "Dry run completed; no VM or evidence was destroyed"
                ),
            ))
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            return jsonify({"error": "Unable to record VM destruction checks"}), 500
        except ManagedVMError:
            current_app.logger.exception("Managed VM destruction preflight failed")
            return api_error(
                "vm_destruction_preflight_failed",
                "The managed virtual machine could not be inspected.",
                502,
            )

        return jsonify({
            "dry_run": True,
            **plan,
        }), 200

    try:
        plan = destroy_managed_vm(
            system,
            force_discard_evidence=force_discard_evidence,
            checks_callback=lambda result: record_checks(
                result,
                include_started=result["can_destroy"],
            ),
        )
    except ManagedVMConflict as error:
        return jsonify({
            "error": "vm_destruction_blocked",
            "message": str(error),
            "checks": error.plan["checks"],
            "retained_evidence_snapshots": (
                error.plan["retained_evidence_snapshots"]
            ),
            "blockers": [
                check["message"]
                for check in error.plan["checks"]
                if check["status"] == "failed"
            ],
        }), 409
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Unable to record VM destruction checks"}), 500
    except ManagedVMError:
        current_app.logger.exception("Managed VM destruction failed")
        db.session.add(ProvisioningLog(
            execution_id=execution_id,
            system_id=system.id,
            machine_name=machine_name,
            step_name="vm-destroy",
            status="failed",
            attempt=1,
            message="Vagrant could not destroy the managed VM",
            error_type="VMDestructionFailed",
        ))
        db.session.commit()
        return api_error(
            "vm_destruction_failed",
            "The managed virtual machine could not be destroyed.",
            502,
        )

    updated_configuration = dict(configuration_state)
    updated_configuration["virtual_machine_state"] = "destroyed"
    updated_configuration["destroyed_at"] = datetime.now(
        timezone.utc
    ).isoformat()
    system.configuration_state = updated_configuration
    system.status = "inactive"
    db.session.add(ProvisioningLog(
        execution_id=execution_id,
        system_id=system.id,
        machine_name=machine_name,
        step_name="vm-destroy",
        status="succeeded",
        attempt=1,
        message="Managed VM destroyed; system inventory and history retained",
    ))
    try:
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception(
            "VM %s was destroyed but its inventory status could not be updated",
            machine_name,
        )
        return jsonify({
            "error": (
                "The VM was destroyed, but its inventory record could not be "
                "updated. Refresh and contact the administrator."
            )
        }), 500

    return jsonify({
        "message": f"Destroyed managed VM {machine_name}; inventory history was retained",
        "system": system_to_dict(system),
        "checks": plan["checks"],
        "discarded_evidence_snapshots": (
            plan["retained_evidence_snapshots"]
            if force_discard_evidence
            else []
        ),
    }), 200
