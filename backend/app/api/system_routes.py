
import ipaddress

from flask import Blueprint, request, jsonify
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import System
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
