
from flask import Blueprint, request, jsonify
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import System


system_bp = Blueprint("systems", __name__, url_prefix="/api/systems")


def system_to_dict(system):
    return {
        "id": system.id,
        "name": system.name,
        "hostname": system.hostname,
        "ip_address": system.ip_address,
        "os_type": system.os_type,
        "environment": system.environment,
        "status": system.status,
        "configuration_state": system.configuration_state,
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


# Get all registered systems
@system_bp.route("/", methods=["GET"])
def get_systems():
    systems = System.query.order_by(System.id.asc()).all()

    return jsonify({
        "total": len(systems),
        "systems": [system_to_dict(system) for system in systems]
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
