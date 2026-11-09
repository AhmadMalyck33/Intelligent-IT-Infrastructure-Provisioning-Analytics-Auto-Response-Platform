
from flask import Blueprint, request, jsonify
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import AttackRun, System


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
        "execution_status": attack_run.execution_status,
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
        execution_status=data.get("execution_status", "pending"),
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

    allowed_fields = [
        "technique_id",
        "technique_name",
        "attack_name",
        "execution_status",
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
