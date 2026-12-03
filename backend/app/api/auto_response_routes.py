
from datetime import datetime, timezone
import math

from flask import Blueprint, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import AutoResponseLog, AttackRun, Evaluation, System


auto_response_bp = Blueprint(
    "auto_responses",
    __name__,
    url_prefix="/api/auto-responses"
)


ALLOWED_STATUSES = {
    "pending",
    "running",
    "completed",
    "failed",
    "cancelled"
}


def serialize_response(response):
    return {
        "id": response.id,
        "attack_run_id": response.attack_run_id,
        "splunk_event_id": response.splunk_event_id,
        "evaluation_id": response.evaluation_id,
        "system_id": response.system_id,
        "response_type": response.response_type,
        "target": response.target,
        "action_description": response.action_description,
        "trigger_reason": response.trigger_reason,
        "confidence_score": response.confidence_score,
        "execution_status": response.execution_status,
        "is_reversible": response.is_reversible,
        "executed_at": (
            response.executed_at.isoformat()
            if response.executed_at else None
        ),
        "completed_at": (
            response.completed_at.isoformat()
            if response.completed_at else None
        ),
        "result_details": response.result_details,
        "created_at": (
            response.created_at.isoformat()
            if response.created_at else None
        )
    }


def validate_optional_string(data, field):
    value = data.get(field)

    if value is not None and not isinstance(value, str):
        return f"{field} must be a string or null"

    return None


def validate_optional_datetime(data, field):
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


def validate_response_data(data, creating=True):
    if not isinstance(data, dict):
        return None, "Request body must be a JSON object"

    if creating:
        required_fields = [
            "attack_run_id",
            "system_id",
            "response_type"
        ]

        for field in required_fields:
            if field not in data:
                return None, f"{field} is required"

    validated = {}

    # Required relationship IDs
    for field in ["attack_run_id", "system_id"]:
        if field in data:
            value = data[field]

            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                return None, f"{field} must be a positive integer"

            validated[field] = value

    # Optional evaluation ID
    if "evaluation_id" in data:
        value = data["evaluation_id"]

        if value is not None:
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                return None, "evaluation_id must be a positive integer or null"

        validated["evaluation_id"] = value

    # Response type
    if "response_type" in data:
        value = data["response_type"]

        if not isinstance(value, str) or not value.strip():
            return None, "response_type must be a non-empty string"

        validated["response_type"] = value.strip()

    # Optional string fields
    for field in [
        "target",
        "action_description",
        "trigger_reason"
    ]:
        if field in data:
            error = validate_optional_string(data, field)

            if error:
                return None, error

            value = data[field]
            validated[field] = value.strip() if isinstance(value, str) else None

    # Confidence score
    if "confidence_score" in data:
        value = data["confidence_score"]

        if value is not None:
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
            ):
                return None, "confidence_score must be a finite number or null"

            if not 0 <= value <= 1:
                return None, "confidence_score must be between 0 and 1"

        validated["confidence_score"] = value

    # Execution status
    if "execution_status" in data:
        value = data["execution_status"]

        if not isinstance(value, str) or value not in ALLOWED_STATUSES:
            return None, (
                "execution_status must be one of: "
                + ", ".join(sorted(ALLOWED_STATUSES))
            )

        validated["execution_status"] = value

    # Reversibility
    if "is_reversible" in data:
        value = data["is_reversible"]

        if not isinstance(value, bool):
            return None, "is_reversible must be a boolean"

        validated["is_reversible"] = value

    # Execution timestamps
    for field in ["executed_at", "completed_at"]:
        if field in data:
            parsed, error = validate_optional_datetime(data, field)

            if error:
                return None, error

            validated[field] = parsed

    # Result details
    if "result_details" in data:
        value = data["result_details"]

        if value is not None and not isinstance(value, dict):
            return None, "result_details must be an object or null"

        if (
            isinstance(value, dict)
            and "action_executed" in value
            and value["action_executed"] is not False
        ):
            return None, (
                "Only the verified response executor can record an executed action"
            )

        validated["result_details"] = value

    if validated.get("execution_status", "pending") != "pending":
        return None, (
            "Execution status is controlled by the verified response executor"
        )

    if any(
        validated.get(field) is not None
        for field in ("executed_at", "completed_at")
    ):
        return None, (
            "Execution timestamps are controlled by the verified response executor"
        )

    return validated, None


def validate_relationships(data):
    attack_run_id = data.get("attack_run_id")
    attack_run = None

    if attack_run_id is not None:
        attack_run = db.session.get(AttackRun, attack_run_id)

        if not attack_run:
            return None, "Attack run not found", 404

    system_id = data.get("system_id")
    system = db.session.get(System, system_id)

    if not system:
        return None, "System not found", 404

    if attack_run and attack_run.system_id != system.id:
        return None, "System does not belong to the specified attack run", 400

    evaluation_id = data.get("evaluation_id")

    if evaluation_id is not None:
        evaluation = db.session.get(Evaluation, evaluation_id)

        if not evaluation:
            return None, "Evaluation not found", 404

        if not attack_run or evaluation.attack_run_id != attack_run.id:
            return None, "Evaluation does not belong to the specified attack run", 400

    return attack_run, None, None


@auto_response_bp.route("/", methods=["POST"])
def create_auto_response():
    data, error = validate_response_data(request.get_json(silent=True))

    if error:
        return jsonify({"error": error}), 400

    _, relationship_error, status_code = validate_relationships(data)

    if relationship_error:
        return jsonify({"error": relationship_error}), status_code

    try:
        response = AutoResponseLog(**data)

        db.session.add(response)
        db.session.commit()

        return jsonify({
            "message": "Auto-response log created successfully",
            "response": serialize_response(response)
        }), 201

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database operation failed"}), 500


@auto_response_bp.route("/", methods=["GET"])
def get_auto_responses():
    try:
        responses = AutoResponseLog.query.order_by(
            AutoResponseLog.id.desc()
        ).all()

        return jsonify({
            "total": len(responses),
            "responses": [
                serialize_response(response)
                for response in responses
            ]
        }), 200

    except SQLAlchemyError:
        return jsonify({"error": "Database operation failed"}), 500


@auto_response_bp.route("/<int:response_id>", methods=["GET"])
def get_auto_response(response_id):
    response = db.session.get(AutoResponseLog, response_id)

    if not response:
        return jsonify({"error": "Auto-response log not found"}), 404

    return jsonify(serialize_response(response)), 200


@auto_response_bp.route("/attack-run/<int:attack_run_id>", methods=["GET"])
def get_responses_by_attack_run(attack_run_id):
    if not db.session.get(AttackRun, attack_run_id):
        return jsonify({"error": "Attack run not found"}), 404

    responses = AutoResponseLog.query.filter_by(
        attack_run_id=attack_run_id
    ).all()

    return jsonify({
        "total": len(responses),
        "responses": [
            serialize_response(response)
            for response in responses
        ]
    }), 200


@auto_response_bp.route("/system/<int:system_id>", methods=["GET"])
def get_responses_by_system(system_id):
    if not db.session.get(System, system_id):
        return jsonify({"error": "System not found"}), 404

    responses = AutoResponseLog.query.filter_by(
        system_id=system_id
    ).all()

    return jsonify({
        "total": len(responses),
        "responses": [
            serialize_response(response)
            for response in responses
        ]
    }), 200


@auto_response_bp.route("/evaluation/<int:evaluation_id>", methods=["GET"])
def get_responses_by_evaluation(evaluation_id):
    if not db.session.get(Evaluation, evaluation_id):
        return jsonify({"error": "Evaluation not found"}), 404

    responses = AutoResponseLog.query.filter_by(
        evaluation_id=evaluation_id
    ).all()

    return jsonify({
        "total": len(responses),
        "responses": [
            serialize_response(response)
            for response in responses
        ]
    }), 200


@auto_response_bp.route("/<int:response_id>", methods=["PUT"])
def update_auto_response(response_id):
    response = db.session.get(AutoResponseLog, response_id)

    if not response:
        return jsonify({"error": "Auto-response log not found"}), 404

    data, error = validate_response_data(
        request.get_json(silent=True),
        creating=False
    )

    if error:
        return jsonify({"error": error}), 400

    relationship_data = {
        "attack_run_id": data.get("attack_run_id", response.attack_run_id),
        "system_id": data.get("system_id", response.system_id),
        "evaluation_id": data.get("evaluation_id", response.evaluation_id)
    }

    _, relationship_error, status_code = validate_relationships(
        relationship_data
    )

    if relationship_error:
        return jsonify({"error": relationship_error}), status_code

    try:
        for field, value in data.items():
            setattr(response, field, value)

        if data.get("execution_status") == "completed":
            if response.completed_at is None:
                response.completed_at = datetime.now(timezone.utc)

        db.session.commit()

        return jsonify({
            "message": "Auto-response log updated successfully",
            "response": serialize_response(response)
        }), 200

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database operation failed"}), 500
