from flask import Blueprint, current_app, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from app.api.errors import api_error
from app.api.baseline_comparison_routes import serialize_comparison
from app.extensions import db
from app.models import Evaluation, AttackRun, AIRule
from app.services.evaluation_service import (
    BaselineRuleConfigurationError,
    EvaluationWorkflowService,
    InvalidEvaluationDataset,
    SplunkEvaluationError,
)


evaluation_bp = Blueprint(
    "evaluations",
    __name__,
    url_prefix="/api/evaluations"
)


def serialize_evaluation(evaluation):
    return {
        "id": evaluation.id,
        "attack_run_id": evaluation.attack_run_id,
        "ai_rule_id": evaluation.ai_rule_id,
        "detection_success": evaluation.detection_success,
        "detection_rate": evaluation.detection_rate,
        "false_positive_rate": evaluation.false_positive_rate,
        "time_to_detect": evaluation.time_to_detect,
        "confidence_score": evaluation.confidence_score,
        "evaluation_status": evaluation.evaluation_status,
        "evaluation_details": evaluation.evaluation_details,
        "evaluated_at": (
            evaluation.evaluated_at.isoformat()
            if evaluation.evaluated_at else None
        ),
        "created_at": (
            evaluation.created_at.isoformat()
            if evaluation.created_at else None
        )
    }


@evaluation_bp.route("/run-labeled", methods=["POST"])
def run_labeled_evaluation():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    rule_id = data.get("ai_rule_id")
    labeled_events = data.get("labeled_events")
    try:
        evaluation, comparisons = (
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule_id,
                labeled_events,
            )
        )
    except LookupError:
        current_app.logger.exception("Evaluation resource was not found")
        return api_error(
            "resource_not_found",
            "The requested resource was not found.",
            404,
        )
    except InvalidEvaluationDataset:
        current_app.logger.exception("Evaluation dataset was rejected")
        return api_error(
            "invalid_evaluation_dataset",
            "The evaluation data is invalid.",
            400,
        )
    except SplunkEvaluationError:
        current_app.logger.exception("Splunk evaluation searches failed")
        return api_error(
            "evaluation_failed",
            "The evaluation could not be completed.",
            502,
        )
    except BaselineRuleConfigurationError:
        current_app.logger.exception("Baseline rule catalogs are invalid")
        return api_error(
            "baseline_configuration_error",
            "The baseline comparison configuration is unavailable.",
            500,
        )
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Could not store evaluation results")
        return api_error(
            "database_error",
            "The evaluation results could not be stored.",
            500,
        )

    return jsonify({
        "message": "Labeled rule evaluation completed",
        "evaluation": serialize_evaluation(evaluation),
        "baseline_comparisons": [
            serialize_comparison(comparison)
            for comparison in comparisons
        ],
        "always_negative_sanity_check": (
            serialize_evaluation(evaluation)["evaluation_details"][
                "always_negative_sanity_check"
            ]
        ),
    }), 201


def validate_evaluation_data(data, creating=False):
    if not isinstance(data, dict):
        return "Request body must be a JSON object"

    if creating:
        required_fields = ["attack_run_id", "ai_rule_id"]

        for field in required_fields:
            if field not in data:
                return f"{field} is required"

        for field in required_fields:
            if isinstance(data[field], bool) or not isinstance(data[field], int):
                return f"{field} must be an integer"

            if data[field] <= 0:
                return f"{field} must be a positive integer"

    if "detection_success" in data:
        if not isinstance(data["detection_success"], bool):
            return "detection_success must be a boolean"

    # Rates and confidence are stored as normalized values from 0 to 1.
    for field in ["detection_rate", "false_positive_rate", "confidence_score"]:
        if field in data:
            value = data[field]
            if field == "confidence_score" and value is None:
                continue

            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return f"{field} must be a number"

            if not 0 <= value <= 1:
                return f"{field} must be between 0 and 1"

    if "time_to_detect" in data and data["time_to_detect"] is not None:
        value = data["time_to_detect"]

        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return "time_to_detect must be a number"

        if value < 0:
            return "time_to_detect cannot be negative"

    if "evaluation_status" in data:
        status = data["evaluation_status"]

        if not isinstance(status, str) or not status.strip():
            return "evaluation_status must be a non-empty string"

        if status not in ["pending", "completed", "failed"]:
            return "evaluation_status must be pending, completed, or failed"

    if "evaluation_details" in data:
        details = data["evaluation_details"]

        if details is not None and not isinstance(details, dict):
            return "evaluation_details must be a JSON object or null"

    return None


# CREATE EVALUATION
@evaluation_bp.route("/", methods=["POST"])
def create_evaluation():
    data = request.get_json(silent=True)

    error = validate_evaluation_data(data, creating=True)

    if error:
        return jsonify({"error": error}), 400
    if data.get("evaluation_status") == "completed":
        return jsonify({
            "error": (
                "Completed evaluations must be produced by the "
                "Splunk-backed workflow"
            ),
        }), 400

    attack_run = db.session.get(AttackRun, data["attack_run_id"])

    if not attack_run:
        return jsonify({"error": "Attack run not found"}), 404

    ai_rule = db.session.get(AIRule, data["ai_rule_id"])

    if not ai_rule:
        return jsonify({"error": "AI rule not found"}), 404

    if ai_rule.attack_run_id != attack_run.id:
        return jsonify({
            "error": "AI rule does not belong to the specified attack run"
        }), 400

    try:
        evaluation = Evaluation(
            attack_run_id=data["attack_run_id"],
            ai_rule_id=data["ai_rule_id"],
            detection_success=data.get("detection_success", False),
            detection_rate=data.get("detection_rate", 0.0),
            false_positive_rate=data.get("false_positive_rate", 0.0),
            time_to_detect=data.get("time_to_detect"),
            confidence_score=data.get("confidence_score"),
            evaluation_status=data.get("evaluation_status", "pending"),
            evaluation_details=data.get("evaluation_details")
        )

        db.session.add(evaluation)
        db.session.commit()

        return jsonify({
            "message": "Evaluation created successfully",
            "evaluation": serialize_evaluation(evaluation)
        }), 201

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database error while creating evaluation"}), 500


# GET ALL EVALUATIONS
@evaluation_bp.route("/", methods=["GET"])
def get_evaluations():
    try:
        evaluations = Evaluation.query.order_by(
            Evaluation.id.desc()
        ).all()

        return jsonify({
            "total": len(evaluations),
            "evaluations": [
                serialize_evaluation(item) for item in evaluations
            ]
        }), 200

    except SQLAlchemyError:
        return jsonify({"error": "Database error while retrieving evaluations"}), 500


# GET ONE EVALUATION
@evaluation_bp.route("/<int:evaluation_id>", methods=["GET"])
def get_evaluation(evaluation_id):
    evaluation = db.session.get(Evaluation, evaluation_id)

    if not evaluation:
        return jsonify({"error": "Evaluation not found"}), 404

    return jsonify({
        "evaluation": serialize_evaluation(evaluation)
    }), 200


# GET EVALUATIONS BY ATTACK RUN
@evaluation_bp.route("/attack-run/<int:attack_run_id>", methods=["GET"])
def get_evaluations_by_attack_run(attack_run_id):
    attack_run = db.session.get(AttackRun, attack_run_id)

    if not attack_run:
        return jsonify({"error": "Attack run not found"}), 404

    evaluations = Evaluation.query.filter_by(
        attack_run_id=attack_run_id
    ).order_by(Evaluation.id.desc()).all()

    return jsonify({
        "attack_run_id": attack_run_id,
        "total": len(evaluations),
        "evaluations": [
            serialize_evaluation(item) for item in evaluations
        ]
    }), 200


# GET EVALUATIONS BY AI RULE
@evaluation_bp.route("/ai-rule/<int:rule_id>", methods=["GET"])
def get_evaluations_by_ai_rule(rule_id):
    ai_rule = db.session.get(AIRule, rule_id)

    if not ai_rule:
        return jsonify({"error": "AI rule not found"}), 404

    evaluations = Evaluation.query.filter_by(
        ai_rule_id=rule_id
    ).order_by(Evaluation.id.desc()).all()

    return jsonify({
        "ai_rule_id": rule_id,
        "total": len(evaluations),
        "evaluations": [
            serialize_evaluation(item) for item in evaluations
        ]
    }), 200


# UPDATE EVALUATION
@evaluation_bp.route("/<int:evaluation_id>", methods=["PUT"])
def update_evaluation(evaluation_id):
    evaluation = db.session.get(Evaluation, evaluation_id)

    if not evaluation:
        return jsonify({"error": "Evaluation not found"}), 404

    data = request.get_json(silent=True)

    error = validate_evaluation_data(data)

    if error:
        return jsonify({"error": error}), 400
    if data.get("evaluation_status") == "completed":
        return jsonify({
            "error": (
                "Completed evaluations must be produced by the "
                "Splunk-backed workflow"
            ),
        }), 400
    if evaluation.evaluation_status == "completed":
        return jsonify({
            "error": "Completed evaluation evidence is immutable",
        }), 409

    allowed_fields = [
        "detection_success",
        "detection_rate",
        "false_positive_rate",
        "time_to_detect",
        "confidence_score",
        "evaluation_status",
        "evaluation_details"
    ]

    try:
        for field in allowed_fields:
            if field in data:
                setattr(evaluation, field, data[field])

        db.session.commit()

        return jsonify({
            "message": "Evaluation updated successfully",
            "evaluation": serialize_evaluation(evaluation)
        }), 200

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database error while updating evaluation"}), 500