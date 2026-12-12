
from datetime import datetime, timezone
import math

from flask import Blueprint, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import BaselineComparison, Evaluation


baseline_comparison_bp = Blueprint(
    "baseline_comparisons",
    __name__,
    url_prefix="/api/baseline-comparisons"
)


def serialize_comparison(comparison):
    details = comparison.comparison_details or {}
    baseline_kind = details.get("baseline_kind")
    if (
        baseline_kind is None
        and comparison.baseline_rule_name
        == "No-alert baseline (always negative)"
    ):
        baseline_kind = "sanity_check_only_legacy"

    return {
        "id": comparison.id,
        "evaluation_id": comparison.evaluation_id,
        "baseline_kind": baseline_kind,
        "baseline_rule_name": comparison.baseline_rule_name,
        "baseline_detection_query": comparison.baseline_detection_query,
        "baseline_detection_rate": comparison.baseline_detection_rate,
        "baseline_false_positive_rate": comparison.baseline_false_positive_rate,
        "baseline_time_to_detect": comparison.baseline_time_to_detect,
        "baseline_confidence_score": comparison.baseline_confidence_score,
        "detection_rate_difference": comparison.detection_rate_difference,
        "false_positive_rate_difference": comparison.false_positive_rate_difference,
        "time_to_detect_difference": comparison.time_to_detect_difference,
        "comparison_details": comparison.comparison_details,
        "compared_at": (
            comparison.compared_at.isoformat()
            if comparison.compared_at else None
        ),
        "created_at": (
            comparison.created_at.isoformat()
            if comparison.created_at else None
        )
    }


def validate_comparison_data(data, creating=False):
    if not isinstance(data, dict):
        return "Request body must be a JSON object"

    if creating:
        if "evaluation_id" not in data:
            return "evaluation_id is required"

        if (
            isinstance(data["evaluation_id"], bool)
            or not isinstance(data["evaluation_id"], int)
            or data["evaluation_id"] <= 0
        ):
            return "evaluation_id must be a positive integer"

        if "baseline_rule_name" not in data:
            return "baseline_rule_name is required"

    if "baseline_rule_name" in data:
        value = data["baseline_rule_name"]

        if not isinstance(value, str) or not value.strip():
            return "baseline_rule_name must be a non-empty string"

    if "baseline_detection_query" in data:
        value = data["baseline_detection_query"]

        if value is not None and not isinstance(value, str):
            return "baseline_detection_query must be a string or null"

    numeric_fields = [
        "baseline_detection_rate",
        "baseline_false_positive_rate",
        "baseline_confidence_score",
        "baseline_time_to_detect"
    ]

    for field in numeric_fields:
        if field not in data or data[field] is None:
            continue

        value = data[field]

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            return f"{field} must be a valid number"

        if field in [
            "baseline_detection_rate",
            "baseline_false_positive_rate",
            "baseline_confidence_score"
        ]:
            if not 0 <= value <= 1:
                return f"{field} must be between 0 and 1"

        if field == "baseline_time_to_detect" and value < 0:
            return "baseline_time_to_detect cannot be negative"

    if "comparison_details" in data:
        details = data["comparison_details"]

        if details is not None and not isinstance(details, dict):
            return "comparison_details must be a JSON object or null"

    return None


def calculate_differences(comparison, evaluation):
    comparison.detection_rate_difference = (
        evaluation.detection_rate - comparison.baseline_detection_rate
    )

    comparison.false_positive_rate_difference = (
        evaluation.false_positive_rate
        - comparison.baseline_false_positive_rate
    )

    if (
        evaluation.time_to_detect is not None
        and comparison.baseline_time_to_detect is not None
    ):
        comparison.time_to_detect_difference = (
            evaluation.time_to_detect
            - comparison.baseline_time_to_detect
        )
    else:
        comparison.time_to_detect_difference = None


# CREATE BASELINE COMPARISON
@baseline_comparison_bp.route("/", methods=["POST"])
def create_comparison():
    data = request.get_json(silent=True)

    error = validate_comparison_data(data, creating=True)

    if error:
        return jsonify({"error": error}), 400

    evaluation = db.session.get(Evaluation, data["evaluation_id"])

    if not evaluation:
        return jsonify({"error": "Evaluation not found"}), 404

    try:
        comparison = BaselineComparison(
            evaluation_id=data["evaluation_id"],
            baseline_rule_name=data["baseline_rule_name"].strip(),
            baseline_detection_query=data.get("baseline_detection_query"),
            baseline_detection_rate=data.get("baseline_detection_rate", 0.0),
            baseline_false_positive_rate=data.get(
                "baseline_false_positive_rate", 0.0
            ),
            baseline_time_to_detect=data.get("baseline_time_to_detect"),
            baseline_confidence_score=data.get(
                "baseline_confidence_score", 0.0
            ),
            comparison_details=data.get("comparison_details"),
            compared_at=datetime.now(timezone.utc)
        )

        calculate_differences(comparison, evaluation)

        db.session.add(comparison)
        db.session.commit()

        return jsonify({
            "message": "Baseline comparison created successfully",
            "comparison": serialize_comparison(comparison)
        }), 201

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({
            "error": "Database error while creating baseline comparison"
        }), 500


# GET ALL COMPARISONS
@baseline_comparison_bp.route("/", methods=["GET"])
def get_comparisons():
    try:
        comparisons = BaselineComparison.query.order_by(
            BaselineComparison.id.desc()
        ).all()

        return jsonify({
            "total": len(comparisons),
            "comparisons": [
                serialize_comparison(item) for item in comparisons
            ]
        }), 200

    except SQLAlchemyError:
        return jsonify({
            "error": "Database error while retrieving comparisons"
        }), 500


# GET ONE COMPARISON
@baseline_comparison_bp.route("/<int:comparison_id>", methods=["GET"])
def get_comparison(comparison_id):
    comparison = db.session.get(BaselineComparison, comparison_id)

    if not comparison:
        return jsonify({"error": "Baseline comparison not found"}), 404

    return jsonify({
        "comparison": serialize_comparison(comparison)
    }), 200


# GET COMPARISONS BY EVALUATION
@baseline_comparison_bp.route(
    "/evaluation/<int:evaluation_id>",
    methods=["GET"]
)
def get_comparisons_by_evaluation(evaluation_id):
    evaluation = db.session.get(Evaluation, evaluation_id)

    if not evaluation:
        return jsonify({"error": "Evaluation not found"}), 404

    comparisons = BaselineComparison.query.filter_by(
        evaluation_id=evaluation_id
    ).order_by(BaselineComparison.id.desc()).all()

    return jsonify({
        "evaluation_id": evaluation_id,
        "total": len(comparisons),
        "comparisons": [
            serialize_comparison(item) for item in comparisons
        ]
    }), 200


# UPDATE COMPARISON
@baseline_comparison_bp.route(
    "/<int:comparison_id>",
    methods=["PUT"]
)
def update_comparison(comparison_id):
    comparison = db.session.get(BaselineComparison, comparison_id)

    if not comparison:
        return jsonify({"error": "Baseline comparison not found"}), 404

    data = request.get_json(silent=True)

    error = validate_comparison_data(data)

    if error:
        return jsonify({"error": error}), 400

    allowed_fields = [
        "baseline_rule_name",
        "baseline_detection_query",
        "baseline_detection_rate",
        "baseline_false_positive_rate",
        "baseline_time_to_detect",
        "baseline_confidence_score",
        "comparison_details"
    ]

    try:
        for field in allowed_fields:
            if field in data:
                value = data[field]

                if field == "baseline_rule_name":
                    value = value.strip()

                setattr(comparison, field, value)

        evaluation = db.session.get(
            Evaluation,
            comparison.evaluation_id
        )

        calculate_differences(comparison, evaluation)
        comparison.compared_at = datetime.now(timezone.utc)

        db.session.commit()

        return jsonify({
            "message": "Baseline comparison updated successfully",
            "comparison": serialize_comparison(comparison)
        }), 200

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({
            "error": "Database error while updating comparison"
        }), 500
