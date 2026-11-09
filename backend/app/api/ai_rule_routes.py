
from flask import Blueprint, request, jsonify
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import AIRule, AttackRun


ai_rule_bp = Blueprint(
    "ai_rules",
    __name__,
    url_prefix="/api/ai-rules"
)


def ai_rule_to_dict(ai_rule):
    return {
        "id": ai_rule.id,
        "attack_run_id": ai_rule.attack_run_id,
        "rule_name": ai_rule.rule_name,
        "rule_type": ai_rule.rule_type,
        "detection_query": ai_rule.detection_query,
        "explanation": ai_rule.explanation,
        "generated_by": ai_rule.generated_by,
        "model_name": ai_rule.model_name,
        "status": ai_rule.status,
        "created_at": (
            ai_rule.created_at.isoformat()
            if ai_rule.created_at else None
        )
    }


# Create a new AI detection rule
@ai_rule_bp.route("/", methods=["POST"])
def create_ai_rule():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON object is required"
        }), 400

    required_fields = [
        "attack_run_id",
        "rule_name",
        "rule_type",
        "detection_query"
    ]

    for field in required_fields:
        if field not in data or data[field] is None:
            return jsonify({
                "error": f"{field} is required"
            }), 400

    if (
        isinstance(data["attack_run_id"], bool)
        or not isinstance(data["attack_run_id"], int)
    ):
        return jsonify({
            "error": "attack_run_id must be an integer"
        }), 400

    string_fields = [
        "rule_name",
        "rule_type",
        "detection_query"
    ]

    for field in string_fields:
        if (
            not isinstance(data[field], str)
            or not data[field].strip()
        ):
            return jsonify({
                "error": f"{field} must be a non-empty string"
            }), 400

    optional_string_fields = [
        "explanation",
        "generated_by",
        "model_name",
        "status"
    ]

    for field in optional_string_fields:
        if field in data and data[field] is not None:
            if not isinstance(data[field], str):
                return jsonify({
                    "error": f"{field} must be a string"
                }), 400

    attack_run = db.session.get(
        AttackRun,
        data["attack_run_id"]
    )

    if attack_run is None:
        return jsonify({
            "error": "Attack run not found"
        }), 404

    ai_rule = AIRule(
        attack_run_id=data["attack_run_id"],
        rule_name=data["rule_name"].strip(),
        rule_type=data["rule_type"].strip(),
        detection_query=data["detection_query"].strip(),
        explanation=data.get("explanation"),
        generated_by=data.get("generated_by") or "Ollama",
        model_name=data.get("model_name"),
        status=data.get("status") or "candidate"
    )

    try:
        db.session.add(ai_rule)
        db.session.commit()

        return jsonify({
            "message": "AI detection rule created successfully",
            "ai_rule": ai_rule_to_dict(ai_rule)
        }), 201

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({
            "error": "Unable to create AI detection rule"
        }), 500


# Retrieve all AI detection rules
@ai_rule_bp.route("/", methods=["GET"])
def get_ai_rules():
    ai_rules = AIRule.query.order_by(
        AIRule.id.asc()
    ).all()

    return jsonify({
        "total": len(ai_rules),
        "ai_rules": [
            ai_rule_to_dict(rule)
            for rule in ai_rules
        ]
    }), 200


# Retrieve one AI detection rule
@ai_rule_bp.route("/<int:rule_id>", methods=["GET"])
def get_ai_rule(rule_id):
    ai_rule = db.session.get(
        AIRule,
        rule_id
    )

    if ai_rule is None:
        return jsonify({
            "error": "AI detection rule not found"
        }), 404

    return jsonify({
        "ai_rule": ai_rule_to_dict(ai_rule)
    }), 200


# Retrieve AI rules belonging to a specific attack run
@ai_rule_bp.route(
    "/attack-run/<int:attack_run_id>",
    methods=["GET"]
)
def get_ai_rules_by_attack_run(attack_run_id):
    attack_run = db.session.get(
        AttackRun,
        attack_run_id
    )

    if attack_run is None:
        return jsonify({
            "error": "Attack run not found"
        }), 404

    ai_rules = AIRule.query.filter_by(
        attack_run_id=attack_run_id
    ).order_by(
        AIRule.id.asc()
    ).all()

    return jsonify({
        "attack_run_id": attack_run_id,
        "total": len(ai_rules),
        "ai_rules": [
            ai_rule_to_dict(rule)
            for rule in ai_rules
        ]
    }), 200


# Update an AI detection rule
@ai_rule_bp.route("/<int:rule_id>", methods=["PUT"])
def update_ai_rule(rule_id):
    ai_rule = db.session.get(
        AIRule,
        rule_id
    )

    if ai_rule is None:
        return jsonify({
            "error": "AI detection rule not found"
        }), 404

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON object is required"
        }), 400

    allowed_fields = [
        "rule_name",
        "rule_type",
        "detection_query",
        "explanation",
        "generated_by",
        "model_name",
        "status"
    ]

    for field in allowed_fields:
        if field in data:
            value = data[field]

            if field in [
                "rule_name",
                "rule_type",
                "detection_query"
            ]:
                if not isinstance(value, str) or not value.strip():
                    return jsonify({
                        "error": f"{field} must be a non-empty string"
                    }), 400

                value = value.strip()

            elif value is not None and not isinstance(value, str):
                return jsonify({
                    "error": f"{field} must be a string"
                }), 400

            setattr(ai_rule, field, value)

    try:
        db.session.commit()

        return jsonify({
            "message": "AI detection rule updated successfully",
            "ai_rule": ai_rule_to_dict(ai_rule)
        }), 200

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({
            "error": "Unable to update AI detection rule"
        }), 500
