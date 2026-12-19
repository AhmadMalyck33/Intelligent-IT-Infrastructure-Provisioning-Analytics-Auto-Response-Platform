
from flask import Blueprint, current_app, request, jsonify
from sqlalchemy.exc import SQLAlchemyError

from app.api.errors import api_error
from app.extensions import db
from app.models import AIRule, AttackRun, LogSample
from app.services.ai_detection_service import (
    AIAnalysisService,
    InvalidAnalysisEvent,
    SplunkRuleValidationError,
)
from app.services.ollama_service import OllamaError, OllamaService
from app.services.smollm2_classifier_service import (
    ARTIFACT_TYPE as LORA_ARTIFACT_TYPE,
    ARTIFACT_VERSION as LORA_ARTIFACT_VERSION,
    CLASSIFICATION_HEAD_ARTIFACT_TYPE,
    CLASSIFICATION_HEAD_ARTIFACT_VERSION,
    MODEL_ID as SMOLLM2_MODEL_ID,
    MODEL_REVISION as SMOLLM2_MODEL_REVISION,
    NAIVE_BAYES_ARTIFACT_TYPE,
    NAIVE_BAYES_ARTIFACT_VERSION,
    SmolLM2ClassifierService,
    ClassifierError,
)
from sqlalchemy.orm.attributes import flag_modified


ai_rule_bp = Blueprint(
    "ai_rules",
    __name__,
    url_prefix="/api/ai-rules"
)


ALLOWED_RULE_STATUSES = {
    "candidate",
    "validated",
    "approved",
    "rejected",
    "archived",
}


def _attack_run_summary(ai_rule):
    attack_run = ai_rule.attack_run
    if attack_run is None:
        return {
            "attack_name": None,
            "technique_id": None,
            "technique_name": None,
        }
    return {
        "attack_name": attack_run.attack_name,
        "technique_id": attack_run.technique_id,
        "technique_name": attack_run.technique_name,
    }


def ai_rule_to_dict(ai_rule):
    return {
        "id": ai_rule.id,
        "attack_run_id": ai_rule.attack_run_id,
        "rule_name": ai_rule.rule_name,
        "rule_type": ai_rule.rule_type,
        "detection_query": ai_rule.detection_query,
        "explanation": ai_rule.explanation,
        "remediation": ai_rule.remediation,
        "source_log_sample_id": ai_rule.source_log_sample_id,
        "analysis_result": ai_rule.analysis_result,
        "generated_by": ai_rule.generated_by,
        "model_name": ai_rule.model_name,
        "status": ai_rule.status,
        "created_at": (
            ai_rule.created_at.isoformat()
            if ai_rule.created_at else None
        ),
        **_attack_run_summary(ai_rule),
    }


@ai_rule_bp.route("/model-status", methods=["GET"])
def get_ollama_model_status():
    try:
        status = OllamaService.get_status()
        return jsonify(_with_model_architecture(status)), 200
    except OllamaError:
        current_app.logger.exception("Could not check the local Ollama model")
        status = {
            "status": "unavailable",
            "configured_model": current_app.config.get("OLLAMA_MODEL"),
            "model_available": False,
            "available_models": [],
            "error": "ai_service_unavailable",
            "message": "The local AI service is unavailable.",
        }
        return jsonify(_with_model_architecture(status)), 503


def _with_model_architecture(ollama_status):
    configured_model = ollama_status.get(
        "configured_model",
        current_app.config.get("OLLAMA_MODEL"),
    )
    model_available = ollama_status.get("model_available") is True
    generator_status = (
        "available"
        if model_available
        else "not_installed"
        if ollama_status.get("status") != "unavailable"
        else "unavailable"
    )
    return {
        **ollama_status,
        "models": {
            "operational_rule_generator": {
                "model_name": configured_model,
                "model_revision": None,
                "artifact_type": "ollama_local_model",
                "artifact_version": None,
                "status": generator_status,
                "role": "candidate_rule_generation",
            },
            "optional_advisory_classifier": {
                **SmolLM2ClassifierService.model_status(),
                "role": "advisory_event_classification",
            },
            "offline_classification_head": {
                "model_name": SMOLLM2_MODEL_ID,
                "model_revision": SMOLLM2_MODEL_REVISION,
                "artifact_type": CLASSIFICATION_HEAD_ARTIFACT_TYPE,
                "artifact_version": CLASSIFICATION_HEAD_ARTIFACT_VERSION,
                "status": "offline_not_served",
                "role": "research_only",
                "architecture": (
                    "Frozen SmolLM2 final-prompt-token features with separate "
                    "binary and conditional-category linear heads."
                ),
                "feature_extraction": (
                    "Last non-padding final-layer hidden state at the "
                    "assistant generation prefix."
                ),
            },
            "offline_naive_bayes": {
                "model_name": "Multinomial Naive Bayes",
                "model_revision": None,
                "artifact_type": NAIVE_BAYES_ARTIFACT_TYPE,
                "artifact_version": NAIVE_BAYES_ARTIFACT_VERSION,
                "status": "offline_not_served",
                "role": "research_baseline",
            },
            "offline_lora_experiment": {
                "model_name": SMOLLM2_MODEL_ID,
                "model_revision": SMOLLM2_MODEL_REVISION,
                "artifact_type": LORA_ARTIFACT_TYPE,
                "artifact_version": LORA_ARTIFACT_VERSION,
                "status": "offline_training_experiment",
                "role": "research_only",
                "note": (
                    "The optional application classifier is a PEFT LoRA "
                    "adapter, not the separate frozen classification head."
                ),
            },
        },
    }


@ai_rule_bp.route("/classify-event", methods=["POST"])
def classify_log_event():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return api_error(
            "invalid_request",
            "A valid JSON object is required.",
            400,
        )

    sample_id = data.get("log_sample_id")
    if (
        isinstance(sample_id, bool)
        or not isinstance(sample_id, int)
        or sample_id <= 0
    ):
        return api_error(
            "invalid_log_sample",
            "log_sample_id must be a positive integer.",
            400,
        )

    sample = db.session.get(LogSample, sample_id)
    if sample is None:
        return api_error(
            "resource_not_found",
            "Log sample not found.",
            404,
        )

    try:
        _, evidence = AIAnalysisService.load_advisory_evidence(sample_id)
        result = SmolLM2ClassifierService.score_log_sample(
            sample,
            evidence["message"],
        )
    except LookupError:
        return api_error(
            "resource_not_found",
            "The log sample's attack run or system was not found.",
            404,
        )
    except InvalidAnalysisEvent as error:
        return api_error(
            "invalid_analysis_event",
            str(error),
            422,
        )
    except ClassifierError as error:
        result = SmolLM2ClassifierService.unavailable_result(error.code)
    except SQLAlchemyError:
        db.session.rollback()
        return api_error(
            "database_error",
            "The advisory classifier result could not be stored.",
            500,
        )

    parsed_data = (
        dict(sample.parsed_data)
        if isinstance(sample.parsed_data, dict)
        else {}
    )
    parsed_data["advisory_classifier"] = result
    sample.parsed_data = parsed_data
    flag_modified(sample, "parsed_data")
    try:
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return api_error(
            "database_error",
            "The advisory classifier result could not be stored.",
            500,
        )

    return jsonify({"classifier": result}), 200


@ai_rule_bp.route("/analyze-event", methods=["POST"])
def analyze_log_event():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "A valid JSON object is required"}), 400

    sample_id = data.get("log_sample_id")
    if (
        isinstance(sample_id, bool)
        or not isinstance(sample_id, int)
        or sample_id <= 0
    ):
        return jsonify({
            "error": "log_sample_id must be a positive integer",
        }), 400

    try:
        analysis, created = AIAnalysisService.analyze_log_sample(sample_id)
    except LookupError:
        current_app.logger.exception("AI analysis resource was not found")
        return api_error(
            "resource_not_found",
            "The requested resource was not found.",
            404,
        )
    except InvalidAnalysisEvent:
        current_app.logger.exception("AI analysis event was rejected")
        return api_error(
            "invalid_analysis_event",
            "The event could not be analyzed.",
            422,
        )
    except OllamaError:
        current_app.logger.exception("Local Ollama inference failed")
        return api_error(
            "ai_service_unavailable",
            "The local AI service is unavailable.",
            503,
        )
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Could not store the AI analysis")
        return api_error(
            "database_error",
            "The AI analysis could not be stored.",
            500,
        )

    return jsonify({
        "analysis": analysis,
        "created": created,
    }), 201 if created else 200


@ai_rule_bp.route("/<int:rule_id>/validate", methods=["POST"])
def validate_generated_rule(rule_id):
    try:
        result = AIAnalysisService.validate_saved_rule(rule_id)
        return jsonify({"validation": result}), 200
    except LookupError:
        current_app.logger.exception("AI rule validation resource not found")
        return api_error(
            "resource_not_found",
            "The requested resource was not found.",
            404,
        )
    except InvalidAnalysisEvent as error:
        current_app.logger.exception("AI rule validation evidence was rejected")
        return api_error(
            "invalid_analysis_event",
            str(error),
            422,
        )
    except SplunkRuleValidationError:
        current_app.logger.exception("Splunk rule validation failed")
        return api_error(
            "rule_validation_failed",
            "The generated rule could not be validated.",
            502,
        )
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception(
            "Could not store AI rule validation evidence"
        )
        return api_error(
            "database_error",
            "The rule validation result could not be stored.",
            500,
        )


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

            elif field == "status":
                if value not in ALLOWED_RULE_STATUSES:
                    return jsonify({
                        "error": (
                            f"status must be one of: "
                            f'{", ".join(sorted(ALLOWED_RULE_STATUSES))}'
                        )
                    }), 400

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
