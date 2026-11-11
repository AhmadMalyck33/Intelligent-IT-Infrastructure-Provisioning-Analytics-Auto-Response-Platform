
from datetime import datetime

from flask import Blueprint, request, jsonify
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import LogSample, AttackRun


log_sample_bp = Blueprint(
    "log_samples",
    __name__,
    url_prefix="/api/log-samples"
)


def log_sample_to_dict(log_sample):
    return {
        "id": log_sample.id,
        "attack_run_id": log_sample.attack_run_id,
        "source": log_sample.source,
        "event_type": log_sample.event_type,
        "log_level": log_sample.log_level,
        "raw_log": log_sample.raw_log,
        "parsed_data": log_sample.parsed_data,
        "timestamp": (
            log_sample.timestamp.isoformat()
            if log_sample.timestamp else None
        ),
        "created_at": (
            log_sample.created_at.isoformat()
            if log_sample.created_at else None
        )
    }


# Create a new log sample
@log_sample_bp.route("/", methods=["POST"])
def create_log_sample():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON object is required"
        }), 400

    required_fields = [
        "attack_run_id",
        "source",
        "raw_log"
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

    for field in ["source", "raw_log"]:
        if (
            not isinstance(data[field], str)
            or not data[field].strip()
        ):
            return jsonify({
                "error": f"{field} must be a non-empty string"
            }), 400

    for field in ["event_type", "log_level"]:
        if field in data and data[field] is not None:
            if not isinstance(data[field], str):
                return jsonify({
                    "error": f"{field} must be a string"
                }), 400

    if "parsed_data" in data and data["parsed_data"] is not None:
        if not isinstance(data["parsed_data"], dict):
            return jsonify({
                "error": "parsed_data must be a JSON object"
            }), 400

    # Validate optional original event timestamp
    event_timestamp = None

    if "timestamp" in data and data["timestamp"] is not None:
        if not isinstance(data["timestamp"], str):
            return jsonify({
                "error": "timestamp must be an ISO 8601 string"
            }), 400

        try:
            event_timestamp = datetime.fromisoformat(
                data["timestamp"].replace("Z", "+00:00")
            )

            if event_timestamp.tzinfo is None:
                return jsonify({
                    "error": "timestamp must include a timezone"
                }), 400

        except ValueError:
            return jsonify({
                "error": "timestamp must be a valid ISO 8601 datetime"
            }), 400

    # Verify the related attack run exists
    attack_run = db.session.get(
        AttackRun,
        data["attack_run_id"]
    )

    if attack_run is None:
        return jsonify({
            "error": "Attack run not found"
        }), 404

    # Create log sample
    log_sample = LogSample(
        attack_run_id=data["attack_run_id"],
        source=data["source"].strip(),
        event_type=data.get("event_type"),
        log_level=data.get("log_level"),
        raw_log=data["raw_log"].strip(),
        parsed_data=data.get("parsed_data"),
        **(
            {"timestamp": event_timestamp}
            if event_timestamp is not None
            else {}
        )
    )

    try:
        db.session.add(log_sample)
        db.session.commit()

        return jsonify({
            "message": "Log sample created successfully",
            "log_sample": log_sample_to_dict(log_sample)
        }), 201

    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({
            "error": "Unable to create log sample"
        }), 500


# Retrieve all log samples
@log_sample_bp.route("/", methods=["GET"])
def get_log_samples():
    log_samples = LogSample.query.order_by(
        LogSample.id.asc()
    ).all()

    return jsonify({
        "total": len(log_samples),
        "log_samples": [
            log_sample_to_dict(log)
            for log in log_samples
        ]
    }), 200


# Retrieve one log sample
@log_sample_bp.route("/<int:log_sample_id>", methods=["GET"])
def get_log_sample(log_sample_id):
    log_sample = db.session.get(
        LogSample,
        log_sample_id
    )

    if log_sample is None:
        return jsonify({
            "error": "Log sample not found"
        }), 404

    return jsonify({
        "log_sample": log_sample_to_dict(log_sample)
    }), 200


# Retrieve log samples for a specific attack run
@log_sample_bp.route(
    "/attack-run/<int:attack_run_id>",
    methods=["GET"]
)
def get_logs_by_attack_run(attack_run_id):
    attack_run = db.session.get(
        AttackRun,
        attack_run_id
    )

    if attack_run is None:
        return jsonify({
            "error": "Attack run not found"
        }), 404

    log_samples = LogSample.query.filter_by(
        attack_run_id=attack_run_id
    ).order_by(
        LogSample.id.asc()
    ).all()

    return jsonify({
        "attack_run_id": attack_run_id,
        "total": len(log_samples),
        "log_samples": [
            log_sample_to_dict(log)
            for log in log_samples
        ]
    }), 200