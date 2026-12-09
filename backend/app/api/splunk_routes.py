
import ipaddress
import hmac
import requests
from flask import Blueprint, current_app, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from app.api.errors import api_error
from app.extensions import db
from app.services.splunk_response_service import (
    InvalidSplunkAlert,
    SplunkSshResponseService,
)
from app.services.splunk_ingestion_service import SplunkIngestionService
from app.services.splunk_service import SplunkService


splunk_bp = Blueprint(
    "splunk",
    __name__,
    url_prefix="/api/splunk"
)


def handle_splunk_error(error):
    """Log the internal error without exposing sensitive details."""
    current_app.logger.exception(
        "Splunk API operation failed: %s",
        error
    )

    return api_error(
        "splunk_unavailable",
        "The Splunk operation could not be completed.",
        502,
    )


# Check Splunk connectivity
@splunk_bp.route("/connection", methods=["GET"])
def check_splunk_connection():
    try:
        result = SplunkService.check_connection()
        return jsonify(result), 200

    except (requests.RequestException, RuntimeError) as error:
        return handle_splunk_error(error)


# Create a Splunk search job
@splunk_bp.route("/search/jobs", methods=["POST"])
def create_splunk_search():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON object is required"
        }), 400

    search_query = data.get("search")

    if not isinstance(search_query, str) or not search_query.strip():
        return jsonify({
            "error": "A non-empty search query is required"
        }), 400

    try:
        result = SplunkService.create_search_job(search_query)

        return jsonify({
            "message": "Splunk search job created successfully",
            "search_job": result
        }), 202

    except ValueError:
        current_app.logger.exception("Splunk search request was rejected")
        return api_error(
            "invalid_splunk_request",
            "The Splunk request is invalid.",
            400,
        )

    except (requests.RequestException, RuntimeError) as error:
        return handle_splunk_error(error)


# Check the status of a Splunk search job
@splunk_bp.route("/search/jobs/<string:sid>", methods=["GET"])
def get_splunk_search_status(sid):
    try:
        result = SplunkService.get_search_job(sid)

        return jsonify({
            "search_job": result
        }), 200

    except ValueError:
        current_app.logger.exception("Splunk job status request was rejected")
        return api_error(
            "invalid_splunk_request",
            "The Splunk request is invalid.",
            400,
        )

    except (requests.RequestException, RuntimeError) as error:
        return handle_splunk_error(error)


# Retrieve results from a Splunk search job
@splunk_bp.route(
    "/search/jobs/<string:sid>/results",
    methods=["GET"]
)
def get_splunk_search_results(sid):
    count_value = request.args.get("count", "100")

    try:
        count = int(count_value)
    except (TypeError, ValueError):
        return jsonify({
            "error": "count must be a valid integer"
        }), 400

    if not 1 <= count <= 1000:
        return jsonify({
            "error": "count must be between 1 and 1000"
        }), 400

    try:
        results = SplunkService.get_search_results(
            sid,
            count=count
        )

        return jsonify({
            "sid": sid,
            "total": len(results),
            "results": results
        }), 200

    except ValueError:
        current_app.logger.exception("Splunk results request was rejected")
        return api_error(
            "invalid_splunk_request",
            "The Splunk request is invalid.",
            400,
        )

    except (requests.RequestException, RuntimeError) as error:
        return handle_splunk_error(error)


@splunk_bp.route(
    "/search/jobs/<string:sid>/ingest",
    methods=["POST"]
)
def ingest_splunk_search_results(sid):
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON object is required"
        }), 400

    attack_run_id = data.get("attack_run_id")
    if (
        isinstance(attack_run_id, bool)
        or not isinstance(attack_run_id, int)
        or attack_run_id <= 0
    ):
        return jsonify({
            "error": "attack_run_id must be a positive integer"
        }), 400

    count = data.get("count", 100)
    if (
        isinstance(count, bool)
        or not isinstance(count, int)
        or not 1 <= count <= 1000
    ):
        return jsonify({
            "error": "count must be an integer between 1 and 1000"
        }), 400

    try:
        result = SplunkIngestionService.ingest_search_results(
            sid=sid,
            attack_run_id=attack_run_id,
            count=count,
        )
    except ValueError:
        current_app.logger.exception("Splunk ingestion request was rejected")
        return api_error(
            "invalid_splunk_request",
            "The Splunk request is invalid.",
            400,
        )
    except LookupError:
        current_app.logger.exception("Splunk ingestion resource was not found")
        return api_error(
            "resource_not_found",
            "The requested resource was not found.",
            404,
        )
    except (requests.RequestException, RuntimeError) as error:
        return handle_splunk_error(error)

    return jsonify({
        "message": "Splunk search results processed",
        "ingestion": result,
    }), 200


@splunk_bp.route(
    "/alerts/ssh-invalid-user",
    methods=["POST"]
)
def handle_ssh_invalid_user_alert():
    remote_addr = request.remote_addr
    try:
        is_loopback = (
            remote_addr is not None
            and ipaddress.ip_address(remote_addr).is_loopback
        )
    except ValueError:
        is_loopback = False

    if not is_loopback:
        return jsonify({
            "error": "Alert callbacks are available only locally"
        }), 403

    expected_token = current_app.config.get("SPLUNK_WEBHOOK_TOKEN")
    if not isinstance(expected_token, str) or len(expected_token) < 32:
        return api_error(
            "webhook_auth_unavailable",
            "Webhook authentication is not configured.",
            503,
        )
    provided_token = request.headers.get(
        "X-InfraSecure-Webhook-Token",
        "",
    )
    if not hmac.compare_digest(
        provided_token.encode("utf-8"),
        expected_token.encode("utf-8"),
    ):
        return api_error(
            "unauthorized",
            "A valid webhook authentication header is required.",
            401,
        )

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "A valid JSON object is required"}), 400

    try:
        response, outcome = SplunkSshResponseService.process_alert(payload)
    except InvalidSplunkAlert:
        current_app.logger.exception("Splunk alert payload was rejected")
        return api_error(
            "invalid_alert",
            "The alert request is invalid.",
            400,
        )
    except LookupError:
        current_app.logger.exception("Splunk alert resource was not found")
        return api_error(
            "resource_not_found",
            "The requested resource was not found.",
            404,
        )
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception(
            "Unable to persist the Splunk SSH response record"
        )
        return api_error(
            "database_error",
            "The response record could not be stored.",
            500,
        )

    status_code = 202 if outcome == "pending" else 200
    if outcome == "failed":
        status_code = 502

    return jsonify({
        "response_id": response.id,
        "outcome": outcome,
        "execution_status": response.execution_status,
        "action_executed": bool(
            (response.result_details or {}).get("action_executed")
        ),
    }), status_code
