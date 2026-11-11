
import requests
from flask import Blueprint, current_app, jsonify, request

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

    return jsonify({
        "error": "Unable to complete the Splunk operation"
    }), 502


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

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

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

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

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

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    except (requests.RequestException, RuntimeError) as error:
        return handle_splunk_error(error)
