
import logging
import hmac
import json
import math
import re
import threading
import uuid
from time import monotonic

from flask import Flask, current_app, g, has_app_context, jsonify, request
from flask_cors import CORS
from sqlalchemy import text
from urllib.parse import unquote_plus
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from app.core.config import Config
from app.api.errors import api_error
from app.extensions import db, migrate

# API blueprint imports
from app.api.system_routes import system_bp
from app.api.attack_run_routes import attack_run_bp
from app.api.log_sample_routes import log_sample_bp
from app.api.ai_rule_routes import ai_rule_bp
from app.api.evaluation_routes import evaluation_bp
from app.api.baseline_comparison_routes import baseline_comparison_bp
from app.api.auto_response_routes import auto_response_bp
from app.api.recovery_routes import recovery_bp
from app.api.splunk_routes import splunk_bp
from app.api.results_routes import results_bp
from app.api.provisioning_log_routes import provisioning_log_bp


SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:password|passphrase|api[_ -]?key|webhook[_ -]?token|"
    r"token|secret)\b[\"']?\s*[:=]\s*[\"']?)([^,\s;\"'}]+)"
)
AUTHORIZATION_ASSIGNMENT = re.compile(
    r"(?im)(\bauthorization\s*[:=]\s*)([^\r\n,;]+)"
)
LOG_CREDENTIAL_CONFIG_KEYS = (
    "SECRET_KEY",
    "INFRASECURE_API_KEY",
    "SPLUNK_WEBHOOK_TOKEN",
    "SPLUNK_HEC_TOKEN",
    "SPLUNK_REST_USERNAME",
    "SPLUNK_REST_PASSWORD",
    "DB_USER",
    "DB_PASSWORD",
)


class SecretRedactingFilter(logging.Filter):
    def filter(self, record):
        secrets = []
        if has_app_context():
            for key in LOG_CREDENTIAL_CONFIG_KEYS:
                value = str(current_app.config.get(key) or "")
                if len(value) >= 4:
                    secrets.append(value)
                    decoded = unquote_plus(value)
                    if decoded and decoded != value:
                        secrets.append(decoded)

        def redact(value):
            for secret in sorted(secrets, key=len, reverse=True):
                value = value.replace(secret, "[REDACTED]")
            value = SENSITIVE_ASSIGNMENT.sub(r"\1[REDACTED]", value)
            return AUTHORIZATION_ASSIGNMENT.sub(r"\1[REDACTED]", value)

        record.msg = redact(record.getMessage())
        record.args = ()
        if record.exc_info:
            record.exc_text = redact(
                logging.Formatter().formatException(record.exc_info)
            )
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        return True


def create_app(test_config=None):
    app = Flask(__name__)

    # Load normal application configuration
    app.config.from_object(Config)

    # Allow the local dashboard to communicate with the Flask API
    dashboard_origins = [
        "http://127.0.0.1:5500",
        "http://127.0.0.1:5501",
    ]
    CORS(
        app,
        allow_headers=["Content-Type", "X-API-Key"],
        expose_headers=["X-Request-ID"],
        resources={
            r"/api/*": {
                "origins": dashboard_origins
            },
            r"/health": {
                "origins": dashboard_origins
            }
        }
    )

    # Override configuration when running automated tests
    if test_config is not None:
        app.config.update(test_config)

    secret_key = app.config.get("SECRET_KEY")
    if (
        not isinstance(secret_key, str)
        or not secret_key.strip()
        or secret_key != secret_key.strip()
        or secret_key.strip() == "replace_with_a_private_random_value"
        or (not app.testing and len(secret_key) < 32)
    ):
        raise RuntimeError(
            "SECRET_KEY must be a private, non-example value of at least "
            "32 characters."
        )

    api_key = app.config.get("INFRASECURE_API_KEY")
    if (
        not isinstance(api_key, str)
        or not api_key.strip()
        or api_key != api_key.strip()
        or api_key.strip() == "replace_with_a_private_random_api_key"
        or (not app.testing and len(api_key) < 32)
    ):
        raise RuntimeError(
            "INFRASECURE_API_KEY must be a private value of at least "
            "32 characters."
        )

    webhook_token = app.config.get("SPLUNK_WEBHOOK_TOKEN")
    if webhook_token and (
        not isinstance(webhook_token, str)
        or len(webhook_token) < 32
        or webhook_token != webhook_token.strip()
        or webhook_token == "replace_with_a_private_random_webhook_token"
    ):
        raise RuntimeError(
            "SPLUNK_WEBHOOK_TOKEN must be at least 32 characters."
        )

    if not any(
        isinstance(log_filter, SecretRedactingFilter)
        for log_filter in app.logger.filters
    ):
        app.logger.addFilter(SecretRedactingFilter())

    rate_limit_state = {}
    rate_limit_lock = threading.Lock()

    @app.before_request
    def assign_request_id():
        g.request_id = uuid.uuid4().hex

    @app.before_request
    def require_api_key():
        if request.path.startswith("/api/") and request.method != "OPTIONS":
            provided_key = request.headers.get("X-API-Key", "")
            if not hmac.compare_digest(
                provided_key.encode("utf-8"),
                api_key.encode("utf-8"),
            ):
                return jsonify({
                    "error": "unauthorized",
                    "message": "A valid X-API-Key header is required.",
                }), 401

    @app.before_request
    def apply_api_rate_limit():
        if request.method == "OPTIONS" or request.url_rule is None:
            return None

        rule = app.config.get("API_RATE_LIMIT_RULES", {}).get((
            request.method,
            request.url_rule.rule,
        ))
        if rule is None:
            return None
        limit, period_seconds = rule
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit < 1
            or isinstance(period_seconds, bool)
            or not isinstance(period_seconds, int)
            or period_seconds < 1
        ):
            raise RuntimeError("API rate-limit configuration is invalid.")

        now = monotonic()
        client = request.remote_addr or "unknown"
        key = (client, request.method, request.url_rule.rule)
        with rate_limit_lock:
            expired = [
                state_key
                for state_key, state in rate_limit_state.items()
                if now - state[0] >= state[2]
            ]
            for state_key in expired:
                del rate_limit_state[state_key]

            started_at, count, _period = rate_limit_state.get(
                key,
                (now, 0, period_seconds),
            )
            elapsed = now - started_at
            if elapsed >= period_seconds:
                started_at, count, elapsed = now, 0, 0
            if count >= limit:
                retry_after = max(
                    1,
                    math.ceil(period_seconds - elapsed),
                )
                response, status_code = api_error(
                    "rate_limit_exceeded",
                    "Too many requests. Try again later.",
                    429,
                )
                response.status_code = status_code
                response.headers["Retry-After"] = str(retry_after)
                return response
            rate_limit_state[key] = (
                started_at,
                count + 1,
                period_seconds,
            )
        return None

    @app.errorhandler(RequestEntityTooLarge)
    def request_body_too_large(_error):
        return api_error(
            "request_too_large",
            "Request body exceeds the configured size limit.",
            413,
        )

    @app.errorhandler(HTTPException)
    def handle_http_error(error):
        if not request.path.startswith("/api/"):
            return error
        if error.code == 404:
            return api_error(
                "not_found",
                "The requested API resource was not found.",
                404,
            )
        if error.code == 405:
            response, status_code = api_error(
                "method_not_allowed",
                "The HTTP method is not allowed for this API resource.",
                405,
            )
            allowed_methods = error.get_response().headers.get("Allow")
            if allowed_methods:
                response.headers["Allow"] = allowed_methods
            return response, status_code
        return api_error(
            "invalid_request",
            "The API request could not be processed.",
            error.code or 400,
        )

    @app.after_request
    def log_request(response):
        request_id = getattr(g, "request_id", None)
        if request_id is None:
            request_id = uuid.uuid4().hex
        route = (
            request.url_rule.rule
            if request.url_rule is not None
            else "unmatched"
        )
        response.headers["X-Request-ID"] = request_id
        log_fields = {
            "event": "request_complete",
            "request_id": request_id,
            "route": route,
            "status": response.status_code,
        }
        app.logger.info(
            json.dumps(log_fields, separators=(",", ":"), sort_keys=True),
            extra={
                "request_id": request_id,
                "route": route,
                "status": response.status_code,
            },
        )
        return response

    # Initialize database with the selected configuration
    db.init_app(app)

    # Initialize database migration support
    migrate.init_app(app, db)

    if (
        app.config.get("RECOVERY_RECONCILER_ON_STARTUP") is True
        or app.config.get("ATTACK_RUN_RECONCILER_ON_STARTUP") is True
    ):
        from app.services.recovery_reconciler import (
            reconcile_stale_recoveries,
            reconcile_stale_attack_runs,
        )
        from app.services.attack_run_worker import resume_pending_attack_runs

        with app.app_context():
            if app.config.get("RECOVERY_RECONCILER_ON_STARTUP") is True:
                recovery_result = reconcile_stale_recoveries(
                    app.config["RECOVERY_STALE_MAX_AGE_MINUTES"]
                )
                app.logger.info(
                    "Startup recovery reconciliation interrupted %s stale records",
                    recovery_result["reconciled_count"],
                )
            if app.config.get("ATTACK_RUN_RECONCILER_ON_STARTUP") is True:
                attack_result = reconcile_stale_attack_runs(
                    app.config["RECOVERY_STALE_MAX_AGE_MINUTES"],
                )
                resume_result = resume_pending_attack_runs(app)
                app.logger.info(
                    "Startup attack-run reconciliation failed %s stale runs "
                    "and deferred %s with active recoveries; resumed %s "
                    "pending runs and failed %s non-resumable runs",
                    attack_result["reconciled_count"],
                    attack_result["deferred_count"],
                    resume_result["submitted_count"],
                    resume_result["failed_count"],
                )

    # Register API blueprints
    app.register_blueprint(system_bp)
    app.register_blueprint(attack_run_bp)
    app.register_blueprint(log_sample_bp)
    app.register_blueprint(ai_rule_bp)
    app.register_blueprint(evaluation_bp)
    app.register_blueprint(baseline_comparison_bp)
    app.register_blueprint(auto_response_bp)
    app.register_blueprint(recovery_bp)
    app.register_blueprint(splunk_bp)
    app.register_blueprint(results_bp)
    app.register_blueprint(provisioning_log_bp)

    @app.route("/")
    def home():
        return jsonify({
            "message": "IT Infrastructure Platform API",
            "status": "running"
        })

    @app.route("/health")
    def health():
        try:
            with db.engine.connect() as connection:
                connection.execute(text("SELECT 1"))

            return jsonify({
                "status": "healthy",
                "database": "connected"
            }), 200

        except Exception:
            app.logger.exception("Database connection failed")

            return jsonify({
                "status": "unhealthy",
                "database": "disconnected"
            }), 500

    return app
