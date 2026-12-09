
import hmac
import json
import uuid

from flask import Flask, g, jsonify, request
from flask_cors import CORS
from sqlalchemy import text

from app.core.config import Config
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
        or secret_key.strip() == "replace_with_a_private_random_value"
    ):
        raise RuntimeError(
            "SECRET_KEY must be configured with a private, non-example value."
        )

    api_key = app.config.get("INFRASECURE_API_KEY")
    if (
        not isinstance(api_key, str)
        or not api_key.strip()
        or api_key != api_key.strip()
        or api_key.strip() == "replace_with_a_private_random_api_key"
    ):
        raise RuntimeError(
            "INFRASECURE_API_KEY must be configured with a private value."
        )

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
