import re

import pytest
from flask.testing import FlaskClient

from app import create_app
from app.extensions import db
from app.services.splunk_service import SplunkService


def test_api_route_requires_api_key(app, client):
    unauthenticated_client = FlaskClient(app)

    missing_key = unauthenticated_client.get("/api/systems/")
    wrong_key = unauthenticated_client.get(
        "/api/systems/",
        headers={"X-API-Key": "wrong-api-key"},
    )
    authenticated = client.get("/api/systems/")

    assert missing_key.status_code == 401
    assert wrong_key.status_code == 401
    assert authenticated.status_code == 200


def test_health_does_not_require_api_key(app):
    response = FlaskClient(app).get("/health")

    assert response.status_code == 200
    assert response.get_json() == {
        "status": "healthy",
        "database": "connected",
    }


def test_every_registered_api_route_requires_the_api_key(app):
    unauthenticated_client = FlaskClient(app)
    tested_routes = 0

    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/"):
            continue
        path = re.sub(r"<int:[^>]+>", "1", rule.rule)
        path = re.sub(r"<(?:[^:<>]+:)?[^<>]+>", "probe", path)
        for method in sorted(rule.methods - {"OPTIONS"}):
            response = unauthenticated_client.open(path, method=method)
            assert response.status_code == 401, (
                f"{method} {path} did not require the API key"
            )
            tested_routes += 1

    assert tested_routes > 0


def test_cors_preflight_allows_api_key_header(app):
    response = FlaskClient(app).options(
        "/api/systems/",
        headers={
            "Origin": "http://127.0.0.1:5500",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "x-api-key",
        },
    )

    assert response.status_code == 200
    assert "x-api-key" in response.headers["Access-Control-Allow-Headers"].lower()
    assert "GET" in response.headers["Access-Control-Allow-Methods"]


def test_cors_preflight_rejects_unconfigured_origins(app):
    response = FlaskClient(app).options(
        "/api/systems/",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "x-api-key",
        },
    )

    assert response.status_code == 200
    assert "Access-Control-Allow-Origin" not in response.headers


def test_oversized_request_body_returns_a_stable_json_error(app, client):
    response = client.post(
        "/api/systems/",
        data=b"x" * (app.config["MAX_CONTENT_LENGTH"] + 1),
        content_type="application/json",
    )

    assert response.status_code == 413
    assert response.get_json() == {
        "error": "request_too_large",
        "message": "Request body exceeds the configured size limit.",
    }


def test_api_http_errors_use_stable_json_responses(client):
    not_found = client.get("/api/unknown-resource")
    method_not_allowed = client.get("/api/systems/monitor")

    assert not_found.status_code == 404
    assert not_found.get_json() == {
        "error": "not_found",
        "message": "The requested API resource was not found.",
    }
    assert method_not_allowed.status_code == 405
    assert method_not_allowed.get_json() == {
        "error": "method_not_allowed",
        "message": "The HTTP method is not allowed for this API resource.",
    }
    assert "POST" in method_not_allowed.headers["Allow"]


@pytest.mark.parametrize(
    "search_id",
    [
        "../services/server/info",
        "job/../../services/authentication/users",
        "job?output_mode=xml",
        "x" * 129,
    ],
)
def test_splunk_search_ids_are_rejected_before_path_construction(
    app,
    search_id,
):
    with app.app_context(), pytest.raises(
        ValueError,
        match="valid Splunk search ID",
    ):
        SplunkService.get_search_job(search_id)


def test_expensive_routes_are_rate_limited_per_client_and_route(
    app,
    client,
    monkeypatch,
):
    app.config["API_RATE_LIMIT_RULES"] = {
        ("POST", "/api/splunk/search/jobs"): (1, 60),
    }
    monkeypatch.setattr(
        SplunkService,
        "create_search_job",
        staticmethod(lambda _search: {"sid": "test-sid"}),
    )

    first = client.post(
        "/api/splunk/search/jobs",
        json={"search": "search *"},
    )
    limited = client.post(
        "/api/splunk/search/jobs",
        json={"search": "search *"},
    )
    unrelated = client.get("/health")

    assert first.status_code == 202
    assert limited.status_code == 429
    assert limited.get_json()["error"] == "rate_limit_exceeded"
    assert int(limited.headers["Retry-After"]) > 0
    assert unrelated.status_code == 200


def test_rate_limit_window_expires(monkeypatch, app, client):
    now = [100.0]
    monkeypatch.setattr("app.monotonic", lambda: now[0])
    app.config["API_RATE_LIMIT_RULES"] = {
        ("POST", "/api/splunk/search/jobs"): (1, 10),
    }
    monkeypatch.setattr(
        SplunkService,
        "create_search_job",
        staticmethod(lambda _search: {"sid": "test-sid"}),
    )

    request = lambda: client.post(
        "/api/splunk/search/jobs",
        json={"search": "search *"},
    )
    assert request().status_code == 202
    assert request().status_code == 429
    now[0] += 10
    assert request().status_code == 202


def test_health_failure_does_not_disclose_exception_details(
    app,
    client,
    monkeypatch,
    caplog,
):
    secret = "db-password-must-not-leak"

    def fail_connection():
        raise RuntimeError(f"password={secret}")

    with monkeypatch.context() as patch:
        patch.setattr(db.engine, "connect", fail_connection)
        response = client.get("/health")

    assert response.status_code == 500
    assert response.get_json() == {
        "status": "unhealthy",
        "database": "disconnected",
    }
    assert secret not in caplog.text


def test_application_logs_redact_configured_credentials_and_exception_text(
    app,
    caplog,
):
    api_secret = "api-key-must-not-leak"
    webhook_secret = "webhook-secret-must-not-leak"
    password = "splunk-password-must-not-leak"
    app.config.update({
        "INFRASECURE_API_KEY": api_secret,
        "SPLUNK_WEBHOOK_TOKEN": webhook_secret,
        "SPLUNK_REST_PASSWORD": password,
    })
    caplog.clear()

    with app.app_context():
        try:
            raise RuntimeError(
                f"password={password} token={webhook_secret}"
            )
        except RuntimeError:
            app.logger.exception("Request used API key %s", api_secret)

    assert api_secret not in caplog.text
    assert webhook_secret not in caplog.text
    assert password not in caplog.text
    assert "[REDACTED]" in caplog.text


@pytest.mark.parametrize(
    "secret_key",
    [None, "replace_with_a_private_random_value"],
)
def test_startup_rejects_missing_or_example_secret_key(secret_key):
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app({
            "SECRET_KEY": secret_key,
            "INFRASECURE_API_KEY": "test-api-key",
        })


def test_startup_rejects_missing_api_key():
    with pytest.raises(RuntimeError, match="INFRASECURE_API_KEY"):
        create_app({
            "SECRET_KEY": "test-secret-key-with-at-least-32-characters",
            "INFRASECURE_API_KEY": None,
        })


def test_startup_rejects_example_api_key():
    with pytest.raises(RuntimeError, match="INFRASECURE_API_KEY"):
        create_app({
            "SECRET_KEY": "test-secret-key-with-at-least-32-characters",
            "INFRASECURE_API_KEY": (
                "replace_with_a_private_random_api_key"
            ),
        })


def test_startup_rejects_weak_splunk_webhook_token():
    with pytest.raises(RuntimeError, match="SPLUNK_WEBHOOK_TOKEN"):
        create_app({
            "SECRET_KEY": "test-secret-key-with-at-least-32-characters",
            "INFRASECURE_API_KEY": (
                "test-api-key-with-at-least-32-characters"
            ),
            "SPLUNK_WEBHOOK_TOKEN": "weak",
        })


def test_startup_rejects_short_secret_key():
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app({
            "SECRET_KEY": "short",
            "INFRASECURE_API_KEY": (
                "test-api-key-with-at-least-32-characters"
            ),
        })


def test_startup_rejects_short_api_key():
    with pytest.raises(RuntimeError, match="INFRASECURE_API_KEY"):
        create_app({
            "SECRET_KEY": "test-secret-key-with-at-least-32-characters",
            "INFRASECURE_API_KEY": "short",
        })
