import pytest
from flask.testing import FlaskClient

from app import create_app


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
    assert response.get_json()["status"] == "healthy"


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
            "SECRET_KEY": "test-secret-key",
            "INFRASECURE_API_KEY": None,
        })


def test_startup_rejects_example_api_key():
    with pytest.raises(RuntimeError, match="INFRASECURE_API_KEY"):
        create_app({
            "SECRET_KEY": "test-secret-key",
            "INFRASECURE_API_KEY": (
                "replace_with_a_private_random_api_key"
            ),
        })
