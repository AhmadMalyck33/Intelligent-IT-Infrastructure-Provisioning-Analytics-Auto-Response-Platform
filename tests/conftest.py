
import pytest
from flask.testing import FlaskClient

from app import create_app
from app.extensions import db


class AuthenticatedTestClient(FlaskClient):
    def open(self, *args, **kwargs):
        headers = dict(kwargs.get("headers") or {})
        headers.setdefault(
            "X-API-Key",
            self.application.config["INFRASECURE_API_KEY"],
        )
        kwargs["headers"] = headers
        return super().open(*args, **kwargs)


@pytest.fixture()
def app():
    test_app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        "SECRET_KEY": "test-secret-key",
        "INFRASECURE_API_KEY": "test-api-key",
        "AI_CLASSIFIER_ENABLED": False,
        "AI_CLASSIFIER_ADAPTER_DIR": "",
    })
    test_app.test_client_class = AuthenticatedTestClient

    with test_app.app_context():
        db.create_all()

        yield test_app

        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()
