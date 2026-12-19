
import subprocess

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


@pytest.fixture(autouse=True)
def prevent_live_lab_commands(monkeypatch):
    original_run = subprocess.run
    blocked_executables = {
        "vagrant",
        "vagrant.exe",
        "vboxmanage",
        "vboxmanage.exe",
    }

    def guarded_run(command, *args, **kwargs):
        command_parts = (
            command
            if isinstance(command, (list, tuple))
            else str(command).replace("\\", "/").split()
        )
        executable_names = set()
        for part in command_parts:
            executable_name = (
                str(part)
                .strip("\"'")
                .replace("\\", "/")
                .rsplit("/", 1)[-1]
                .lower()
            )
            executable_names.add(executable_name)
        if executable_names & blocked_executables:
            raise RuntimeError(
                "Live Vagrant and VirtualBox commands are disabled during tests."
            )
        return original_run(command, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", guarded_run)


@pytest.fixture()
def app():
    test_app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        "SECRET_KEY": "test-secret-key",
        "INFRASECURE_API_KEY": "test-api-key",
        "SPLUNK_WEBHOOK_TOKEN": "test-splunk-webhook-token-value-32",
        "AI_CLASSIFIER_ENABLED": False,
        "AI_CLASSIFIER_ADAPTER_DIR": "",
        "AUTO_RESPONSE_EXECUTION_ENABLED": False,
        "AUTO_RESPONSE_CONFIDENCE_THRESHOLD": 0.8,
        "RECOVERY_RECONCILER_ON_STARTUP": False,
        "ATTACK_RUN_RECONCILER_ON_STARTUP": False,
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
