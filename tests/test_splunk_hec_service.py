from datetime import datetime, timezone

import pytest
import requests

from app.services.splunk_hec_service import (
    SplunkHecError,
    SplunkHecService,
)
from app.services.splunk_service import SplunkService


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


def test_send_event_reports_hec_acknowledgement(app, monkeypatch):
    app.config.update({
        "SPLUNK_HEC_URL": "https://splunk.example.invalid:8088/event",
        "SPLUNK_HEC_TOKEN": "test-token",
        "SPLUNK_INDEX": "fyp_security",
        "SPLUNK_HEC_TIMEOUT": 4,
        "SPLUNK_TLS_CA_BUNDLE": "C:\\test\\splunk-ca.pem",
    })
    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse({"text": "Success", "code": 0})

    monkeypatch.setattr(
        "app.services.splunk_hec_service.requests.post",
        fake_post,
    )

    with app.app_context():
        result = SplunkHecService.send_event(
            {"event_type": "test"},
            "target-test",
            datetime.now(timezone.utc),
        )

    assert result == {"status": "acknowledged"}
    assert captured["headers"]["Authorization"] == "Splunk test-token"
    assert captured["json"]["host"] == "target-test"
    assert captured["json"]["index"] == "fyp_security"
    assert captured["json"]["event"] == {"event_type": "test"}
    assert captured["timeout"] == 4
    assert captured["verify"] == "C:\\test\\splunk-ca.pem"


def test_send_event_verifies_tls_by_default(app, monkeypatch):
    app.config.update({
        "SPLUNK_HEC_URL": "https://splunk.example.invalid:8088/event",
        "SPLUNK_HEC_TOKEN": "test-token",
    })
    app.config.pop("SPLUNK_TLS_CA_BUNDLE", None)
    captured = {}
    monkeypatch.setattr(
        "app.services.splunk_hec_service.requests.post",
        lambda url, **kwargs: (
            captured.update(kwargs) or FakeResponse({"code": 0})
        ),
    )

    with app.app_context():
        SplunkHecService.send_event(
            {},
            "target-test",
            datetime.now(timezone.utc),
        )

    assert captured["verify"] is True


def test_send_event_cannot_disable_tls_verification(app, monkeypatch):
    app.config.update({
        "SPLUNK_HEC_URL": "https://splunk.example.invalid:8088/event",
        "SPLUNK_HEC_TOKEN": "test-token",
        "SPLUNK_REST_VERIFY_SSL": False,
    })
    app.config.pop("SPLUNK_TLS_CA_BUNDLE", None)
    captured = {}
    monkeypatch.setattr(
        "app.services.splunk_hec_service.requests.post",
        lambda url, **kwargs: (
            captured.update(kwargs) or FakeResponse({"code": 0})
        ),
    )

    with app.app_context():
        SplunkHecService.send_event(
            {},
            "target-test",
            datetime.now(timezone.utc),
        )

    assert captured["verify"] is True


@pytest.mark.parametrize(
    "url",
    [
        "http://splunk.example.invalid/event",
        "https://user:password@splunk.example.invalid/event",
        "https://splunk.example.invalid/event?token=secret",
        "https://splunk.example.invalid:invalid/event",
    ],
)
def test_send_event_rejects_unsafe_urls_before_network_access(
    app,
    monkeypatch,
    url,
):
    app.config["SPLUNK_HEC_URL"] = url
    app.config["SPLUNK_HEC_TOKEN"] = "test-token"
    calls = []
    monkeypatch.setattr(
        "app.services.splunk_hec_service.requests.post",
        lambda *args, **kwargs: calls.append((args, kwargs)),
    )

    with app.app_context():
        with pytest.raises(RuntimeError, match="HTTPS URL or a loopback"):
            SplunkHecService.send_event(
                {},
                "target-test",
                datetime.now(timezone.utc),
            )

    assert calls == []


def test_loopback_http_is_allowed_for_splunk_services(app):
    app.config["SPLUNK_REST_URL"] = "http://127.0.0.1:8089"

    with app.app_context():
        assert SplunkService._get_base_url() == "http://127.0.0.1:8089"


def test_send_event_skips_when_hec_is_not_configured(app):
    app.config["SPLUNK_HEC_URL"] = None
    app.config["SPLUNK_HEC_TOKEN"] = None

    with app.app_context():
        result = SplunkHecService.send_event(
            {},
            "target-test",
            datetime.now(timezone.utc),
        )

    assert result == {"status": "not_configured"}


def test_send_event_rejects_partial_hec_configuration(app):
    app.config["SPLUNK_HEC_URL"] = "https://splunk.example.invalid/event"
    app.config["SPLUNK_HEC_TOKEN"] = None

    with app.app_context():
        with pytest.raises(SplunkHecError, match="both be configured"):
            SplunkHecService.send_event(
                {},
                "target-test",
                datetime.now(timezone.utc),
            )


def test_send_event_rejects_non_acknowledgement(app, monkeypatch):
    app.config["SPLUNK_HEC_URL"] = "https://splunk.example.invalid/event"
    app.config["SPLUNK_HEC_TOKEN"] = "test-token"
    monkeypatch.setattr(
        "app.services.splunk_hec_service.requests.post",
        lambda *args, **kwargs: FakeResponse(
            {"text": "Invalid token", "code": 4}
        ),
    )

    with app.app_context():
        with pytest.raises(SplunkHecError, match="did not acknowledge"):
            SplunkHecService.send_event(
                {},
                "target-test",
                datetime.now(timezone.utc),
            )


def test_send_event_translates_connection_failure(app, monkeypatch):
    app.config["SPLUNK_HEC_URL"] = "https://splunk.example.invalid/event"
    app.config["SPLUNK_HEC_TOKEN"] = "test-token"

    def fail_connection(*args, **kwargs):
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr(
        "app.services.splunk_hec_service.requests.post",
        fail_connection,
    )

    with app.app_context():
        with pytest.raises(
            SplunkHecError,
            match="did not accept the event",
        ):
            SplunkHecService.send_event(
                {},
                "target-test",
                datetime.now(timezone.utc),
            )
