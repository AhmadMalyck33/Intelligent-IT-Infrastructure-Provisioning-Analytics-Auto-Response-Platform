import pytest

from app.extensions import db
from app.models import AIRule, AttackRun, AutoResponseLog, Evaluation, System
from app.services.splunk_response_service import SplunkSshResponseService


ALERT_URL = "/api/splunk/alerts/ssh-invalid-user"


def post_alert(client, payload, **kwargs):
    headers = dict(kwargs.pop("headers", {}) or {})
    token = client.application.config.get("SPLUNK_WEBHOOK_TOKEN")
    if token:
        headers.setdefault("X-InfraSecure-Webhook-Token", token)
    return client.post(
        ALERT_URL,
        json=payload,
        headers=headers,
        **kwargs,
    )


def create_lab_target(confidence_score=0.85):
    system = System(
        name="Splunk response target",
        hostname="fyp-linux-target",
        ip_address="192.168.56.30",
        os_type="Ubuntu Linux",
        environment="lab",
        status="active",
    )
    db.session.add(system)
    db.session.flush()
    attack_run = AttackRun(
        system_id=system.id,
        technique_id="T1110",
        technique_name="SSH authentication failure",
        execution_status="completed",
    )
    db.session.add(attack_run)
    db.session.flush()
    rule = AIRule(
        attack_run_id=attack_run.id,
        rule_name="SSH invalid user test rule",
        rule_type="SPL",
        detection_query="search test",
        generated_by="test",
        status="active",
    )
    db.session.add(rule)
    db.session.flush()
    evaluation = Evaluation(
        attack_run_id=attack_run.id,
        ai_rule_id=rule.id,
        confidence_score=confidence_score,
        evaluation_status="completed",
    )
    db.session.add(evaluation)
    db.session.commit()
    return system, evaluation


def valid_webhook_payload(event_id="a" * 64, evaluation_id=1):
    return {
        "search_name": SplunkSshResponseService.ALERT_NAME,
        "app": "search",
        "result": {
            "alert_name": SplunkSshResponseService.ALERT_NAME,
            "event_origin": "native_systemd_journal",
            "event_id": event_id,
            "host": "fyp-linux-target",
            "source": "systemd:journal:ssh",
            "sourcetype": "_json",
            "source_ip": "192.168.56.31",
            "test_only": "false",
            "evaluation_id": evaluation_id,
        },
    }


def test_local_alert_is_logged_pending_without_executing_firewall(
    app,
    client,
    monkeypatch,
):
    _system, evaluation = create_lab_target()
    app.config["AUTO_RESPONSE_EXECUTION_ENABLED"] = False

    def unexpected_execution(source_ip):
        assert source_ip == "192.168.56.31"
        pytest.fail("Dry-run alert must not execute a firewall action")

    monkeypatch.setattr(
        SplunkSshResponseService,
        "_apply_temporary_ssh_block",
        unexpected_execution,
    )

    response = post_alert(
        client,
        valid_webhook_payload(evaluation_id=evaluation.id),
    )

    assert response.status_code == 202
    data = response.get_json()
    assert data["outcome"] == "pending"
    assert data["action_executed"] is False

    log = db.session.get(AutoResponseLog, data["response_id"])
    assert log.attack_run_id == evaluation.attack_run_id
    assert log.evaluation_id == evaluation.id
    assert log.splunk_event_id == "a" * 64
    assert log.execution_status == "pending"
    assert log.result_details["event_origin"] == "native_systemd_journal"
    assert log.confidence_score == pytest.approx(0.85)
    assert log.result_details["confidence_threshold"] == pytest.approx(0.8)
    assert log.result_details["technique_id"] == "T1110"
    assert log.result_details["target"] == "192.168.56.30"
    assert log.result_details["decision"] == "dry_run_eligible"
    assert "dry-run only" in log.result_details["reason"]
    assert log.result_details["approval_required"] is True
    assert log.result_details["action_executed"] is False


def test_duplicate_splunk_event_is_idempotent(app, client, monkeypatch):
    create_lab_target()
    app.config["AUTO_RESPONSE_EXECUTION_ENABLED"] = False
    calls = []

    def unexpected_execution(source_ip):
        calls.append(source_ip)
        pytest.fail("Duplicate dry-run alert must not execute a firewall action")

    monkeypatch.setattr(
        SplunkSshResponseService,
        "_apply_temporary_ssh_block",
        unexpected_execution,
    )

    first = post_alert(client, valid_webhook_payload())
    second = post_alert(client, valid_webhook_payload())

    assert first.status_code == 202
    assert second.status_code == 200
    assert second.get_json()["outcome"] == "duplicate"
    assert AutoResponseLog.query.count() == 1
    assert calls == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("event_origin", "controlled_lab_simulation"),
        ("host", "another-host"),
        ("source_ip", "127.0.0.1"),
        ("source_ip", "192.168.56.1"),
        ("source_ip", "192.168.56.30"),
        ("test_only", "true"),
    ],
)
def test_unsafe_or_unverified_event_is_rejected(client, field, value):
    payload = valid_webhook_payload()
    payload["result"][field] = value

    response = post_alert(client, payload)

    assert response.status_code == 400
    assert AutoResponseLog.query.count() == 0


def test_alert_callback_rejects_non_loopback_clients(client):
    response = post_alert(
        client,
        valid_webhook_payload(),
        environ_base={"REMOTE_ADDR": "192.168.56.31"},
    )

    assert response.status_code == 403
    assert AutoResponseLog.query.count() == 0


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-InfraSecure-Webhook-Token": "wrong-token"},
    ],
)
def test_alert_callback_requires_its_separate_token(client, headers):
    response = client.post(
        ALERT_URL,
        json=valid_webhook_payload(),
        headers=headers,
    )

    assert response.status_code == 401
    assert response.get_json()["error"] == "unauthorized"
    assert AutoResponseLog.query.count() == 0


def test_alert_callback_stays_unavailable_without_webhook_configuration(
    app,
    client,
):
    app.config["SPLUNK_WEBHOOK_TOKEN"] = None

    response = post_alert(client, valid_webhook_payload())

    assert response.status_code == 503
    assert response.get_json()["error"] == "webhook_auth_unavailable"
    assert AutoResponseLog.query.count() == 0


def test_score_below_threshold_does_not_trigger_even_with_llm_confidence(
    app,
    client,
    monkeypatch,
):
    _system, evaluation = create_lab_target(confidence_score=0.79)
    app.config["AUTO_RESPONSE_EXECUTION_ENABLED"] = True
    calls = []

    def unexpected_execution(source_ip):
        calls.append(source_ip)
        pytest.fail("A below-threshold stored score must not trigger")

    monkeypatch.setattr(
        SplunkSshResponseService,
        "_apply_temporary_ssh_block",
        unexpected_execution,
    )
    payload = valid_webhook_payload(evaluation_id=evaluation.id)
    payload["result"]["confidence"] = 1.0
    payload["result"]["confidence_score"] = 1.0

    response = post_alert(client, payload)

    assert response.status_code == 200
    assert response.get_json()["outcome"] == "suppressed"
    log = db.session.get(AutoResponseLog, response.get_json()["response_id"])
    assert log.execution_status == "suppressed"
    assert log.confidence_score == pytest.approx(0.79)
    assert log.result_details["decision"] == "not_triggered"
    assert log.result_details["reason"] == (
        "The stored evaluation confidence score is below the "
        "configured threshold."
    )
    assert log.result_details["approval_required"] is False
    assert calls == []


def test_null_stored_score_does_not_trigger(app, client, monkeypatch):
    _system, evaluation = create_lab_target(confidence_score=None)
    app.config["AUTO_RESPONSE_EXECUTION_ENABLED"] = True

    def unexpected_execution(source_ip):
        pytest.fail("A null stored score must not trigger")

    monkeypatch.setattr(
        SplunkSshResponseService,
        "_apply_temporary_ssh_block",
        unexpected_execution,
    )

    response = post_alert(
        client,
        valid_webhook_payload(evaluation_id=evaluation.id),
    )

    assert response.status_code == 200
    assert response.get_json()["outcome"] == "suppressed"
    log = db.session.get(AutoResponseLog, response.get_json()["response_id"])
    assert log.confidence_score is None
    assert log.result_details["decision"] == "not_triggered"
    assert log.result_details["confidence_threshold"] == pytest.approx(0.8)
    assert "No stored evaluation confidence score" in (
        log.result_details["reason"]
    )


def test_enabled_response_records_verified_execution(
    app,
    client,
    monkeypatch,
):
    _system, evaluation = create_lab_target()
    app.config["AUTO_RESPONSE_EXECUTION_ENABLED"] = True
    calls = []

    def apply_block(source_ip):
        calls.append(source_ip)
        return {
            "firewall": "nftables",
            "target_ip": "192.168.56.30",
            "source_ip": source_ip,
            "duration_seconds": 60,
            "verification": "temporary_set_entry_active",
        }

    monkeypatch.setattr(
        SplunkSshResponseService,
        "_apply_temporary_ssh_block",
        apply_block,
    )

    response = post_alert(
        client,
        valid_webhook_payload(evaluation_id=evaluation.id),
    )

    assert response.status_code == 200
    data = response.get_json()
    assert data["outcome"] == "executed"
    assert data["action_executed"] is True
    log = db.session.get(AutoResponseLog, data["response_id"])
    assert log.execution_status == "completed"
    assert log.result_details["duration_seconds"] == 60
    assert calls == ["192.168.56.31"]
