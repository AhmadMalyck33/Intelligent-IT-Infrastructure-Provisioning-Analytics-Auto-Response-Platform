import pytest

from app.extensions import db
from app.models import AIRule, AttackRun, LogSample, System
from app.services.ai_detection_service import (
    AIAnalysisService,
    InvalidAnalysisEvent,
)
from app.services.ollama_service import OllamaError, OllamaService
from app.services.splunk_service import SplunkService


def create_ssh_log_sample(test_only=False, system_ip="192.168.56.30"):
    system = System(
        name="AI-Analysis-Lab",
        hostname="fyp-linux-target",
        ip_address=system_ip,
        os_type="Ubuntu Linux",
        environment="lab",
        status="active",
    )
    db.session.add(system)
    db.session.flush()

    attack_run = AttackRun(
        system_id=system.id,
        technique_id="UNMAPPED",
        technique_name="Single SSH Authentication Failure",
        execution_status="completed",
    )
    db.session.add(attack_run)
    db.session.flush()

    sample = LogSample(
        attack_run_id=attack_run.id,
        source="journald:fyp-linux-target",
        event_type="authentication_failure",
        log_level="WARNING",
        raw_log="Ubuntu sshd reported one invalid-user authentication failure.",
        parsed_data={
            "simulation_type": "single_ssh_auth_failure",
            "test_only": test_only,
            "journal_event": {
                "_HOSTNAME": "fyp-linux-target",
                "_SYSTEMD_UNIT": "ssh.service",
                "_EXE": "/usr/sbin/sshd",
                "MESSAGE": (
                    "Invalid user demo-user from 192.168.56.31 port 5555"
                ),
            },
        },
    )
    db.session.add(sample)
    db.session.commit()
    return sample


def valid_model_result(**overrides):
    result = {
        "detected": True,
        "severity": "informational",
        "confidence": 0.8,
        "title": "Single SSH invalid-user event",
        "explanation": (
            "The journal records one invalid-user authentication failure."
        ),
        "remediation": (
            "Review adjacent authentication logs and confirm whether the "
            "attempt was expected."
        ),
        "rule_name": "SSH Invalid User",
        "rule_message_contains": "Invalid user",
    }
    result.update(overrides)
    return result


def test_analysis_persists_candidate_rule_and_is_idempotent(app, monkeypatch):
    sample = create_ssh_log_sample()
    calls = []

    def fake_inference(evidence):
        calls.append(evidence)
        return valid_model_result(severity="critical"), "llama3.2:3b"

    monkeypatch.setattr(OllamaService, "analyze_event", fake_inference)

    with app.app_context():
        result, created = AIAnalysisService.analyze_log_sample(sample.id)
        assert created is True
        assert result["severity"] == "low"
        assert result["mitre_technique"] is None
        assert result["severity_guard"] is not None
        assert result["rule_validation"]["valid"] is True
        assert result["rule_validation"]["query"] == (
            'search index=fyp_security sourcetype=_json '
            'source="systemd:journal:ssh" host="fyp-linux-target" '
            'earliest=-7d "Invalid user"'
        )

        rule = AIRule.query.filter_by(source_log_sample_id=sample.id).one()
        assert rule.status == "candidate"
        assert rule.generated_by == "Ollama"
        assert rule.model_name == "llama3.2:3b"
        assert rule.remediation == result["remediation"]
        assert rule.analysis_result["log_sample_id"] == sample.id

        repeated, repeated_created = AIAnalysisService.analyze_log_sample(
            sample.id
        )
        assert repeated_created is False
        assert repeated["ai_rule_id"] == rule.id
        assert len(calls) == 1


def test_analysis_rejects_test_only_event_before_inference(app, monkeypatch):
    sample = create_ssh_log_sample(test_only=True)
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: pytest.fail("Test-only event reached Ollama"),
    )

    with app.app_context():
        with pytest.raises(InvalidAnalysisEvent, match="Test-only"):
            AIAnalysisService.analyze_log_sample(sample.id)


def test_invalid_rule_phrase_is_returned_as_rejected_not_persisted(
    app, monkeypatch
):
    sample = create_ssh_log_sample()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (
            valid_model_result(rule_message_contains="Missing phrase"),
            "llama3.2:3b",
        ),
    )

    with app.app_context():
        result, created = AIAnalysisService.analyze_log_sample(sample.id)
        assert created is False
        assert result["rule_validation"]["valid"] is False
        assert "does not occur" in result["rule_validation"]["errors"][0]
        assert AIRule.query.filter_by(source_log_sample_id=sample.id).count() == 0


def test_non_suspicious_event_still_stores_only_a_review_candidate(
    app, monkeypatch
):
    sample = create_ssh_log_sample()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (
            valid_model_result(detected=False),
            "llama3.2:3b",
        ),
    )

    with app.app_context():
        result, created = AIAnalysisService.analyze_log_sample(sample.id)
        rule = AIRule.query.filter_by(source_log_sample_id=sample.id).one()

        assert created is True
        assert result["detected"] is False
        assert rule.status == "candidate"
        assert result["rule_validation"]["status"] == "candidate"


def test_model_response_cannot_recommend_disruptive_action(app, monkeypatch):
    sample = create_ssh_log_sample()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (
            valid_model_result(
                remediation="Block the source IP immediately."
            ),
            "llama3.2:3b",
        ),
    )

    with app.app_context():
        with pytest.raises(OllamaError, match="disruptive remediation"):
            AIAnalysisService.analyze_log_sample(sample.id)


def test_ollama_rejects_non_loopback_model_hosts(app):
    app.config["OLLAMA_BASE_URL"] = "https://example.invalid"

    with app.app_context():
        with pytest.raises(OllamaError, match="loopback"):
            OllamaService.get_status()


def test_analyze_event_api_returns_persisted_structured_result(
    client, monkeypatch
):
    sample = create_ssh_log_sample()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (valid_model_result(), "llama3.2:3b"),
    )

    response = client.post(
        "/api/ai-rules/analyze-event",
        json={"log_sample_id": sample.id},
    )

    assert response.status_code == 201
    result = response.get_json()["analysis"]
    assert result["log_sample_id"] == sample.id
    assert result["detected"] is True
    assert result["remediation"]
    assert result["rule_validation"]["status"] == "candidate"
    assert result["ai_rule_id"] is not None


def test_ollama_status_api_reports_selected_model(client, monkeypatch):
    monkeypatch.setattr(
        OllamaService,
        "get_status",
        lambda: {
            "status": "available",
            "configured_model": "llama3.2:3b",
            "model_available": True,
            "available_models": ["llama3.2:3b"],
        },
    )

    response = client.get("/api/ai-rules/model-status")

    assert response.status_code == 200
    assert response.get_json()["model_available"] is True
    assert response.get_json()["configured_model"] == "llama3.2:3b"


def test_generated_rule_is_checked_by_splunk_and_matches_source_event(
    client, monkeypatch
):
    sample = create_ssh_log_sample()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (valid_model_result(detected=False), "llama3.2:3b"),
    )
    monkeypatch.setattr(
        SplunkService,
        "create_search_job",
        lambda query: {"sid": "test-search-id"},
    )
    monkeypatch.setattr(
        SplunkService,
        "get_search_job",
        lambda sid: {
            "sid": sid,
            "dispatch_state": "DONE",
            "is_done": True,
            "result_count": 1,
        },
    )
    monkeypatch.setattr(
        SplunkService,
        "get_search_results",
        lambda sid, count: [{
            "host": "fyp-linux-target",
            "_raw": (
                '{"MESSAGE":"Invalid user demo-user from '
                '192.168.56.31 port 5555"}'
            ),
        }],
    )

    created = client.post(
        "/api/ai-rules/analyze-event",
        json={"log_sample_id": sample.id},
    )
    assert created.status_code == 201
    rule_id = created.get_json()["analysis"]["ai_rule_id"]

    response = client.post(f"/api/ai-rules/{rule_id}/validate")

    assert response.status_code == 200
    validation = response.get_json()["validation"]["rule_validation"]
    assert validation["splunk_syntax_verified"] is True
    assert validation["sample_event_matched"] is True
    assert validation["matching_event_count"] == 1


def test_manual_rule_cannot_use_generated_rule_validation(client):
    sample = create_ssh_log_sample()
    rule = AIRule(
        attack_run_id=sample.attack_run_id,
        rule_name="Manual test rule",
        rule_type="SPL",
        detection_query="search index=fyp_security",
    )
    db.session.add(rule)
    db.session.commit()

    response = client.post(f"/api/ai-rules/{rule.id}/validate")

    assert response.status_code == 422
