import json
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from app.extensions import db
from app.models import AIRule, AttackRun, LogSample, System
from app.services.ai_detection_service import (
    AIAnalysisService,
    InvalidAnalysisEvent,
)
from app.services.ollama_service import OllamaError, OllamaService
from app.services.smollm2_classifier_service import (
    MODEL_REVISION,
    SmolLM2ClassifierService,
)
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
        evidence_status="verified",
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
            "event_origin": "controlled_lab_simulation",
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


def create_auditd_log_sample():
    sample = create_ssh_log_sample()
    sample.event_type = "audit_execve"
    sample.raw_log = "type=EXECVE a0=useradd"
    sample.parsed_data = {
        "simulation_type": "audit_execve",
        "test_only": False,
        "event_origin": "controlled_lab_auditd",
        "journal_event": {
            "_HOSTNAME": "fyp-linux-target",
            "SYSLOG_FACILITY": "22",
            "SYSLOG_IDENTIFIER": "audispd",
            "MESSAGE": "type=EXECVE a0=useradd",
        },
    }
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


def valid_auditd_model_result(**overrides):
    result = valid_model_result(
        title="Audit useradd process",
        explanation="auditd recorded a useradd process command.",
        remediation="Review the account-management change for authorization.",
        rule_name="Audit Useradd",
        rule_message_contains="useradd",
    )
    result.update(overrides)
    return result


class FakePromptTensor:
    shape = (1, 4)
    device = "cpu"

    def to(self, device):
        assert device == "cpu"
        return self


class FakeGeneratedTensor:
    def __getitem__(self, key):
        assert key == (0, slice(4, None))
        return [5, 6]


class FakeClassifierTorch:
    @staticmethod
    def inference_mode():
        return nullcontext()


class FakeClassifierTokenizer:
    eos_token_id = 2

    def __init__(self, output):
        self.output = output
        self.messages = None

    def apply_chat_template(self, messages, **kwargs):
        self.messages = messages
        assert kwargs["return_tensors"] == "pt"
        return FakePromptTensor()

    def decode(self, token_ids, **kwargs):
        assert token_ids == [5, 6]
        assert kwargs["skip_special_tokens"] is True
        return json.dumps(self.output)


class FakeClassifierModel:
    def __init__(self):
        self.generation_options = None

    def generate(self, **kwargs):
        self.generation_options = kwargs
        assert kwargs["input_ids"].device == "cpu"
        assert kwargs["do_sample"] is False
        return FakeGeneratedTensor()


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


def test_mocked_classifier_is_stored_as_advisory_candidate(
    app, monkeypatch, tmp_path
):
    sample = create_ssh_log_sample()
    app.config["AI_CLASSIFIER_ENABLED"] = True
    app.config["AI_CLASSIFIER_ADAPTER_DIR"] = str(tmp_path)
    tokenizer = FakeClassifierTokenizer({
        "detected": True,
        "category": "SSH Brute Force",
        "severity": "high",
        "explanation": "A model-only advisory for the event.",
    })
    model = FakeClassifierModel()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (
            valid_model_result(detected=False),
            "llama3.2:3b",
        ),
    )
    monkeypatch.setattr(
        SmolLM2ClassifierService,
        "_load_runtime",
        classmethod(
            lambda cls, adapter_dir: (
                FakeClassifierTorch,
                model,
                tokenizer,
            )
        ),
    )

    with app.app_context():
        result, created = AIAnalysisService.analyze_log_sample(sample.id)
        rule = AIRule.query.filter_by(source_log_sample_id=sample.id).one()

        assert created is True
        assert result["detected"] is False
        assert result["classifier"]["status"] == "scored"
        assert result["classifier"]["model_name"] == (
            "HuggingFaceTB/SmolLM2-135M-Instruct"
        )
        assert result["classifier"]["model_revision"] == MODEL_REVISION
        assert result["classifier"]["artifact_type"] == "peft_lora_adapter"
        assert result["classifier"]["artifact_version"] == "1"
        assert result["classifier"]["requires_human_review"] is True
        assert result["classifier"]["prediction"]["detected"] is True
        assert rule.status == "candidate"
        assert rule.generated_by == "Ollama"
        assert rule.analysis_result["classifier"] == result["classifier"]
        assert model.generation_options["max_new_tokens"] == 96


def test_classifier_mocked_inference_is_deterministic(
    app,
    monkeypatch,
    tmp_path,
):
    sample = create_ssh_log_sample()
    app.config["AI_CLASSIFIER_ENABLED"] = True
    app.config["AI_CLASSIFIER_ADAPTER_DIR"] = str(tmp_path)
    prediction = {
        "detected": True,
        "category": "SSH Brute Force",
        "severity": "high",
        "explanation": "Review the authentication event.",
    }
    tokenizer = FakeClassifierTokenizer(prediction)
    model = FakeClassifierModel()
    monkeypatch.setattr(
        SmolLM2ClassifierService,
        "_load_runtime",
        classmethod(
            lambda cls, adapter_dir: (
                FakeClassifierTorch,
                model,
                tokenizer,
            )
        ),
    )

    with app.app_context():
        first = SmolLM2ClassifierService.score_log_sample(
            sample,
            "Invalid user demo-user from 192.168.56.31",
        )
        first_options = dict(model.generation_options)
        second = SmolLM2ClassifierService.score_log_sample(
            sample,
            "Invalid user demo-user from 192.168.56.31",
        )

    assert first == second
    assert first["prediction"] == prediction
    assert first["requires_human_review"] is True
    assert first_options["do_sample"] is False
    assert first_options["max_new_tokens"] == 96


def test_classifier_loader_pins_tokenizer_and_base_model_revision(
    app,
    monkeypatch,
    tmp_path,
):
    adapter_dir = tmp_path / "adapter"
    adapter_dir.mkdir()
    calls = []

    class FakeTokenizerFactory:
        @staticmethod
        def from_pretrained(model_name, **kwargs):
            calls.append(("tokenizer", model_name, kwargs))
            return object()

    class FakeBaseModel:
        def to(self, device):
            assert device == "cpu"
            return self

        def eval(self):
            return self

    class FakeModelFactory:
        @staticmethod
        def from_pretrained(model_name, **kwargs):
            calls.append(("base_model", model_name, kwargs))
            return FakeBaseModel()

    class FakePeftModel:
        @staticmethod
        def from_pretrained(base_model, path, *, is_trainable):
            assert isinstance(base_model, FakeBaseModel)
            assert path == str(adapter_dir)
            assert is_trainable is False
            return FakeBaseModel()

    fake_torch = SimpleNamespace(float32=object())
    fake_transformers = SimpleNamespace(
        AutoTokenizer=FakeTokenizerFactory,
        AutoModelForCausalLM=FakeModelFactory,
    )
    fake_peft = SimpleNamespace(PeftModel=FakePeftModel)
    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setitem(sys.modules, "transformers", fake_transformers)
    monkeypatch.setitem(sys.modules, "peft", fake_peft)
    monkeypatch.setattr(SmolLM2ClassifierService, "_runtime", None)
    monkeypatch.setattr(SmolLM2ClassifierService, "_runtime_key", None)

    with app.app_context():
        _, model, _ = SmolLM2ClassifierService._load_runtime(adapter_dir)

    assert model is not None
    assert [call[:2] for call in calls] == [
        ("tokenizer", "HuggingFaceTB/SmolLM2-135M-Instruct"),
        ("base_model", "HuggingFaceTB/SmolLM2-135M-Instruct"),
    ]
    assert all(
        call[2]["revision"] == MODEL_REVISION
        and call[2]["local_files_only"] is True
        for call in calls
    )
    assert calls[1][2]["torch_dtype"] is fake_torch.float32


@pytest.mark.parametrize(
    ("event_text", "expected_error"),
    [
        ("", "empty_event_text"),
        (None, "event_text_must_be_string"),
    ],
)
def test_classifier_rejects_invalid_event_text_without_loading(
    app,
    monkeypatch,
    event_text,
    expected_error,
):
    sample = create_ssh_log_sample()
    app.config["AI_CLASSIFIER_ENABLED"] = True
    monkeypatch.setattr(
        SmolLM2ClassifierService,
        "_load_runtime",
        classmethod(
            lambda cls, adapter_dir: pytest.fail(
                "Invalid event text reached model loading"
            )
        ),
    )

    with app.app_context():
        result = SmolLM2ClassifierService.score_log_sample(
            sample,
            event_text,
        )

    assert result["status"] == "invalid_input"
    assert result["error_code"] == expected_error
    assert result["requires_human_review"] is True


def test_classifier_rejects_prompt_over_token_limit(
    app,
    monkeypatch,
    tmp_path,
):
    sample = create_ssh_log_sample()
    app.config["AI_CLASSIFIER_ENABLED"] = True
    app.config["AI_CLASSIFIER_ADAPTER_DIR"] = str(tmp_path)
    app.config["AI_CLASSIFIER_MAX_INPUT_TOKENS"] = 3
    model = FakeClassifierModel()
    monkeypatch.setattr(
        SmolLM2ClassifierService,
        "_load_runtime",
        classmethod(
            lambda cls, adapter_dir: (
                FakeClassifierTorch,
                model,
                FakeClassifierTokenizer({}),
            )
        ),
    )

    with app.app_context():
        result = SmolLM2ClassifierService.score_log_sample(
            sample,
            "routine event",
        )

    assert result["status"] == "invalid_input"
    assert result["error_code"] == "input_exceeds_token_limit"
    assert model.generation_options is None


def test_missing_classifier_adapter_does_not_block_ollama_candidate(
    app, monkeypatch, tmp_path
):
    sample = create_ssh_log_sample()
    app.config["AI_CLASSIFIER_ENABLED"] = True
    app.config["AI_CLASSIFIER_ADAPTER_DIR"] = str(tmp_path / "missing")
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (valid_model_result(), "llama3.2:3b"),
    )

    with app.app_context():
        result, created = AIAnalysisService.analyze_log_sample(sample.id)
        rule = AIRule.query.filter_by(source_log_sample_id=sample.id).one()

        assert created is True
        assert result["classifier"]["status"] == "unavailable"
        assert result["classifier"]["error_code"] == "adapter_not_found"
        assert result["classifier"]["requires_human_review"] is True
        assert rule.status == "candidate"


def test_classifier_does_not_create_rule_when_ollama_phrase_is_rejected(
    app, monkeypatch, tmp_path
):
    sample = create_ssh_log_sample()
    app.config["AI_CLASSIFIER_ENABLED"] = True
    app.config["AI_CLASSIFIER_ADAPTER_DIR"] = str(tmp_path)
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (
            valid_model_result(rule_message_contains="Not in event"),
            "llama3.2:3b",
        ),
    )
    monkeypatch.setattr(
        SmolLM2ClassifierService,
        "score_log_sample",
        lambda sample, event_text: {
            "status": "scored",
            "prediction": {"detected": True},
            "requires_human_review": True,
        },
    )

    with app.app_context():
        result, created = AIAnalysisService.analyze_log_sample(sample.id)

        assert created is False
        assert result["rule_validation"]["valid"] is False
        assert "classifier" not in result
        assert AIRule.query.filter_by(source_log_sample_id=sample.id).count() == 0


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


def test_analysis_rejects_unverified_run_evidence(app, monkeypatch):
    sample = create_ssh_log_sample()
    sample.attack_run.evidence_status = "execution_unverified"
    db.session.commit()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: pytest.fail("Unverified event reached Ollama"),
    )

    with app.app_context():
        with pytest.raises(
            InvalidAnalysisEvent,
            match="completed run with verified evidence",
        ):
            AIAnalysisService.analyze_log_sample(sample.id)


def test_analysis_rejects_unsupported_event_origin(app, monkeypatch):
    sample = create_ssh_log_sample()
    sample.parsed_data = {
        **sample.parsed_data,
        "event_origin": "synthetic_fixture",
    }
    db.session.commit()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: pytest.fail("Unsupported event origin reached Ollama"),
    )

    with app.app_context():
        with pytest.raises(
            InvalidAnalysisEvent,
            match="supported collection provenance",
        ):
            AIAnalysisService.analyze_log_sample(sample.id)


def test_analysis_rejects_unallowlisted_journal_unit(app, monkeypatch):
    sample = create_ssh_log_sample()
    sample.parsed_data = {
        **sample.parsed_data,
        "event_origin": "native_systemd_journal",
        "journal_event": {
            **sample.parsed_data["journal_event"],
            "_SYSTEMD_UNIT": "untrusted.service",
        },
    }
    db.session.commit()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: pytest.fail("Unsupported event reached Ollama"),
    )

    with app.app_context():
        with pytest.raises(InvalidAnalysisEvent, match="supported SSH and audit"):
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


def test_ollama_can_propose_a_safe_phrase_from_structured_audit_message(
    app,
    monkeypatch,
):
    observed_schema = {}
    observed_prompt = {}

    class FakeResponse:
        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {
                "model": "llama3.2:3b",
                "message": {
                    "content": json.dumps(valid_model_result(
                        rule_message_contains="PROCTITLE",
                    )),
                },
            }

    def fake_post(url, *, json, timeout):
        observed_schema.update(json["format"])
        observed_prompt.update(json)
        return FakeResponse()

    monkeypatch.setattr(
        OllamaService,
        "get_status",
        lambda: {
            "status": "available",
            "base_url": "http://127.0.0.1:11434",
            "configured_model": "llama3.2:3b",
            "model_available": True,
            "available_models": ["llama3.2:3b"],
        },
    )
    monkeypatch.setattr(
        "app.services.ollama_service.requests.post",
        fake_post,
    )

    encoded_command = b"useradd\0--system\0[private-account]".hex()
    with app.app_context():
        result, model_name = OllamaService.analyze_event({
            "message": (
                "type=PROCTITLE msg=audit(123): "
                f"proctitle={encoded_command}"
            ),
            "model_message": (
                "type=PROCTITLE msg=audit(123): proctitle=[redacted]"
            ),
            "event_origin": "controlled_lab_auditd",
            "systemd_unit": "auditd",
            "auditd_command": "useradd --system [redacted]",
        })

    assert model_name == "llama3.2:3b"
    assert result["rule_message_contains"] == "PROCTITLE"
    assert "PROCTITLE" in observed_schema["properties"][
        "rule_message_contains"
    ]["enum"]
    prompt = "\n".join(
        message["content"] for message in observed_prompt["messages"]
    )
    assert "Auditd PROCTITLE records are process-execution evidence" in prompt
    assert "useradd --system [redacted]" in prompt
    assert encoded_command not in prompt
    assert "proctitle=[redacted]" in prompt


def test_auditd_proctitle_is_decoded_with_arguments_redacted(app, monkeypatch):
    sample = create_auditd_log_sample()
    encoded_command = (
        b"useradd\0--system\0--shell\0/usr/sbin/nologin\0"
        b"infra_sim_private_account\0"
    ).hex()
    sample.parsed_data = {
        **sample.parsed_data,
        "journal_event": {
            **sample.parsed_data["journal_event"],
            "MESSAGE": (
                "type=PROCTITLE msg=audit(123): "
                f"proctitle={encoded_command}"
            ),
        },
    }
    db.session.commit()
    evidence_seen = []

    def fake_inference(evidence):
        evidence_seen.append(evidence)
        return (
            valid_auditd_model_result(
                title="Audit process execution",
                rule_name="Audit Process",
                rule_message_contains="PROCTITLE",
            ),
            "llama3.2:3b",
        )

    monkeypatch.setattr(OllamaService, "analyze_event", fake_inference)

    with app.app_context():
        AIAnalysisService.analyze_log_sample(sample.id)

    evidence = evidence_seen[0]
    assert evidence["auditd_command"] == (
        "useradd --system --shell [redacted] [redacted]"
    )
    assert evidence["model_message"].endswith("proctitle=[redacted]")
    assert encoded_command not in evidence["model_message"]
    assert "infra_sim_private_account" not in evidence["auditd_command"]


def test_auditd_ssh_authentication_claim_is_rejected_without_candidate(
    app,
    monkeypatch,
):
    sample = create_auditd_log_sample()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (
            valid_model_result(
                title="Failed SSH Authentication",
                explanation="A single failed SSH authentication event.",
                rule_name="Failed SSH Authentication",
                rule_message_contains="EXECVE",
            ),
            "llama3.2:3b",
        ),
    )

    with app.app_context():
        analysis, created = AIAnalysisService.analyze_log_sample(sample.id)

    assert created is False
    assert analysis["detected"] is False
    assert analysis["title"] == "Unverified event classification"
    assert analysis["rule_validation"]["status"] == "rejected"
    assert any(
        "Authentication claims require an SSH journal event" in error
        for error in analysis["rule_validation"]["errors"]
    )
    assert AIRule.query.filter_by(source_log_sample_id=sample.id).count() == 0


def test_saved_auditd_rule_with_legacy_ssh_claim_is_rejected(
    app,
    client,
    monkeypatch,
):
    sample = create_auditd_log_sample()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (
            valid_auditd_model_result(),
            "llama3.2:3b",
        ),
    )
    monkeypatch.setattr(
        SplunkService,
        "create_search_job",
        lambda query: pytest.fail("Unsupported rule reached Splunk"),
    )

    with app.app_context():
        analysis, created = AIAnalysisService.analyze_log_sample(sample.id)
        assert created is True
        rule = AIRule.query.filter_by(source_log_sample_id=sample.id).one()

        updated_analysis = dict(analysis)
        updated_analysis["title"] = "Failed SSH Authentication"
        updated_analysis["explanation"] = (
            "A single failed SSH authentication event."
        )
        rule.rule_name = "Failed SSH Authentication"
        rule.analysis_result = updated_analysis
        rule_id = rule.id
        db.session.commit()
        repeated_analysis, repeated_created = (
            AIAnalysisService.analyze_log_sample(sample.id)
        )
        stored_rule = db.session.get(AIRule, rule_id)
        assert repeated_created is False
        assert repeated_analysis["title"] == "Unverified event classification"
        assert "ai_rule_id" not in repeated_analysis
        assert repeated_analysis["rule_validation"]["valid"] is False
        assert stored_rule.analysis_result["title"] == (
            "Failed SSH Authentication"
        )

    response = client.post(f"/api/ai-rules/{rule_id}/validate")

    assert response.status_code == 422
    assert "Authentication claims require an SSH journal event" in (
        response.get_json()["message"]
    )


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
    client.application.config["AI_CLASSIFIER_ENABLED"] = False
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
    models = response.get_json()["models"]
    assert models["operational_rule_generator"]["model_name"] == "llama3.2:3b"
    assert models["operational_rule_generator"]["model_revision"] is None
    assert models["operational_rule_generator"]["status"] == "available"
    assert models["optional_advisory_classifier"]["status"] == "disabled"
    assert models["optional_advisory_classifier"]["artifact_type"] == (
        "peft_lora_adapter"
    )
    assert models["optional_advisory_classifier"]["model_name"] == (
        "HuggingFaceTB/SmolLM2-135M-Instruct"
    )
    assert models["optional_advisory_classifier"]["model_revision"] == (
        MODEL_REVISION
    )
    assert models["optional_advisory_classifier"]["artifact_version"] == "1"
    assert models["offline_classification_head"]["status"] == (
        "offline_not_served"
    )
    assert models["offline_classification_head"]["artifact_type"] == (
        "frozen_smollm2_linear_head"
    )
    assert models["offline_classification_head"]["model_revision"] == (
        MODEL_REVISION
    )
    assert models["offline_classification_head"]["artifact_version"] == "1"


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


def test_auditd_rule_uses_backend_source_and_matches_mocked_splunk_event(
    app, monkeypatch
):
    sample = create_auditd_log_sample()
    evidence_seen = []

    def fake_inference(evidence):
        evidence_seen.append(evidence)
        return (
            valid_auditd_model_result(
                title="Audit useradd execution",
            ),
            "llama3.2:3b",
        )

    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        fake_inference,
    )
    splunk_queries = []

    def fake_create_search_job(query):
        splunk_queries.append(query)
        return {"sid": "auditd-search"}

    monkeypatch.setattr(
        SplunkService,
        "create_search_job",
        fake_create_search_job,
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
            "_raw": '{"MESSAGE":"type=EXECVE a0=useradd"}',
        }],
    )

    with app.app_context():
        result, created = AIAnalysisService.analyze_log_sample(sample.id)
        assert created is True
        assert evidence_seen[0]["systemd_unit"] == "auditd"
        assert evidence_seen[0]["splunk_source"] == "systemd:journal:auditd"
        expected_query = (
            'search index=fyp_security sourcetype=_json '
            'source="systemd:journal:auditd" host="fyp-linux-target" '
            'earliest=-7d "useradd"'
        )
        assert result["rule_validation"]["query"] == expected_query

        rule = AIRule.query.filter_by(source_log_sample_id=sample.id).one()
        assert rule.detection_query == expected_query
        validation = AIAnalysisService.validate_saved_rule(rule.id)
        assert splunk_queries == [expected_query]
        assert validation["rule_validation"]["splunk_syntax_verified"] is True
        assert validation["rule_validation"]["sample_event_matched"] is True


def test_controlled_hec_rule_uses_exact_run_event_and_upgrades_legacy_query(
    app,
    monkeypatch,
):
    sample = create_auditd_log_sample()
    event_id = "a" * 64
    sample.parsed_data = {
        **sample.parsed_data,
        "_splunk_event_id": event_id,
    }
    db.session.commit()
    event = sample.parsed_data["journal_event"]
    splunk_queries = []

    def fake_create_search_job(query):
        splunk_queries.append(query)
        return {"sid": "controlled-hec-search"}

    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (
            valid_auditd_model_result(
                title="Audit useradd execution",
                rule_name="Audit Useradd",
                rule_message_contains="useradd",
            ),
            "llama3.2:3b",
        ),
    )
    monkeypatch.setattr(
        SplunkService,
        "create_search_job",
        fake_create_search_job,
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
            "_raw": json.dumps({
                "_infrasecure_event_id": event_id,
                "attack_run_id": sample.attack_run_id,
                "event_origin": "controlled_lab_auditd",
                "test_only": False,
                "journal_event": event,
            }),
        }],
    )

    with app.app_context():
        result, created = AIAnalysisService.analyze_log_sample(sample.id)
        rule = AIRule.query.filter_by(source_log_sample_id=sample.id).one()
        expected_query = (
            'search index=fyp_security sourcetype=_json '
            'source="infrasecure:journald" host="fyp-linux-target" '
            f'earliest=-7d attack_run_id={sample.attack_run_id} '
            f'"{event_id}" "useradd"'
        )
        legacy_query = (
            'search index=fyp_security sourcetype=_json '
            'source="systemd:journal:auditd" host="fyp-linux-target" '
            'earliest=-7d "useradd"'
        )

        assert created is True
        assert result["rule_validation"]["query"] == expected_query
        assert rule.detection_query == expected_query

        validation = AIAnalysisService.validate_saved_rule(rule.id)
        assert validation["rule_validation"]["sample_event_matched"] is True
        assert validation["rule_validation"]["matching_event_count"] == 1
        assert validation["rule_validation"]["query_updated"] is False

        legacy_analysis = dict(rule.analysis_result)
        legacy_validation = dict(legacy_analysis["rule_validation"])
        legacy_validation["query"] = legacy_query
        legacy_analysis["rule_validation"] = legacy_validation
        rule.detection_query = legacy_query
        rule.analysis_result = legacy_analysis
        db.session.commit()

        upgraded = AIAnalysisService.validate_saved_rule(rule.id)
        assert upgraded["rule_validation"]["query_updated"] is True
        assert upgraded["rule_validation"]["query"] == expected_query
        assert upgraded["rule_validation"]["sample_event_matched"] is True
        assert rule.detection_query == expected_query
        assert splunk_queries == [expected_query, expected_query]


def test_invalid_splunk_event_id_cannot_be_used_in_generated_query(
    app,
    monkeypatch,
):
    sample = create_auditd_log_sample()
    sample.parsed_data = {
        **sample.parsed_data,
        "_splunk_event_id": '" on error | delete',
    }
    db.session.commit()
    monkeypatch.setattr(
        OllamaService,
        "analyze_event",
        lambda evidence: (
            valid_auditd_model_result(),
            "llama3.2:3b",
        ),
    )

    with app.app_context():
        with pytest.raises(
            InvalidAnalysisEvent,
            match="invalid Splunk provenance",
        ):
            AIAnalysisService.analyze_log_sample(sample.id)

        assert AIRule.query.filter_by(
            source_log_sample_id=sample.id
        ).count() == 0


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
