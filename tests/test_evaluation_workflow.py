from datetime import datetime, timezone

import pytest

from app.extensions import db
from app.models import AIRule, AttackRun, BaselineComparison, LogSample, System
from app.services.evaluation_service import (
    EvaluationWorkflowService,
    InvalidEvaluationDataset,
)


def create_labeled_samples():
    system = System(
        name="Evaluation-Workflow-Lab",
        hostname="fyp-linux-target",
        ip_address="192.168.56.30",
        os_type="Ubuntu Linux",
        environment="lab",
        status="active",
    )
    db.session.add(system)
    db.session.flush()

    positive_run = AttackRun(
        system_id=system.id,
        technique_id="UNMAPPED",
        technique_name="Single SSH Authentication Failure",
        execution_status="completed",
    )
    negative_run = AttackRun(
        system_id=system.id,
        technique_id="T1059.004",
        technique_name="Unix Shell",
        execution_status="completed",
    )
    db.session.add_all([positive_run, negative_run])
    db.session.flush()

    positive = LogSample(
        attack_run_id=positive_run.id,
        source="journald:fyp-linux-target",
        event_type="authentication_failure",
        log_level="WARNING",
        raw_log="Native SSH authentication failure",
        parsed_data={
            "simulation_type": "single_ssh_auth_failure",
            "journal_event": {
                "_HOSTNAME": "fyp-linux-target",
                "_SYSTEMD_UNIT": "ssh.service",
                "MESSAGE": "Invalid user demo from 192.168.56.31 port 5555",
            },
        },
        timestamp=datetime.now(timezone.utc),
    )
    negative = LogSample(
        attack_run_id=negative_run.id,
        source="journald:fyp-linux-target",
        event_type="controlled_simulation",
        log_level="INFO",
        raw_log="Safe logger telemetry",
        parsed_data={
            "simulation_type": "safe_shell_telemetry",
            "journal_event": {
                "_HOSTNAME": "fyp-linux-target",
                "_SYSTEMD_UNIT": "session-10.scope",
                "MESSAGE": "InfraSecure safe shell telemetry",
            },
        },
        timestamp=datetime.now(timezone.utc),
    )
    db.session.add_all([positive, negative])
    db.session.flush()

    rule = AIRule(
        attack_run_id=positive_run.id,
        source_log_sample_id=positive.id,
        rule_name="SSH Invalid User",
        rule_type="SPL",
        detection_query=(
            'search index=fyp_security sourcetype=_json '
            'source="systemd:journal:ssh" host="fyp-linux-target" '
            'earliest=-7d "Invalid user"'
        ),
        explanation="Candidate generated from the source journal event.",
        remediation="Review adjacent SSH authentication logs.",
        analysis_result={
            "rule_validation": {
                "valid": True,
                "splunk_syntax_verified": True,
                "sample_event_matched": True,
                "message_phrase": "Invalid user",
                "query": (
                    'search index=fyp_security sourcetype=_json '
                    'source="systemd:journal:ssh" host="fyp-linux-target" '
                    'earliest=-7d "Invalid user"'
                ),
            },
        },
        generated_by="Ollama",
        model_name="llama3.2:3b",
        status="candidate",
    )
    db.session.add(rule)
    db.session.commit()
    return rule, positive, negative


def test_labeled_evaluation_persists_confusion_metrics_and_baseline(app):
    with app.app_context():
        rule, positive, negative = create_labeled_samples()
        evaluation, comparison = (
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                [
                    {
                        "log_sample_id": positive.id,
                        "is_positive": True,
                        "label_reason": (
                            "Native SSH journal message records an invalid user."
                        ),
                    },
                    {
                        "log_sample_id": negative.id,
                        "is_positive": False,
                        "label_reason": (
                            "This is the controlled safe-shell logger event, "
                            "not an SSH authentication failure."
                        ),
                    },
                ],
            )
        )

        assert evaluation.evaluation_status == "completed"
        assert evaluation.evaluated_at is not None
        assert evaluation.detection_success is True
        assert evaluation.evaluation_details["confusion_matrix"] == {
            "true_positive": 1,
            "false_positive": 0,
            "true_negative": 1,
            "false_negative": 0,
        }
        assert evaluation.evaluation_details["metrics"] == {
            "precision": 1.0,
            "recall": 1.0,
            "f1_score": 1.0,
            "accuracy": 1.0,
            "false_positive_rate": 0.0,
        }
        assert evaluation.evaluation_details["generalization_claim"] is False
        assert evaluation.evaluation_details["confidence_score_measured"] is False
        assert comparison.baseline_rule_name == "No-alert baseline (always negative)"
        assert comparison.comparison_details["baseline_confusion_matrix"] == {
            "true_positive": 0,
            "false_positive": 0,
            "true_negative": 1,
            "false_negative": 1,
        }
        assert comparison.detection_rate_difference == 1.0
        assert BaselineComparison.query.count() == 1


def test_evaluation_requires_both_labeled_classes(app):
    with app.app_context():
        rule, positive, negative = create_labeled_samples()
        with pytest.raises(
            InvalidEvaluationDataset,
            match="both positive and negative",
        ):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                [
                    {
                        "log_sample_id": positive.id,
                        "is_positive": True,
                        "label_reason": "Observed invalid-user SSH event.",
                    },
                    {
                        "log_sample_id": negative.id,
                        "is_positive": True,
                        "label_reason": "A second labeled positive event.",
                    },
                ],
            )

        assert db.session.query(BaselineComparison).count() == 0


def test_evaluation_rejects_duplicate_sample_ids(app):
    with app.app_context():
        rule, positive, _ = create_labeled_samples()
        with pytest.raises(InvalidEvaluationDataset, match="only once"):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                [
                    {
                        "log_sample_id": positive.id,
                        "is_positive": True,
                        "label_reason": "First label.",
                    },
                    {
                        "log_sample_id": positive.id,
                        "is_positive": False,
                        "label_reason": "Conflicting duplicate label.",
                    },
                ],
            )


def test_evaluation_rejects_test_only_samples(app):
    with app.app_context():
        rule, positive, negative = create_labeled_samples()
        negative.parsed_data = {
            **negative.parsed_data,
            "test_only": True,
        }
        db.session.commit()

        with pytest.raises(InvalidEvaluationDataset, match="test-only"):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                [
                    {
                        "log_sample_id": positive.id,
                        "is_positive": True,
                        "label_reason": "Observed invalid-user SSH event.",
                    },
                    {
                        "log_sample_id": negative.id,
                        "is_positive": False,
                        "label_reason": "Test-only fixture.",
                    },
                ],
            )


def test_api_creates_a_real_labeled_evaluation_and_baseline(client, app):
    with app.app_context():
        rule, positive, negative = create_labeled_samples()
        rule_id = rule.id
        positive_id = positive.id
        negative_id = negative.id

    response = client.post(
        "/api/evaluations/run-labeled",
        json={
            "ai_rule_id": rule_id,
            "labeled_events": [
                {
                    "log_sample_id": positive_id,
                    "is_positive": True,
                    "label_reason": "Invalid-user SSH journal event.",
                },
                {
                    "log_sample_id": negative_id,
                    "is_positive": False,
                    "label_reason": "Safe shell logger event.",
                },
            ],
        },
    )

    assert response.status_code == 201
    result = response.get_json()
    assert result["evaluation"]["evaluation_details"]["metrics"]["f1_score"] == 1.0
    assert result["baseline_comparison"]["baseline_rule_name"] == (
        "No-alert baseline (always negative)"
    )


def test_metrics_report_undefined_precision_for_no_positive_predictions():
    metrics = EvaluationWorkflowService._metrics(0, 0, 2, 1)

    assert metrics["precision"] is None
    assert metrics["recall"] == 0
    assert metrics["f1_score"] == 0
    assert metrics["accuracy"] == 2 / 3
