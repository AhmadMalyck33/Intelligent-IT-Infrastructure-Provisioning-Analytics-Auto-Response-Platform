from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db
from app.models import (
    AIRule,
    AttackRun,
    BaselineComparison,
    Evaluation,
    LogSample,
    System,
)
from app.services.evaluation_service import (
    EvaluationWorkflowService,
    InvalidEvaluationDataset,
)
from app.services import splunk_service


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

    start_base = datetime.now(timezone.utc) - timedelta(hours=1)
    groups = []
    for run_number in range(10):
        is_positive = run_number < 5
        started_at = start_base + timedelta(minutes=run_number * 5)
        completed_at = started_at + timedelta(minutes=1)
        run = AttackRun(
            system_id=system.id,
            technique_id="T1110" if is_positive else "BENIGN",
            technique_name=(
                "SSH authentication failure"
                if is_positive
                else "Benign SSH administration"
            ),
            execution_status="completed",
            started_at=started_at,
            completed_at=completed_at,
        )
        db.session.add(run)
        db.session.flush()

        samples = []
        for event_number in range(3):
            event_time = started_at + timedelta(seconds=10 + event_number)
            message = (
                f"Invalid user demo{event_number} from 192.168.56.31"
                if is_positive
                else f"Accepted publickey for vagrant from 192.168.56.1"
            )
            sample = LogSample(
                attack_run_id=run.id,
                source="journald:fyp-linux-target",
                event_type=(
                    "authentication_failure"
                    if is_positive
                    else "benign_ssh_login"
                ),
                log_level="INFO",
                raw_log=message,
                parsed_data={
                    "simulation_type": (
                        "single_ssh_auth_failure"
                        if is_positive
                        else "benign_admin_workload"
                    ),
                    "journal_event": {
                        "_HOSTNAME": "fyp-linux-target",
                        "_SYSTEMD_UNIT": "ssh.service",
                        "MESSAGE": message,
                    },
                },
                timestamp=event_time,
            )
            db.session.add(sample)
            samples.append(sample)
        db.session.flush()
        groups.append({
            "run": run,
            "is_positive": is_positive,
            "samples": samples,
        })

    source_sample = groups[0]["samples"][0]
    rule = AIRule(
        attack_run_id=groups[0]["run"].id,
        source_log_sample_id=source_sample.id,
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
                    'source="systemd:journal:ssh" '
                    'host="fyp-linux-target" earliest=-7d "Invalid user"'
                ),
            },
        },
        generated_by="Ollama",
        model_name="llama3.2:3b",
        status="candidate",
    )
    db.session.add(rule)
    db.session.commit()

    labeled_events = [
        {
            "log_sample_id": sample.id,
            "is_positive": group["is_positive"],
            "label_reason": (
                "SSH invalid-user event"
                if group["is_positive"]
                else "Routine successful SSH login"
            ),
        }
        for group in groups
        for sample in group["samples"]
    ]
    return rule, source_sample, labeled_events


def mock_splunk_rest(monkeypatch, app, total_count=3, hit_count=2,
                     fail_on_search=False):
    searches = {}
    app.config["SPLUNK_REST_USERNAME"] = "mock-user"
    app.config["SPLUNK_REST_PASSWORD"] = "mock-password"
    app.config["SPLUNK_REST_URL"] = "https://127.0.0.1:8089"
    app.config["SPLUNK_REST_VERIFY_SSL"] = True

    class MockResponse:
        def __init__(self, payload):
            self.payload = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self.payload

    class MockSplunkSession:
        def __init__(self):
            self.auth = None
            self.verify = None

        def post(self, url, data, timeout):
            assert url.endswith("/services/search/jobs")
            assert data["output_mode"] == "json"
            assert timeout > 0
            if fail_on_search:
                raise RuntimeError("Splunk unavailable")
            sid = f"evaluation-{len(searches) + 1}"
            searches[sid] = data["search"]
            return MockResponse({"sid": sid})

        def get(self, url, params, timeout):
            assert params["output_mode"] == "json"
            assert timeout > 0
            sid = next(
                (search_id for search_id in searches if search_id in url),
                None,
            )
            assert sid is not None
            if url.endswith(f"/{sid}/results"):
                assert params["count"] == 10
                query = searches[sid]
                if "AS event_count" in query:
                    return MockResponse({
                        "results": [{"event_count": str(total_count)}],
                    })
                return MockResponse({
                    "results": [{"hit_count": str(hit_count)}],
                })
            assert url.endswith(f"/services/search/jobs/{sid}")
            return MockResponse({
                "entry": [{
                    "content": {
                        "dispatchState": "DONE",
                        "isDone": True,
                        "resultCount": 1,
                    },
                }],
            })

        def close(self):
            return None

    monkeypatch.setattr(
        splunk_service.requests,
        "Session",
        MockSplunkSession,
    )
    return searches


def test_splunk_evaluation_uses_run_holdout_and_persists_counts(
    app,
    monkeypatch,
):
    with app.app_context():
        rule, source_sample, labeled_events = create_labeled_samples()
        searches = mock_splunk_rest(monkeypatch, app)

        evaluation, comparison = (
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )
        )

        details = evaluation.evaluation_details
        split = details["train_test_split"]
        counts = details["confusion_matrix"]
        assert evaluation.evaluation_status == "completed"
        assert evaluation.evaluated_at is not None
        assert len(split["train_attack_run_ids"]) == 7
        assert len(split["test_attack_run_ids"]) == 3
        assert split["actual_train_fraction"] == 0.7
        assert split["actual_test_fraction"] == 0.3
        assert rule.attack_run_id in split["train_attack_run_ids"]
        assert rule.attack_run_id not in split["test_attack_run_ids"]
        assert source_sample.id in split["train_sample_ids"]
        assert source_sample.id not in split["test_sample_ids"]
        assert split["source_event_in_test_set"] is False
        assert details["evaluation_method"] == (
            "splunk_rest_attack_run_window_holdout"
        )
        assert counts == {
            "true_positive": 2,
            "false_positive": 4,
            "true_negative": 2,
            "false_negative": 1,
        }
        assert len(details["windows"]) == 3
        assert len(searches) == 6
        assert all(
            window["event_count"] == 3
            and window["hit_count"] == 2
            and window["miss_count"] == 1
            for window in details["windows"]
        )
        assert all("earliest=" in query and "latest=" in query
                   for query in searches.values())
        assert all("| where _time >=" in query for query in searches.values())
        assert all("Invalid user" not in query
                   for query in searches.values()
                   if "AS event_count" in query)
        assert all("Invalid user" in query
                   for query in searches.values()
                   if "AS hit_count" in query)
        assert comparison.baseline_confidence_score == 0.0
        assert comparison.comparison_details["evaluated_confusion_matrix"] == counts
        assert Evaluation.query.count() == 1
        assert BaselineComparison.query.count() == 1


def test_evaluation_rejects_mixed_labels_within_an_attack_run(app):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        negative_run_id = next(
            event["log_sample_id"]
            for event in labeled_events
            if not event["is_positive"]
        )
        event = next(
            item for item in labeled_events
            if item["log_sample_id"] == negative_run_id
        )
        event["is_positive"] = True

        with pytest.raises(
            InvalidEvaluationDataset,
            match="same label",
        ):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )

        assert Evaluation.query.count() == 0


def test_evaluation_rejects_duplicate_sample_ids(app):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        labeled_events.append(dict(labeled_events[0]))

        with pytest.raises(InvalidEvaluationDataset, match="only once"):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )


def test_evaluation_rejects_test_only_samples(app):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        sample_id = labeled_events[-1]["log_sample_id"]
        sample = db.session.get(LogSample, sample_id)
        sample.parsed_data = {
            **sample.parsed_data,
            "test_only": True,
        }
        db.session.commit()

        with pytest.raises(InvalidEvaluationDataset, match="test-only"):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )


def test_evaluation_requires_source_event_in_training_data(app):
    with app.app_context():
        rule, source_sample, labeled_events = create_labeled_samples()
        labeled_events = [
            item for item in labeled_events
            if item["log_sample_id"] != source_sample.id
        ]

        with pytest.raises(
            InvalidEvaluationDataset,
            match="source event in the labeled training data",
        ):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )


def test_api_creates_splunk_backed_evaluation_and_baseline(
    client,
    app,
    monkeypatch,
):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        rule_id = rule.id
    searches = mock_splunk_rest(monkeypatch, app)

    response = client.post(
        "/api/evaluations/run-labeled",
        json={
            "ai_rule_id": rule_id,
            "labeled_events": labeled_events,
        },
    )

    assert response.status_code == 201
    result = response.get_json()
    details = result["evaluation"]["evaluation_details"]
    assert details["evaluation_method"] == (
        "splunk_rest_attack_run_window_holdout"
    )
    assert details["windows"][0]["detection_query"]
    assert len(searches) == 6
    assert result["baseline_comparison"]["baseline_rule_name"] == (
        "No-alert baseline (always negative)"
    )


def test_api_reports_splunk_failure_without_persisting_evaluation(
    client,
    app,
    monkeypatch,
):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        rule_id = rule.id

    mock_splunk_rest(
        monkeypatch,
        app,
        fail_on_search=True,
    )
    response = client.post(
        "/api/evaluations/run-labeled",
        json={
            "ai_rule_id": rule_id,
            "labeled_events": labeled_events,
        },
    )

    assert response.status_code == 502
    assert response.get_json()["error"] == (
        "Splunk could not execute the evaluation searches"
    )
    with app.app_context():
        assert Evaluation.query.count() == 0
        assert BaselineComparison.query.count() == 0


def test_metrics_report_undefined_precision_for_no_positive_predictions():
    metrics = EvaluationWorkflowService._metrics(0, 0, 2, 1)

    assert metrics["precision"] is None
    assert metrics["recall"] == 0
    assert metrics["f1_score"] == 0
    assert metrics["accuracy"] == 2 / 3
