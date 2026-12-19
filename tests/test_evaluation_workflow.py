from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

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


def create_labeled_samples(auditd=False, positive_technique="T1110"):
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
    phrase = "useradd" if auditd else "Invalid user"
    source_name = (
        "systemd:journal:auditd"
        if auditd
        else "systemd:journal:ssh"
    )
    groups = []
    for run_number in range(12):
        is_positive = run_number < 6
        started_at = start_base + timedelta(minutes=run_number * 5)
        completed_at = started_at + timedelta(minutes=2)
        run = AttackRun(
            system_id=system.id,
            technique_id=positive_technique if is_positive else "BENIGN",
            technique_name=(
                "Local Account Creation"
                if positive_technique == "T1136.001"
                else "SSH authentication failure"
                if is_positive
                else "Benign SSH administration"
            ),
            attack_name=(
                "Controlled test scenario"
                if is_positive
                else f"benign_admin_workload:{run_number + 1:032x}"
            ),
            test_name=(
                "controlled_test_scenario"
                if is_positive
                else "benign_admin_workload"
            ),
            execution_status="completed",
            execution_id=f"{run_number + 1:032x}" if is_positive else None,
            evidence_status="verified" if is_positive else "pending",
            evidence_details=(
                {"verification_status": "verified"}
                if is_positive
                else None
            ),
            started_at=started_at,
            completed_at=completed_at,
        )
        db.session.add(run)
        db.session.flush()

        samples = []
        for event_number in range(3):
            event_time = started_at + timedelta(seconds=10 + event_number)
            if auditd:
                message = (
                    f"type=EXECVE a0=useradd demo{event_number}"
                    if is_positive
                    else (
                        "type=SYSCALL syscall=execve success=yes "
                        f"key=infrasecure_execve auid=1000 "
                        f"a0=whoami event={event_number}"
                    )
                )
            else:
                message = (
                    f"Invalid user demo{event_number} from 192.168.56.31"
                    if is_positive
                    else "Accepted publickey for vagrant from 192.168.56.1"
                )
            journal_event = {
                "_HOSTNAME": "fyp-linux-target",
                "MESSAGE": message,
                "__CURSOR": f"cursor-{run.id}-{event_number}",
                "__REALTIME_TIMESTAMP": str(
                    int(event_time.timestamp() * 1_000_000)
                ),
            }
            if auditd:
                journal_event["SYSLOG_FACILITY"] = "22"
            else:
                journal_event["_SYSTEMD_UNIT"] = "ssh.service"
            parsed_data = {
                "simulation_type": (
                    "single_ssh_auth_failure"
                    if is_positive
                    else "benign_admin_workload"
                ),
                "journal_event": journal_event,
            }
            if is_positive:
                evidence_source = "auditd" if auditd else "journal"
                parsed_data.update({
                    "technique_id": run.technique_id,
                    "system_id": system.id,
                    "execution_id": run.execution_id,
                    "event_origin": (
                        "controlled_lab_auditd"
                        if auditd
                        else "controlled_lab_simulation"
                    ),
                    "evidence_source": evidence_source,
                    "evidence_verification": "action_specific",
                })
                identity = json.dumps(
                    {
                        "execution_id": run.execution_id,
                        "evidence_source": evidence_source,
                        "event": journal_event,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                parsed_data["_splunk_event_id"] = hashlib.sha256(
                    identity.encode("utf-8")
                ).hexdigest()
            else:
                parsed_data.update({
                    "label": "benign",
                    "sample_type": "benign_admin_workload",
                    "workload_id": f"{run_number + 1:032x}",
                    "session_id": (
                        f"{run_number * 10 + event_number + 1:032x}"
                    ),
                    "event_origin": (
                        "native_auditd"
                        if auditd
                        else "native_systemd_journal"
                    ),
                    "_splunk_event_id": hashlib.sha256(
                        journal_event["__CURSOR"].encode("utf-8")
                    ).hexdigest(),
                })
            sample = LogSample(
                attack_run_id=run.id,
                source="journald:fyp-linux-target",
                event_type="audit_execve" if auditd else (
                    "authentication_failure"
                    if is_positive
                    else "benign_ssh_login"
                ),
                log_level="INFO",
                raw_log=message,
                parsed_data=parsed_data,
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
            f'source="{source_name}" host="fyp-linux-target" '
            f'earliest=-7d "{phrase}"'
        ),
        explanation="Candidate generated from the source journal event.",
        remediation="Review adjacent SSH authentication logs.",
        analysis_result={
            "rule_validation": {
                "valid": True,
                "splunk_syntax_verified": True,
                "sample_event_matched": True,
                "message_phrase": phrase,
                "query": (
                    'search index=fyp_security sourcetype=_json '
                    f'source="{source_name}" '
                    f'host="fyp-linux-target" earliest=-7d "{phrase}"'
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


def mock_splunk_rest(
    monkeypatch,
    app,
    total_count=3,
    hit_count=2,
    fail_on_search=False,
    empty_ttd_results=False,
    detection_offset_seconds=5.0,
    hit_count_by_query_fragment=None,
):
    searches = {}
    app.config["SPLUNK_REST_USERNAME"] = "mock-user"
    app.config["SPLUNK_REST_PASSWORD"] = "mock-password"
    app.config["SPLUNK_REST_URL"] = "https://127.0.0.1:8089"

    class MockResponse:
        def __init__(self, payload):
            self.payload = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self.payload

    class MockSplunkSession:
        @staticmethod
        def result_hit_count(query):
            for fragment, result_count in (
                hit_count_by_query_fragment or {}
            ).items():
                if fragment in query:
                    return result_count
            return hit_count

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
                (
                    search_id
                    for search_id in searches
                    if url.endswith(f"/{search_id}")
                    or url.endswith(f"/{search_id}/results")
                ),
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
                if "AS hit_count" in query:
                    return MockResponse({
                        "results": [{
                            "hit_count": str(self.result_hit_count(query)),
                        }],
                    })
                assert "AS first_detection_time" in query
                if empty_ttd_results:
                    return MockResponse({"results": []})
                if self.result_hit_count(query) == 0:
                    return MockResponse({
                        "results": [{"first_detection_time": None}],
                    })
                start_match = re.search(
                    r"_time >= ([0-9]+(?:\.[0-9]+)?)",
                    query,
                )
                assert start_match is not None
                if isinstance(
                    detection_offset_seconds,
                    (list, tuple),
                ):
                    ttd_index = sum(
                        "AS first_detection_time" in saved_query
                        for saved_query in searches.values()
                    ) - 1
                    offset = detection_offset_seconds[ttd_index]
                else:
                    offset = detection_offset_seconds
                first_detection_time = float(start_match.group(1)) + offset
                return MockResponse({
                    "results": [{
                        "first_detection_time": str(first_detection_time),
                    }],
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


def test_approved_validated_rule_passes_evaluation_preflight(app):
    with app.app_context():
        rule, source_sample, _ = create_labeled_samples()
        rule.status = "approved"
        db.session.commit()

        source, phrase, index_name = (
            EvaluationWorkflowService._validate_rule(rule)
        )

        assert source["sample"].id == source_sample.id
        assert phrase == "Invalid user"
        assert index_name == "fyp_security"


def test_splunk_evaluation_uses_run_holdout_and_persists_counts(
    app,
    monkeypatch,
):
    with app.app_context():
        rule, source_sample, labeled_events = create_labeled_samples()
        searches = mock_splunk_rest(
            monkeypatch,
            app,
            detection_offset_seconds=(2.0, 8.0),
        )

        evaluation, comparisons = (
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
        assert len(split["train_attack_run_ids"]) == 8
        assert len(split["test_attack_run_ids"]) == 4
        assert split["actual_train_fraction"] == pytest.approx(2 / 3)
        assert split["actual_test_fraction"] == pytest.approx(1 / 3)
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
            "false_positive": 2,
            "true_negative": 0,
            "false_negative": 0,
        }
        attack_test_windows = [
            window
            for window in details["windows"]
            if window["label"] == "attack"
        ]
        assert evaluation.time_to_detect == pytest.approx(5.0)
        assert all(
            window["time_to_detect_seconds"] in (2.0, 8.0)
            and "| stats min(_time) AS first_detection_time"
            in window["time_to_detect_query"]
            for window in attack_test_windows
        )
        assert len(attack_test_windows) == 2
        assert details["time_to_detect"]["measured_attack_windows"] == 2
        assert details["time_to_detect"]["mean_seconds"] == pytest.approx(5.0)
        assert details["time_to_detect_measured"] is True
        speed_score = 1.0 - 5.0 / 60.0
        expected_confidence = (
            0.5 * 1.0
            + 0.3 * (1 - 1.0)
            + 0.2 * speed_score
        )
        assert evaluation.confidence_score == pytest.approx(
            expected_confidence
        )
        assert details["confidence_score"]["speed_score"] == pytest.approx(
            speed_score
        )
        assert details["confidence_score_measured"] is True
        assert len(details["windows"]) == 4
        assert len(searches) == (
            2 * len(details["windows"]) + len(attack_test_windows)
        )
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
        assert comparisons == []
        assert details["always_negative_sanity_check"]["role"] == (
            "sanity_check_only"
        )
        assert BaselineComparison.query.count() == 0
        assert Evaluation.query.count() == 1


@pytest.mark.parametrize("empty_ttd_results", [False, True])
def test_missing_attack_detection_timestamp_stores_null_metrics_with_reason(
    app,
    monkeypatch,
    empty_ttd_results,
):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        mock_splunk_rest(
            monkeypatch,
            app,
            hit_count=0,
            empty_ttd_results=empty_ttd_results,
        )

        evaluation, _ = EvaluationWorkflowService.evaluate_labeled_rule(
            rule.id,
            labeled_events,
        )

        assert evaluation.time_to_detect is None
        assert evaluation.confidence_score is None
        details = evaluation.evaluation_details
        assert details["time_to_detect_measured"] is False
        assert details["time_to_detect"]["mean_seconds"] is None
        assert details["time_to_detect"]["unavailable_reason"]
        assert details["confidence_score_measured"] is False
        assert details["confidence_score"]["value"] is None
        assert details["confidence_score"]["unavailable_reason"]
        attack_windows = [
            window
            for window in details["windows"]
            if window["label"] == "attack"
        ]
        assert attack_windows
        assert all(
            window["time_to_detect_seconds"] is None
            and window["time_to_detect_unavailable_reason"]
            for window in attack_windows
        )
        persisted = db.session.get(Evaluation, evaluation.id)
        assert persisted.time_to_detect is None
        assert persisted.confidence_score is None


def test_speed_score_is_zero_when_mean_detection_time_exceeds_one_minute(
    app,
    monkeypatch,
):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        mock_splunk_rest(
            monkeypatch,
            app,
            detection_offset_seconds=70.0,
        )

        evaluation, _ = EvaluationWorkflowService.evaluate_labeled_rule(
            rule.id,
            labeled_events,
        )

        assert evaluation.time_to_detect == pytest.approx(70.0)
        assert evaluation.evaluation_details["confidence_score"][
            "speed_score"
        ] == 0.0
        assert evaluation.confidence_score == pytest.approx(
            0.5 * 1.0 + 0.3 * (1 - 1.0)
        )


def test_splunk_evaluation_supports_auditd_events_with_mocked_responses(
    app,
    monkeypatch,
):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples(auditd=True)
        searches = mock_splunk_rest(monkeypatch, app)

        evaluation, _ = EvaluationWorkflowService.evaluate_labeled_rule(
            rule.id,
            labeled_events,
        )

        assert evaluation.evaluation_status == "completed"
        attack_test_windows = [
            window
            for window in evaluation.evaluation_details["windows"]
            if window["label"] == "attack"
        ]
        assert len(searches) == (
            2 * len(evaluation.evaluation_details["windows"])
            + len(attack_test_windows)
        )
        assert all(
            'source="systemd:journal:auditd"' in query
            for query in searches.values()
        )
        assert all(
            'source="systemd:journal:ssh"' not in query
            for query in searches.values()
        )
        assert all(
            '"useradd"' in query
            for query in searches.values()
            if "AS hit_count" in query
        )


def test_technique_baselines_use_the_same_mocked_splunk_windows(
    app,
    monkeypatch,
):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples(
            auditd=True,
            positive_technique="T1136.001",
        )
        searches = mock_splunk_rest(
            monkeypatch,
            app,
            hit_count=2,
            detection_offset_seconds=4.0,
            hit_count_by_query_fragment={
                '"type=EXECVE" "a0=useradd"': 1,
            },
        )

        evaluation, comparisons = (
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )
        )

        assert len(comparisons) == 2
        assert BaselineComparison.query.count() == 2
        test_window_count = len(evaluation.evaluation_details["windows"])
        attack_window_count = sum(
            window["label"] == "attack"
            for window in evaluation.evaluation_details["windows"]
        )
        assert len(searches) == (
            2 * test_window_count
            + attack_window_count
            + 2 * (test_window_count + attack_window_count)
        )
        assert evaluation.evaluation_details[
            "always_negative_sanity_check"
        ]["role"] == "sanity_check_only"

        splunk_style, manual = comparisons
        assert splunk_style.comparison_details["baseline_kind"] == (
            "splunk_style_rule"
        )
        assert manual.comparison_details["baseline_kind"] == "manual_rule"
        assert all(
            comparison.comparison_details["technique_id"] == "T1136.001"
            for comparison in comparisons
        )
        assert splunk_style.baseline_detection_query.startswith(
            'search index=fyp_security sourcetype=_json '
            'source="systemd:journal:auditd" '
        )
        assert splunk_style.comparison_details["confusion_matrix"] == {
            "true_positive": 2,
            "false_positive": 2,
            "true_negative": 0,
            "false_negative": 0,
        }
        assert manual.comparison_details["confusion_matrix"] == {
            "true_positive": 2,
            "false_positive": 2,
            "true_negative": 0,
            "false_negative": 0,
        }
        for comparison in comparisons:
            assert comparison.baseline_time_to_detect == pytest.approx(4.0)
            assert comparison.comparison_details["detection_delay"][
                "mean_seconds"
            ] == pytest.approx(4.0)
            windows = comparison.comparison_details["windows"]
            assert len(windows) == 4
            assert all(
                "earliest=" in window["detection_query"]
                and "latest=" in window["detection_query"]
                and "| where _time >=" in window["detection_query"]
                for window in windows
            )
        assert manual.comparison_details[
            "manual_authoring_time_seconds"
        ] is None


def test_baseline_confidence_and_delay_remain_null_without_detection(
    app,
    monkeypatch,
):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples(
            auditd=True,
            positive_technique="T1136.001",
        )
        mock_splunk_rest(
            monkeypatch,
            app,
            hit_count=0,
        )

        _evaluation, comparisons = (
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )
        )

        assert len(comparisons) == 2
        assert [
            (
                comparison.baseline_time_to_detect,
                comparison.baseline_confidence_score,
                comparison.comparison_details["detection_delay"][
                    "mean_seconds"
                ],
            )
            for comparison in comparisons
        ] == [(None, None, None), (None, None, None)]


def test_baseline_catalogs_cover_the_same_ten_implemented_techniques():
    catalogs = EvaluationWorkflowService._load_baseline_rules()
    expected_techniques = {
        "T1059.004",
        "T1053.003",
        "T1070.002",
        "T1136.001",
        "T1087.001",
        "T1082",
        "T1016",
        "T1057",
        "T1098.004",
        "T1548.003",
    }

    assert set(catalogs["splunk_style_rule"]) == expected_techniques
    assert set(catalogs["manual_rule"]) == expected_techniques
    assert all(
        rule["authoring_time_seconds"] is None
        for rule in catalogs["manual_rule"].values()
    )


def test_evaluation_rejects_mixed_journal_source_pairs(app):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples(auditd=True)
        sample = db.session.get(
            LogSample,
            labeled_events[3]["log_sample_id"],
        )
        journal_event = dict(sample.parsed_data["journal_event"])
        journal_event.pop("SYSLOG_FACILITY")
        journal_event["_SYSTEMD_UNIT"] = "ssh.service"
        sample.parsed_data = {
            **sample.parsed_data,
            "journal_event": journal_event,
        }
        db.session.commit()

        with pytest.raises(
            InvalidEvaluationDataset,
            match="verified action-specific attack provenance",
        ):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )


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
            match="label conflicts with its verified run provenance",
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


def test_evaluation_rejects_duplicate_events_with_different_sample_ids(app):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        first_id = labeled_events[0]["log_sample_id"]
        second_id = labeled_events[1]["log_sample_id"]
        first = db.session.get(LogSample, first_id)
        second = db.session.get(LogSample, second_id)
        duplicate_journal = dict(first.parsed_data["journal_event"])
        duplicate_journal["MESSAGE"] = (
            second.parsed_data["journal_event"]["MESSAGE"]
        )
        duplicate_identity = json.dumps(
            {
                "execution_id": second.parsed_data["execution_id"],
                "evidence_source": second.parsed_data["evidence_source"],
                "event": duplicate_journal,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        second.parsed_data = {
            **second.parsed_data,
            "journal_event": duplicate_journal,
            "_splunk_event_id": hashlib.sha256(
                duplicate_identity.encode("utf-8")
            ).hexdigest(),
        }
        second.raw_log = first.raw_log
        db.session.commit()

        with pytest.raises(InvalidEvaluationDataset, match="Duplicate source event"):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )

        assert Evaluation.query.count() == 0


def test_evaluation_requires_five_independent_runs_per_label(app):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        attack_run_ids = {
            db.session.get(LogSample, item["log_sample_id"]).attack_run_id
            for item in labeled_events
            if item["is_positive"]
        }
        excluded_attack_run_ids = sorted(attack_run_ids)[-2:]
        labeled_events = [
            item
            for item in labeled_events
            if db.session.get(
                LogSample,
                item["log_sample_id"],
            ).attack_run_id not in excluded_attack_run_ids
        ]

        with pytest.raises(
            InvalidEvaluationDataset,
            match="at least 5 independent attack and benign runs",
        ):
            EvaluationWorkflowService.evaluate_labeled_rule(
                rule.id,
                labeled_events,
            )

        assert Evaluation.query.count() == 0


def test_evaluation_rejects_attack_labels_without_verified_provenance(app):
    with app.app_context():
        rule, _, labeled_events = create_labeled_samples()
        run = db.session.get(
            AttackRun,
            db.session.get(
                LogSample,
                labeled_events[0]["log_sample_id"],
            ).attack_run_id,
        )
        run.evidence_status = "execution_unverified"
        db.session.commit()

        with pytest.raises(
            InvalidEvaluationDataset,
            match="verified action-specific attack provenance",
        ):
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
        rule, _, labeled_events = create_labeled_samples(
            auditd=True,
            positive_technique="T1136.001",
        )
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
    dataset_manifest = details["dataset_manifest"]
    assert dataset_manifest["source"] == "database:log_samples"
    assert dataset_manifest["event_count"] == len(labeled_events)
    assert re.fullmatch(r"[0-9a-f]{64}", dataset_manifest["sha256"])
    assert all(
        item["ground_truth_provenance"]
        in {"verified_attack_run", "benign_workload"}
        for item in details["labels"]
    )
    assert details["windows"][0]["detection_query"]
    attack_test_windows = [
        window for window in details["windows"]
        if window["label"] == "attack"
    ]
    assert len(searches) == (
        2 * len(details["windows"])
        + len(attack_test_windows)
        + 2 * (len(details["windows"]) + len(attack_test_windows))
    )
    assert len(result["baseline_comparisons"]) == 2
    assert result["always_negative_sanity_check"]["role"] == (
        "sanity_check_only"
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
    assert response.get_json()["error"] == "evaluation_failed"
    assert response.get_json()["message"] == (
        "The evaluation could not be completed."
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
