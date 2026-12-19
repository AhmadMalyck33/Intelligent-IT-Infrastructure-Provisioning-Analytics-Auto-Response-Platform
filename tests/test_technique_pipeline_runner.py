import importlib.util
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "backend" / "scripts" / "run_technique_pipeline.py"
SPEC = importlib.util.spec_from_file_location(
    "run_technique_pipeline",
    SCRIPT_PATH,
)
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


def _iso(value):
    return value.isoformat()


def _seed_run(run_id, technique_id, start, test_name):
    positive = technique_id != "BENIGN"
    return {
        "id": run_id,
        "system_id": 1,
        "technique_id": technique_id,
        "technique_name": "Test technique",
        "test_name": test_name,
        "attack_name": (
            "Controlled test scenario"
            if positive
            else f"benign_admin_workload:{run_id:032x}"
        ),
        "execution_status": "completed",
        "evidence_status": (
            "verified" if positive else "legacy_unverified"
        ),
        "execution_id": f"{run_id:032x}" if positive else None,
        "evidence_details": (
            {"verification_status": "verified"} if positive else None
        ),
        "started_at": _iso(start),
        "completed_at": _iso(start + timedelta(minutes=1)),
    }


def _seed_sample(sample_id, run_id, start, positive):
    parsed = {
        "test_only": False,
        "journal_event": {
            "__CURSOR": f"cursor-{run_id}-{sample_id}",
            "__REALTIME_TIMESTAMP": str(
                int((start + timedelta(seconds=30)).timestamp() * 1_000_000)
            ),
            "_SYSTEMD_UNIT": "auditd",
            "SYSLOG_FACILITY": "22",
            "_HOSTNAME": "fyp-linux-target",
            "MESSAGE": (
                "type=EXECVE a0=fixture"
                if positive
                else (
                    "type=SYSCALL syscall=execve success=yes "
                    "key=infrasecure_execve auid=1000 a0=whoami"
                )
            ),
        },
    }
    if positive:
        parsed.update({
            "technique_id": "T1059.004",
            "event_origin": "controlled_lab_auditd",
            "evidence_source": "auditd",
            "evidence_verification": "action_specific",
            "system_id": 1,
            "execution_id": f"{run_id:032x}",
        })
        identity = json.dumps(
            {
                "execution_id": parsed["execution_id"],
                "evidence_source": "auditd",
                "event": parsed["journal_event"],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        parsed["_splunk_event_id"] = hashlib.sha256(
            identity.encode("utf-8")
        ).hexdigest()
    else:
        cursor = parsed["journal_event"]["__CURSOR"]
        parsed.update({
            "label": "benign",
            "event_origin": "native_auditd",
            "sample_type": "benign_admin_workload",
            "workload_id": f"{run_id:032x}",
            "session_id": f"{sample_id:032x}",
            "_splunk_event_id": hashlib.sha256(
                cursor.encode("utf-8")
            ).hexdigest(),
        })
    return {
        "id": sample_id,
        "attack_run_id": run_id,
        "source": "journald:fyp-linux-target",
        "timestamp": _iso(start + timedelta(seconds=30)),
        "parsed_data": parsed,
    }


class FakePipelineApi:
    base_url = "http://127.0.0.1:5001"

    def __init__(self, *, failure_on_run=None):
        self.failure_on_run = failure_on_run
        self.simulation_count = 0
        self.summary_calls = 0
        self.requests = []
        self.evaluation_payloads = []
        self.epoch = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.seed_runs = {
            1: _seed_run(
                1,
                "T1059.004",
                self.epoch,
                "test_safe_shell_telemetry",
            ),
            2: _seed_run(
                2,
                "BENIGN",
                self.epoch + timedelta(hours=2),
                "benign_admin_workload",
            ),
            3: _seed_run(
                3,
                "BENIGN",
                self.epoch + timedelta(hours=4),
                "benign_admin_workload",
            ),
            4: _seed_run(
                4,
                "BENIGN",
                self.epoch + timedelta(hours=6),
                "benign_admin_workload",
            ),
            5: _seed_run(
                5,
                "BENIGN",
                self.epoch + timedelta(hours=8),
                "benign_admin_workload",
            ),
            6: _seed_run(
                6,
                "BENIGN",
                self.epoch + timedelta(hours=10),
                "benign_admin_workload",
            ),
        }
        self.seed_samples = {
            10: _seed_sample(10, 1, self.epoch, True),
            20: _seed_sample(
                20,
                2,
                self.epoch + timedelta(hours=2),
                False,
            ),
            21: _seed_sample(
                21,
                3,
                self.epoch + timedelta(hours=4),
                False,
            ),
            22: _seed_sample(
                22,
                4,
                self.epoch + timedelta(hours=6),
                False,
            ),
            23: _seed_sample(
                23,
                5,
                self.epoch + timedelta(hours=8),
                False,
            ),
            24: _seed_sample(
                24,
                6,
                self.epoch + timedelta(hours=10),
                False,
            ),
        }

    @staticmethod
    def summary(completed_runs):
        return {
            "attack_runs": {
                "total": 6 + completed_runs,
                "by_status": {"completed": 6 + completed_runs},
            },
            "log_samples": {"total": 6 + completed_runs},
            "ai_rules": {
                "total": 1 + completed_runs,
                "by_status": {"candidate": 1 + completed_runs},
            },
            "evaluations": {
                "total": completed_runs,
                "by_status": {"completed": completed_runs},
            },
            "baseline_comparisons": {"total": 2 * completed_runs},
            "recoveries": {
                "total": 1 + completed_runs,
                "by_status": {"completed": 1 + completed_runs},
            },
        }

    def request(self, method, path, payload=None):
        self.requests.append((method, path, payload))
        if method == "POST" and path == "/api/attack-runs/simulate":
            index = self.simulation_count
            self.simulation_count += 1
            return 202, {
                "attack_run": {"id": 30 + index},
            }

        if method == "GET" and path == "/api/results/summary":
            self.summary_calls += 1
            completed = max(0, (self.summary_calls - 1) // 2)
            return 200, self.summary(completed)

        if method == "GET" and path == "/api/systems/1":
            return 200, {
                "system": {
                    "id": 1,
                    "name": "FYP Linux target",
                    "hostname": "fyp-linux-target",
                    "ip_address": "192.168.56.30",
                    "environment": "lab",
                    "status": "active",
                },
            }

        if method == "GET" and path == "/api/recovery/system/1":
            return 200, {"recoveries": []}

        if method == "GET" and path.startswith("/api/log-samples/"):
            if path.startswith("/api/log-samples/attack-run/"):
                run_id = int(path.rsplit("/", 1)[1])
                index = run_id - 30
                start = self.epoch + timedelta(days=1, hours=index)
                return 200, {
                    "total": 1,
                    "log_samples": [
                        _seed_sample(40 + index, run_id, start, True),
                    ],
                }
            sample_id = int(path.rsplit("/", 1)[1])
            return 200, {"log_sample": self.seed_samples[sample_id]}

        if method == "GET" and path.startswith("/api/attack-runs/"):
            if path.endswith("/status"):
                run_id = int(path.split("/")[-2])
                index = run_id - 30
                start = self.epoch + timedelta(days=1, hours=index)
                failed = index == self.failure_on_run
                run = {
                    "id": run_id,
                    "system_id": 1,
                    "technique_id": "T1059.004",
                    "technique_name": "Command and Scripting Interpreter: Unix Shell",
                    "test_name": "test_safe_shell_telemetry",
                    "execution_status": "failed" if failed else "completed",
                    "failure_reason": "scenario_error" if failed else None,
                    "evidence_status": "missing" if failed else "verified",
                    "evidence_details": (
                        None
                        if failed
                        else {"verification_status": "verified"}
                    ),
                    "execution_id": f"{run_id:032x}",
                    "started_at": _iso(start),
                    "completed_at": _iso(start + timedelta(minutes=1)),
                }
                return 200, {
                    "status": run["execution_status"],
                    "attack_run": run,
                    "recovery": {
                        "id": 70 + index,
                        "recovery_status": "completed",
                    },
                }
            run_id = int(path.rsplit("/", 1)[1])
            return 200, {"attack_run": self.seed_runs[run_id]}

        if method == "GET" and path.startswith("/api/recovery/"):
            recovery_id = int(path.rsplit("/", 1)[1])
            return 200, {
                "id": recovery_id,
                "recovery_status": "completed",
            }

        if method == "POST" and path == "/api/ai-rules/analyze-event":
            index = payload["log_sample_id"] - 40
            return 201, {
                "created": True,
                "analysis": {
                    "ai_rule_id": 50 + index,
                    "log_sample_id": payload["log_sample_id"],
                    "rule_validation": {"valid": True},
                },
            }

        if method == "POST" and path.endswith("/validate"):
            return 200, {
                "validation": {
                    "rule_validation": {
                        "splunk_syntax_verified": True,
                        "sample_event_matched": True,
                        "matching_event_count": 1,
                    },
                },
            }

        if method == "POST" and path == "/api/evaluations/run-labeled":
            self.evaluation_payloads.append(payload)
            current_sample_id = max(
                item["log_sample_id"]
                for item in payload["labeled_events"]
                if item["log_sample_id"] >= 40
            )
            index = current_sample_id - 40
            run_id = 30 + index
            sample_id = 40 + index
            return 201, {
                "evaluation": {
                    "id": 60 + index,
                    "ai_rule_id": 50 + index,
                    "evaluation_status": "completed",
                    "detection_rate": 0.75,
                    "false_positive_rate": 0.0,
                    "time_to_detect": None,
                    "confidence_score": None,
                    "evaluation_details": {
                        "evaluation_method": (
                            "splunk_rest_attack_run_window_holdout"
                        ),
                        "actual_lab_events": True,
                        "train_test_split": {
                            "source_attack_run_id": run_id,
                            "source_log_sample_id": sample_id,
                            "source_event_in_test_set": False,
                            "train_attack_run_ids": [run_id],
                            "test_attack_run_ids": [1, 2],
                        },
                    },
                },
                "baseline_comparisons": [
                    {"baseline_kind": "splunk_style_rule"},
                    {"baseline_kind": "manual_rule"},
                ],
            }

        if method == "GET" and path.startswith("/api/ai-rules/"):
            rule_id = int(path.rsplit("/", 1)[1])
            return 200, {
                "ai_rule": {
                    "id": rule_id,
                    "source_log_sample_id": 40 + rule_id - 50,
                },
            }

        if method == "GET" and path.startswith("/api/evaluations/"):
            evaluation_id = int(path.rsplit("/", 1)[1])
            return 200, {
                "evaluation": {
                    "id": evaluation_id,
                    "ai_rule_id": 50 + evaluation_id - 60,
                    "evaluation_status": "completed",
                },
            }

        if (
            method == "GET"
            and path.startswith("/api/baseline-comparisons/evaluation/")
        ):
            evaluation_id = int(path.rsplit("/", 1)[1])
            return 200, {
                "evaluation_id": evaluation_id,
                "total": 2,
                "comparisons": [
                    {
                        "id": evaluation_id * 10 + 1,
                        "baseline_kind": "splunk_style_rule",
                    },
                    {
                        "id": evaluation_id * 10 + 2,
                        "baseline_kind": "manual_rule",
                    },
                ],
            }
        raise AssertionError(f"Unexpected mocked request: {method} {path}")


def make_runner(api, *, runs=4, execute=True, clock=None, sleep=None):
    kwargs = {}
    if clock is not None:
        kwargs["clock"] = clock
    if sleep is not None:
        kwargs["sleep"] = sleep
    return RUNNER.TechniquePipelineRunner(
        api,
        system_id=1,
        technique_id="T1059.004",
        run_count=runs,
        attack_sample_ids=[10],
        benign_sample_ids=[20, 21, 22, 23, 24],
        execute=execute,
        poll_interval_seconds=0.1,
        simulation_interval_seconds=0,
        **kwargs,
    )


def test_runner_completes_each_pipeline_and_carries_forward_attack_groups():
    api = FakePipelineApi()

    report = make_runner(api, runs=4).run()

    assert report["overall"]["status"] == "PASS"
    assert report["overall"]["completed_runs"] == 4
    assert [item["pass_fail"] for item in report["runs"]] == [
        "PASS",
        "PASS",
        "PASS",
        "PASS",
    ]
    assert all(
        item["recovery_status"] == "completed"
        and item["evidence_status"] == "verified"
        for item in report["runs"]
    )
    assert [
        len(payload["labeled_events"])
        for payload in api.evaluation_payloads
    ] == [7, 8, 9, 10]
    recovery_checks = [
        index
        for index, request in enumerate(api.requests)
        if request[0] == "GET"
        and request[1] == "/api/recovery/system/1"
    ]
    simulation_posts = [
        index
        for index, request in enumerate(api.requests)
        if request[0] == "POST"
        and request[1] == "/api/attack-runs/simulate"
    ]
    assert len(simulation_posts) == 4
    assert sum(index < simulation_posts[0] for index in recovery_checks) == 1
    assert any(
        simulation_posts[0] < index < simulation_posts[1]
        for index in recovery_checks
    )
    assert report["runs"][0]["evaluation_metrics"]["detection_delay_seconds"] is None


def test_runner_stops_after_first_failed_simulation_and_does_not_generate_rule():
    api = FakePipelineApi(failure_on_run=0)

    report = make_runner(api, runs=4).run()

    assert report["overall"]["status"] == "FAIL"
    assert report["overall"]["failed_run_number"] == 1
    assert report["runs"][0]["failure_reason"] == "scenario_error"
    assert report["runs"][0]["pipeline_failure_reason"] == (
        "check_failed_simulation_completed"
    )
    assert api.simulation_count == 1
    assert not any(
        method == "POST" and path == "/api/ai-rules/analyze-event"
        for method, path, _ in api.requests
    )


def test_preflight_only_does_not_submit_mutating_requests():
    api = FakePipelineApi()

    report = make_runner(api, runs=4, execute=False).run()

    assert report["overall"]["status"] == "PREFLIGHT_ONLY"
    assert not any(method == "POST" for method, _, _ in api.requests)


def test_api_url_and_target_allowlist_reject_non_loopback_and_external_ips():
    assert RUNNER.validate_api_base_url("http://127.0.0.1:5001") == (
        "http://127.0.0.1:5001"
    )
    for url in (
        "http://192.168.56.30:5001",
        "https://127.0.0.1:5001",
        "http://127.0.0.1",
    ):
        with pytest.raises(RUNNER.PipelineFailure):
            RUNNER.validate_api_base_url(url)

    api = FakePipelineApi()
    runner = make_runner(api)
    api.request = lambda method, path, payload=None: (
        200,
        {
            "system": {
                "id": 1,
                "environment": "lab",
                "status": "active",
                "ip_address": "192.168.1.20",
            },
        },
    )
    report = runner.run()
    assert report["overall"]["failure_reason"] == (
        "target_outside_allowlisted_lab_network"
    )
    assert api.simulation_count == 0


def test_report_directory_is_not_overwritten(tmp_path):
    report_dir = tmp_path / "existing"
    report_dir.mkdir()
    existing = report_dir / "keep.txt"
    existing.write_text("keep", encoding="utf-8")

    with pytest.raises(FileExistsError):
        RUNNER.write_report(report_dir, {})

    assert existing.read_text(encoding="utf-8") == "keep"


def test_report_files_preserve_stage_results_and_unmeasured_metrics(tmp_path):
    report = make_runner(FakePipelineApi()).run()
    report_dir = tmp_path / "new-report"
    report_dir.mkdir()

    json_path, markdown_path = RUNNER.write_report(report_dir, report)

    saved_report = json.loads(json_path.read_text(encoding="utf-8"))
    markdown = markdown_path.read_text(encoding="utf-8")
    assert saved_report["runs"][0]["stages"]["simulate"]["status"] == "passed"
    assert saved_report["runs"][0]["failure_reason"] is None
    assert "Overall result: **PASS**" in markdown
    assert "Detection delay (s): Not measured" in markdown
