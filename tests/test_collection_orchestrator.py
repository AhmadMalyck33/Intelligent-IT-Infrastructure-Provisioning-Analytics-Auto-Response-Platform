import csv
import importlib.util
import json
from pathlib import Path
from urllib.request import ProxyHandler

import pytest


SCRIPT_PATH = (
    Path(__file__).resolve().parents[1]
    / "backend"
    / "scripts"
    / "collect_attack_plan.py"
)
SPEC = importlib.util.spec_from_file_location(
    "infrasecure_collect_attack_plan",
    SCRIPT_PATH,
)
COLLECTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COLLECTOR)


class MemoryOutcomeLog:
    def __init__(self):
        self.rows = []

    def write(self, **values):
        self.rows.append(values)


class FakeApi:
    def __init__(self, responses, system_id=4):
        self.responses = responses
        self.system_id = system_id
        self.calls = []

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        key = (method, path)
        queued = self.responses.get(key)
        if not queued:
            raise AssertionError(f"Unexpected API request: {key}")
        return queued.pop(0)


def success_run_response(system_id=4):
    run = {
        "id": 91,
        "system_id": system_id,
        "execution_status": "completed",
        "failure_reason": None,
        "started_at": "2026-12-08T10:00:00+00:00",
        "completed_at": "2026-12-08T10:00:01+00:00",
    }
    return {
        "attack_run": run,
        "recovery": {"id": 33, "recovery_status": "completed"},
    }


def system_response(system_id=4):
    return 200, {
        "system": {
            "id": system_id,
            "environment": "lab",
            "status": "active",
            "ip_address": "192.168.56.32",
        },
    }


def test_api_url_is_strictly_loopback():
    assert COLLECTOR.validate_api_base_url(
        "http://127.0.0.1:5001/"
    ) == "http://127.0.0.1:5001"

    with pytest.raises(COLLECTOR.CollectionError):
        COLLECTOR.validate_api_base_url("http://example.com:5001")
    with pytest.raises(COLLECTOR.CollectionError):
        COLLECTOR.validate_api_base_url(
            "http://127.0.0.1:5001/path"
        )
    assert COLLECTOR.validate_api_base_url("http://[::1]:5001") == (
        "http://[::1]:5001"
    )
    client = COLLECTOR.LoopbackApiClient(
        system_id=4,
        api_key="test-api-key",
    )
    assert not any(
        isinstance(handler, ProxyHandler)
        for handler in client.opener.handlers
    )
    assert COLLECTOR._NoRedirectHandler().redirect_request(
        None, None, 302, "redirect", {}, "http://example.com"
    ) is None


def test_http_client_requires_an_api_key():
    with pytest.raises(
        COLLECTOR.CollectionError,
        match="api_key_not_configured",
    ):
        COLLECTOR.LoopbackApiClient(system_id=4, api_key="")


def test_http_client_allows_only_selected_system_lab_simulation(monkeypatch):
    client = COLLECTOR.LoopbackApiClient(
        system_id=14,
        api_key="test-api-key",
    )
    captured = []

    class Response:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b'{"ok":true}'

    def fake_open(request, timeout):
        captured.append(request)
        return Response()

    monkeypatch.setattr(client.opener, "open", fake_open)
    status, data = client.request(
        "POST",
        "/api/attack-runs/simulate",
        {
            "system_id": 14,
            "scenario": "safe_shell_telemetry",
        },
    )

    assert status == 201
    assert data == {"ok": True}
    assert captured[0].get_header("X-api-key") == "test-api-key"
    assert json.loads(captured[0].data) == {
        "system_id": 14,
        "scenario": "safe_shell_telemetry",
    }
    status, data = client.request(
        "GET",
        "/api/attack-runs/91/status",
    )
    assert status == 201
    assert data == {"ok": True}

    with pytest.raises(
        COLLECTOR.CollectionError,
        match="simulation_request_not_allowlisted",
    ):
        client.request(
            "POST",
            "/api/attack-runs/simulate",
            {"system_id": 15, "scenario": "safe_shell_telemetry"},
        )
    with pytest.raises(
        COLLECTOR.CollectionError,
        match="simulation_request_not_allowlisted",
    ):
        client.request(
            "POST",
            "/api/attack-runs/simulate",
            {"system_id": 14, "scenario": "not_a_scenario"},
        )


def test_collection_cli_requires_a_positive_system_id():
    parser = COLLECTOR.build_parser()
    required_args = [
        "--plan",
        "safe_shell_telemetry=1",
        "--csv-log",
        "outcomes.csv",
    ]

    with pytest.raises(SystemExit):
        parser.parse_args(required_args)
    with pytest.raises(SystemExit):
        parser.parse_args(required_args + ["--system-id", "0"])

    args = parser.parse_args(required_args + ["--system-id", "14"])
    assert args.system_id == 14


def test_parse_plan_preserves_order_and_rejects_bad_counts():
    assert COLLECTOR.parse_plan([
        "safe_shell_telemetry=2",
        "single_ssh_auth_failure=1",
    ]) == [
        ("safe_shell_telemetry", 2),
        ("single_ssh_auth_failure", 1),
    ]

    with pytest.raises(COLLECTOR.CollectionError):
        COLLECTOR.parse_plan(["safe_shell_telemetry=0"])


def test_wait_for_recovery_clear_polls_until_no_active_recovery():
    api = FakeApi({
        ("GET", "/api/recovery/system/4"): [
            (200, {"recoveries": [{"recovery_status": "running"}]}),
            (200, {"recoveries": [{"recovery_status": "completed"}]}),
        ],
    })
    clock_values = iter([0.0, 0.0, 1.0, 1.0])
    sleeps = []

    COLLECTOR.wait_for_recovery_clear(
        api,
        timeout_seconds=5,
        poll_interval_seconds=1,
        clock=lambda: next(clock_values),
        sleep=sleeps.append,
    )

    assert sleeps == [1]
    assert len(api.calls) == 2


def test_wait_for_recovery_clear_times_out_on_a_stuck_lock():
    api = FakeApi({
        ("GET", "/api/recovery/system/4"): [
            (200, {"recoveries": [{"recovery_status": "running"}]}),
            (200, {"recoveries": [{"recovery_status": "running"}]}),
        ],
    })
    clock_values = iter([0.0, 0.0, 1.0])

    with pytest.raises(
        COLLECTOR.CollectionError,
        match="recovery_lock_timeout",
    ):
        COLLECTOR.wait_for_recovery_clear(
            api,
            timeout_seconds=1,
            poll_interval_seconds=1,
            clock=lambda: next(clock_values),
            sleep=lambda _: None,
        )


def test_recovery_polling_fails_closed_on_unknown_status():
    api = FakeApi({
        ("GET", "/api/recovery/system/4"): [
            (200, {"recoveries": [{"recovery_status": "mystery"}]}),
        ],
    })

    with pytest.raises(
        COLLECTOR.CollectionError,
        match="invalid_recovery_response",
    ):
        COLLECTOR.wait_for_recovery_clear(
            api,
            timeout_seconds=1,
            poll_interval_seconds=0.1,
        )


def test_run_one_polls_async_attack_run_before_verifying_results():
    completed = success_run_response()
    queued = {
        "message": "accepted",
        "attack_run": {
            "id": 91,
            "execution_status": "pending",
        },
    }
    running = {
        "status": "running",
        "attack_run": {
            **completed["attack_run"],
            "execution_status": "running",
            "completed_at": None,
        },
        "recovery": {"id": 33, "recovery_status": "running"},
    }
    finished = {
        "status": "completed",
        **completed,
    }
    api = FakeApi({
        ("GET", "/api/recovery/system/4"): [
            (200, {"recoveries": []}),
        ],
        ("POST", "/api/attack-runs/simulate"): [
            (202, queued),
        ],
        ("GET", "/api/attack-runs/91/status"): [
            (200, running),
            (200, finished),
        ],
        ("GET", "/api/attack-runs/91"): [
            (200, {"attack_run": completed["attack_run"]}),
        ],
        ("GET", "/api/log-samples/attack-run/91"): [
            (200, {"total": 1}),
        ],
        ("GET", "/api/recovery/33"): [
            (200, {"recovery_status": "completed"}),
        ],
    })
    logger = MemoryOutcomeLog()

    success = COLLECTOR.run_one(
        api,
        logger,
        "safe_shell_telemetry",
        run_number=1,
        recovery_timeout_seconds=5,
        poll_interval_seconds=0.001,
    )

    assert success is True
    status_polls = [
        call
        for call in api.calls
        if call[:2] == ("GET", "/api/attack-runs/91/status")
    ]
    assert len(status_polls) == 2
    assert logger.rows[0]["api_status"] == 202
    assert logger.rows[0]["outcome"] == "completed"
    assert logger.rows[0]["attack_run_id"] == 91


def test_async_recovery_lock_is_retried_once():
    completed = success_run_response()
    completed["attack_run"]["id"] = 92
    retry_run = {
        "id": 91,
        "system_id": 4,
        "execution_status": "failed",
        "failure_reason": "recovery_lock",
        "started_at": "2026-12-08T10:00:00+00:00",
        "completed_at": "2026-12-08T10:00:01+00:00",
    }
    api = FakeApi({
        ("GET", "/api/recovery/system/4"): [
            (200, {"recoveries": []}),
            (200, {"recoveries": []}),
        ],
        ("POST", "/api/attack-runs/simulate"): [
            (202, {"attack_run": {"id": 91, "execution_status": "pending"}}),
            (201, completed),
        ],
        ("GET", "/api/attack-runs/91/status"): [
            (200, {
                "status": "failed",
                "attack_run": retry_run,
                "recovery": None,
            }),
        ],
        ("GET", "/api/attack-runs/91"): [
            (200, {"attack_run": retry_run}),
        ],
        ("GET", "/api/log-samples/attack-run/91"): [
            (200, {"total": 0}),
        ],
        ("GET", "/api/attack-runs/92"): [
            (200, {"attack_run": completed["attack_run"]}),
        ],
        ("GET", "/api/log-samples/attack-run/92"): [
            (200, {"total": 1}),
        ],
        ("GET", "/api/recovery/33"): [
            (200, {"recovery_status": "completed"}),
        ],
    })
    logger = MemoryOutcomeLog()

    success = COLLECTOR.run_one(
        api,
        logger,
        "safe_shell_telemetry",
        run_number=1,
        recovery_timeout_seconds=5,
        poll_interval_seconds=0.001,
    )

    assert success is True
    assert [row["outcome"] for row in logger.rows] == [
        "retrying_after_recovery_lock",
        "completed",
    ]


def test_non_lab_system_is_rejected_before_simulation():
    response = system_response()[1]
    response["system"]["environment"] = "production"
    api = FakeApi({
        ("GET", "/api/systems/4"): [(200, response)],
    })

    with pytest.raises(
        COLLECTOR.CollectionError,
        match="target_is_not_lab",
    ):
        COLLECTOR.run_plan(
            api,
            MemoryOutcomeLog(),
            [("safe_shell_telemetry", 1)],
            recovery_timeout_seconds=1,
            poll_interval_seconds=0.1,
        )
    assert not any(call[0] == "POST" for call in api.calls)


def test_plan_retries_only_recovery_lock_and_logs_both_attempts():
    system_id = 27
    successful = success_run_response(system_id)
    api = FakeApi({
        ("GET", f"/api/systems/{system_id}"): [
            system_response(system_id),
        ],
        ("GET", f"/api/recovery/system/{system_id}"): [
            (200, {"recoveries": []}),
            (200, {"recoveries": []}),
        ],
        ("POST", "/api/attack-runs/simulate"): [
            (409, {"error": "A previous simulation is still restoring this VM."}),
            (201, successful),
        ],
        ("GET", "/api/attack-runs/91"): [
            (200, {"attack_run": successful["attack_run"]}),
        ],
        ("GET", "/api/log-samples/attack-run/91"): [
            (200, {"total": 1, "log_samples": [{"id": 1}]}),
        ],
        ("GET", "/api/recovery/33"): [
            (200, {"id": 33, "recovery_status": "completed"}),
        ],
    }, system_id=system_id)
    log = MemoryOutcomeLog()

    assert COLLECTOR.run_plan(
        api,
        log,
        [("safe_shell_telemetry", 1)],
        recovery_timeout_seconds=5,
        poll_interval_seconds=1,
    )

    posts = [
        call for call in api.calls
        if call[:2] == ("POST", "/api/attack-runs/simulate")
    ]
    assert len(posts) == 2
    assert posts[0][2]["system_id"] == system_id
    assert [row["outcome"] for row in log.rows] == [
        "retrying_after_recovery_lock",
        "completed",
    ]
    assert [row["retry_happened"] for row in log.rows] == [
        "false",
        "true",
    ]
    assert log.rows[-1]["log_count"] == 1
    assert log.rows[-1]["system_id"] == system_id


def test_plan_stops_without_retry_on_scenario_failure():
    failed = {
        "attack_run": {
            "id": 92,
            "system_id": 4,
            "execution_status": "failed",
            "failure_reason": "scenario_error",
            "started_at": "2026-12-08T10:00:00+00:00",
            "completed_at": "2026-12-08T10:00:01+00:00",
        },
        "recovery": {"id": 34, "recovery_status": "completed"},
    }
    api = FakeApi({
        ("GET", "/api/systems/4"): [system_response()],
        ("GET", "/api/recovery/system/4"): [
            (200, {"recoveries": []}),
        ],
        ("POST", "/api/attack-runs/simulate"): [
            (502, failed),
        ],
        ("GET", "/api/attack-runs/92"): [
            (200, {"attack_run": failed["attack_run"]}),
        ],
        ("GET", "/api/log-samples/attack-run/92"): [
            (200, {"total": 0, "log_samples": []}),
        ],
        ("GET", "/api/recovery/34"): [
            (200, {"id": 34, "recovery_status": "completed"}),
        ],
    })
    log = MemoryOutcomeLog()

    assert not COLLECTOR.run_plan(
        api,
        log,
        [("safe_shell_telemetry", 2)],
        recovery_timeout_seconds=5,
        poll_interval_seconds=1,
    )

    assert len([
        call for call in api.calls
        if call[:2] == ("POST", "/api/attack-runs/simulate")
    ]) == 1
    assert log.rows[0]["outcome"] == "failed"
    assert log.rows[0]["failure_reason"] == "scenario_error"


def test_plan_does_not_retry_recovery_lock_more_than_once():
    api = FakeApi({
        ("GET", "/api/systems/4"): [system_response()],
        ("GET", "/api/recovery/system/4"): [
            (200, {"recoveries": []}),
            (200, {"recoveries": []}),
        ],
        ("POST", "/api/attack-runs/simulate"): [
            (409, {"error": "A previous simulation is still restoring this VM."}),
            (409, {"error": "A previous simulation is still restoring this VM."}),
        ],
    })
    log = MemoryOutcomeLog()

    assert not COLLECTOR.run_plan(
        api,
        log,
        [("safe_shell_telemetry", 1)],
        recovery_timeout_seconds=1,
        poll_interval_seconds=0.1,
    )

    assert len([
        call for call in api.calls
        if call[:2] == ("POST", "/api/attack-runs/simulate")
    ]) == 2
    assert log.rows[-1]["outcome"] == "failed_recovery_lock"


def test_failed_postcondition_logs_returned_run_timestamps_and_recovery():
    response = {
        "attack_run": {
            "id": 93,
            "system_id": 4,
            "execution_status": "completed",
            "failure_reason": None,
            "started_at": "2026-12-08T10:00:00+00:00",
            "completed_at": "2026-12-08T10:00:01+00:00",
        },
        "recovery": {"id": 35, "recovery_status": "completed"},
    }
    api = FakeApi({
        ("GET", "/api/systems/4"): [system_response()],
        ("GET", "/api/recovery/system/4"): [
            (200, {"recoveries": []}),
        ],
        ("POST", "/api/attack-runs/simulate"): [(201, response)],
        ("GET", "/api/attack-runs/93"): [
            (200, {"attack_run": response["attack_run"]}),
        ],
        ("GET", "/api/log-samples/attack-run/93"): [
            (200, {"total": 0, "log_samples": []}),
        ],
        ("GET", "/api/recovery/35"): [
            (200, {"id": 35, "recovery_status": "completed"}),
        ],
    })
    log = MemoryOutcomeLog()

    assert not COLLECTOR.run_plan(
        api,
        log,
        [("safe_shell_telemetry", 1)],
        recovery_timeout_seconds=1,
        poll_interval_seconds=0.1,
    )
    assert log.rows[0]["run_started_at"] == (
        "2026-12-08T10:00:00+00:00"
    )
    assert log.rows[0]["run_completed_at"] == (
        "2026-12-08T10:00:01+00:00"
    )
    assert log.rows[0]["log_count"] == 0
    assert log.rows[0]["recovery_status"] == "completed"
    assert log.rows[0]["failure_reason"] == "run_verification_failed"


def test_csv_outcome_log_creates_new_csv_and_writes_timestamp(tmp_path):
    path = tmp_path / "outcomes.csv"
    log = COLLECTOR.CsvOutcomeLog(path)
    COLLECTOR._write_outcome(
        log,
        4,
        scenario="safe_shell_telemetry",
        run_number=1,
        attempt=1,
        retry_happened=False,
        api_status=201,
        outcome="completed",
        summary={"attack_run_id": 91, "log_count": 1},
    )
    log.close()

    with path.open(encoding="utf-8", newline="") as stream:
        row = next(csv.DictReader(stream))
    assert row["system_id"] == "4"
    assert row["attack_run_id"] == "91"
    assert row["logged_at_utc"].endswith("+00:00")
    assert row["failure_reason"] == ""
