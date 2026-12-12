import importlib.util
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


def load_script(module_name, file_name):
    script_path = ROOT / "backend" / "scripts" / file_name
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PROVISION = load_script(
    "measure_provisioning_steps",
    "measure_provisioning_steps.py",
)
DASHBOARD = load_script(
    "measure_dashboard_api_latency",
    "measure_dashboard_api_latency.py",
)


def provisioning_logs(*, final_elapsed=60, omit_step=None):
    execution_id = "58b0fa69-3dc2-44d7-87dc-54f04b46d14d"
    started = datetime(2026, 1, 1, tzinfo=timezone.utc)
    logs = []
    log_id = 1

    def add(machine, step, status, seconds, attempt=1):
        nonlocal log_id
        logs.append({
            "id": log_id,
            "execution_id": execution_id,
            "machine_name": machine,
            "step_name": step,
            "status": status,
            "attempt": attempt,
            "created_at": (
                started + timedelta(seconds=seconds)
            ).isoformat(),
        })
        log_id += 1

    add("provisioning-batch", "preflight", "started", 0)
    add("provisioning-batch", "preflight", "succeeded", 1)
    current_time = 2
    for step in PROVISION.REQUIRED_SUCCESSFUL_STEPS:
        if step == omit_step:
            current_time += 2
            continue
        add("InfraSecure-target02", step, "started", current_time)
        finish = (
            final_elapsed
            if step == "dashboard-registration"
            else current_time + 1
        )
        add("InfraSecure-target02", step, "succeeded", finish)
        current_time = finish + 1
    return execution_id, logs


def test_provisioning_step_pairing_records_elapsed_and_unpaired_events():
    execution_id, logs = provisioning_logs()
    logs.extend([
        {
            "id": 100,
            "execution_id": execution_id,
            "machine_name": "InfraSecure-target02",
            "step_name": "cleanup",
            "status": "started",
            "attempt": 1,
            "created_at": "2026-01-01T00:02:00+00:00",
        },
        {
            "id": 101,
            "execution_id": execution_id,
            "machine_name": "InfraSecure-target02",
            "step_name": "diagnostic",
            "status": "failed",
            "attempt": 1,
            "created_at": "2026-01-01T00:03:00+00:00",
        },
    ])
    normalized = PROVISION.normalize_logs(logs, execution_id)

    rows = PROVISION.pair_step_events(normalized)
    cleanup = next(row for row in rows if row["step_name"] == "cleanup")
    diagnostic = next(row for row in rows if row["step_name"] == "diagnostic")

    assert cleanup["status"] == "unpaired_start"
    assert cleanup["elapsed_seconds"] == ""
    assert diagnostic["status"] == "unpaired_terminal"
    assert diagnostic["elapsed_seconds"] == ""
    assert next(row for row in rows if row["step_name"] == "preflight")[
        "elapsed_seconds"
    ] == 1


def test_provisioning_target_is_scored_only_for_a_complete_measured_flow():
    execution_id, raw_logs = provisioning_logs(final_elapsed=1800)
    logs = PROVISION.normalize_logs(raw_logs, execution_id)
    rows = PROVISION.build_csv_rows(logs, execution_id, 1)

    assert rows[-1]["elapsed_seconds"] == 1800
    assert rows[-1]["target_result"] == "PASS"
    assert rows[-1]["target_seconds"] == 1800

    slow_id, slow_raw_logs = provisioning_logs(final_elapsed=1801)
    slow_logs = PROVISION.normalize_logs(slow_raw_logs, slow_id)
    slow_summary = PROVISION.summarize_flow(
        slow_logs,
        1,
        PROVISION.pair_step_events(slow_logs),
    )
    assert slow_summary["target_result"] == "FAIL"


def test_incomplete_provisioning_does_not_claim_a_target_result():
    execution_id, raw_logs = provisioning_logs(
        final_elapsed=40,
        omit_step="recovery-baseline",
    )
    logs = PROVISION.normalize_logs(raw_logs, execution_id)

    summary = PROVISION.summarize_flow(
        logs,
        1,
        PROVISION.pair_step_events(logs),
    )

    assert summary["status"] == "incomplete"
    assert summary["elapsed_seconds"] == ""
    assert summary["target_result"] == "NOT_MEASURED"


def test_unfinished_retry_after_success_does_not_claim_a_complete_flow():
    execution_id, raw_logs = provisioning_logs(final_elapsed=40)
    latest = max(
        PROVISION.parse_timestamp(entry["created_at"])
        for entry in raw_logs
    )
    raw_logs.append({
        "id": max(entry["id"] for entry in raw_logs) + 1,
        "execution_id": execution_id,
        "machine_name": "InfraSecure-target02",
        "step_name": "recovery-baseline",
        "status": "started",
        "attempt": 2,
        "created_at": (latest + timedelta(seconds=1)).isoformat(),
    })
    logs = PROVISION.normalize_logs(raw_logs, execution_id)

    summary = PROVISION.summarize_flow(
        logs,
        1,
        PROVISION.pair_step_events(logs),
    )

    assert summary["status"] == "incomplete"
    assert summary["elapsed_seconds"] == ""
    assert summary["target_result"] == "NOT_MEASURED"


def test_measurement_scripts_reject_non_loopback_urls():
    for invalid_url in (
        "http://192.168.56.30:5001",
        "https://127.0.0.1:5001",
        "http://127.0.0.1",
    ):
        try:
            PROVISION.validate_loopback_url(invalid_url)
        except PROVISION.MeasurementError:
            pass
        else:
            raise AssertionError(f"Accepted non-loopback URL {invalid_url}")


def test_dashboard_metrics_use_20_repetitions_and_nearest_rank_p95():
    samples = [
        {
            "repetition": index,
            "elapsed_ms": float(index),
            "status_code": 200,
            "error": None,
        }
        for index in range(1, 21)
    ]

    summary = DASHBOARD.summarize(samples)

    assert summary["status"] == "MEASURED"
    assert summary["successful_repetitions"] == 20
    assert summary["median_ms"] == 10.5
    assert summary["p95_ms"] == 19
    assert DASHBOARD.performance_result(summary) == "PASS"


def test_dashboard_benchmark_uses_only_mocked_loopback_responses():
    request_counts = {}
    lock = threading.Lock()

    def mocked_get(url, api_key, timeout_seconds, expected_content):
        with lock:
            request_counts[url] = request_counts.get(url, 0) + 1
        return {
            "elapsed_ms": 10.0,
            "status_code": 200,
            "error": None,
        }

    report = DASHBOARD.run_benchmark(
        "http://127.0.0.1:5500/frontend/index.html",
        "http://127.0.0.1:5001",
        "test-only-key",
        request_fn=mocked_get,
    )

    assert report["measurement"]["repetitions"] == 20
    assert report["measurement"]["dashboard_target_result"] == "PASS"
    assert report["synthetic_dashboard_load"]["successful_repetitions"] == 20
    assert len(report["api_endpoints"]) == 11
    assert all(
        endpoint["successful_repetitions"] == 20
        for endpoint in report["api_endpoints"]
    )
    assert all(count == 20 for count in request_counts.values())
    assert report["measurement"]["browser_render_measured"] is False


def test_measurement_outputs_refuse_to_overwrite_existing_files(tmp_path):
    existing_csv = tmp_path / "existing.csv"
    existing_csv.write_text("preserve", encoding="utf-8")
    with pytest.raises(PROVISION.MeasurementError, match="Refusing to overwrite"):
        PROVISION.write_csv(existing_csv, [])
    assert existing_csv.read_text(encoding="utf-8") == "preserve"

    existing_json = tmp_path / "existing.json"
    markdown_path = tmp_path / "new.md"
    existing_json.write_text("preserve", encoding="utf-8")
    with pytest.raises(DASHBOARD.BenchmarkError, match="Refusing to overwrite"):
        DASHBOARD.write_reports(existing_json, markdown_path, {})
    assert existing_json.read_text(encoding="utf-8") == "preserve"
    assert not markdown_path.exists()
