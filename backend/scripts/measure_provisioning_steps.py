#!/usr/bin/env python3
"""Export timings from an already-completed InfraSecure provisioning run."""

import argparse
import csv
import ipaddress
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests


PROVISIONING_TARGET_SECONDS = 30 * 60
MAX_LOG_ROWS = 500
REQUIRED_SUCCESSFUL_STEPS = (
    "vagrant-up",
    "test-account-password",
    "ansible-configuration",
    "vm-verification",
    "recovery-baseline",
    "dashboard-registration",
)
CSV_FIELDS = (
    "execution_id",
    "record_type",
    "machine_name",
    "step_name",
    "attempt",
    "status",
    "started_at",
    "finished_at",
    "elapsed_seconds",
    "target_seconds",
    "target_result",
    "note",
)


class MeasurementError(RuntimeError):
    """Raised when timing evidence is missing or inconsistent."""


def validate_loopback_url(value):
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except (AttributeError, ValueError) as error:
        raise MeasurementError(
            "Backend URL must be an HTTP loopback URL with a port."
        ) from error

    is_loopback = hostname == "localhost"
    if hostname:
        try:
            is_loopback = is_loopback or ipaddress.ip_address(
                hostname
            ).is_loopback
        except ValueError:
            pass
    if (
        parsed.scheme != "http"
        or not is_loopback
        or port is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise MeasurementError(
            "Backend URL must be http://localhost or an HTTP loopback "
            "address with an explicit port."
        )
    return f"http://{parsed.netloc}"


def parse_timestamp(value, field="created_at"):
    if not isinstance(value, str) or not value:
        raise MeasurementError(f"Provisioning log is missing {field}.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise MeasurementError(
            f"Provisioning log has an invalid {field}."
        ) from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise MeasurementError(
            f"Provisioning log {field} must include a timezone."
        )
    return parsed.astimezone(timezone.utc)


def normalize_logs(logs, execution_id):
    normalized = []
    seen_ids = set()
    valid_statuses = {"started", "succeeded", "failed", "skipped"}
    for entry in logs:
        if not isinstance(entry, dict):
            raise MeasurementError("Provisioning log entry is malformed.")
        if entry.get("execution_id") != execution_id:
            raise MeasurementError(
                "Provisioning response contained a different execution ID."
            )
        log_id = entry.get("id")
        attempt = entry.get("attempt")
        if (
            isinstance(log_id, bool)
            or not isinstance(log_id, int)
            or log_id < 1
            or log_id in seen_ids
        ):
            raise MeasurementError(
                "Provisioning log IDs are invalid or duplicated."
            )
        seen_ids.add(log_id)
        if (
            isinstance(attempt, bool)
            or not isinstance(attempt, int)
            or attempt < 1
        ):
            raise MeasurementError(
                f"Provisioning log {log_id} has an invalid attempt."
            )
        machine_name = entry.get("machine_name")
        step_name = entry.get("step_name")
        status = entry.get("status")
        if (
            not isinstance(machine_name, str)
            or not machine_name
            or not isinstance(step_name, str)
            or not step_name
            or not isinstance(status, str)
            or status not in valid_statuses
        ):
            raise MeasurementError(
                f"Provisioning log {log_id} has invalid step fields."
            )
        normalized.append({
            "id": log_id,
            "execution_id": execution_id,
            "machine_name": machine_name,
            "step_name": step_name,
            "attempt": attempt,
            "status": status,
            "created_at": parse_timestamp(entry.get("created_at")),
        })
    normalized.sort(key=lambda item: (item["created_at"], item["id"]))
    if not normalized:
        raise MeasurementError(
            "No provisioning logs were found for this execution ID."
        )
    return normalized


def pair_step_events(logs):
    open_steps = {}
    rows = []
    for entry in logs:
        key = (
            entry["machine_name"],
            entry["step_name"],
            entry["attempt"],
        )
        if entry["status"] == "started":
            if key in open_steps:
                raise MeasurementError(
                    "A provisioning step has multiple unmatched start records."
                )
            open_steps[key] = entry
            continue

        started = open_steps.pop(key, None)
        if started is None:
            rows.append({
                "machine_name": entry["machine_name"],
                "step_name": entry["step_name"],
                "attempt": entry["attempt"],
                "status": "unpaired_terminal",
                "started_at": "",
                "finished_at": entry["created_at"].isoformat(),
                "elapsed_seconds": "",
                "note": "Terminal record has no matching started record.",
            })
            continue

        elapsed = (entry["created_at"] - started["created_at"]).total_seconds()
        if elapsed < 0:
            raise MeasurementError(
                "A provisioning step finished before it started."
            )
        rows.append({
            "machine_name": entry["machine_name"],
            "step_name": entry["step_name"],
            "attempt": entry["attempt"],
            "status": entry["status"],
            "started_at": started["created_at"].isoformat(),
            "finished_at": entry["created_at"].isoformat(),
            "elapsed_seconds": round(elapsed, 6),
            "note": "",
        })

    for entry in open_steps.values():
        rows.append({
            "machine_name": entry["machine_name"],
            "step_name": entry["step_name"],
            "attempt": entry["attempt"],
            "status": "unpaired_start",
            "started_at": entry["created_at"].isoformat(),
            "finished_at": "",
            "elapsed_seconds": "",
            "note": "Started record has no matching terminal record.",
        })
    rows.sort(key=lambda item: (
        item["started_at"] or item["finished_at"],
        item["machine_name"],
        item["step_name"],
        item["attempt"],
    ))
    return rows


def summarize_flow(logs, expected_target_count, paired_steps):
    terminal_by_step = {}
    latest_event_by_step = {}
    preflight_started = []
    vagrant_started = set()
    registration_successes = {}
    paired_successes = {
        (
            row["machine_name"],
            row["step_name"],
            row["attempt"],
            row["status"],
        )
        for row in paired_steps
        if row["elapsed_seconds"] != ""
    }
    for entry in logs:
        machine = entry["machine_name"]
        step = entry["step_name"]
        status = entry["status"]
        latest_event_by_step[(machine, step)] = entry
        if machine == "provisioning-batch" and step == "preflight":
            if status == "started":
                preflight_started.append(entry["created_at"])
            else:
                terminal_by_step[(machine, step)] = entry
        elif step == "vagrant-up" and status == "started":
            vagrant_started.add(machine)
        elif status != "started":
            terminal_by_step[(machine, step)] = entry
            if step == "dashboard-registration" and status == "succeeded":
                registration_successes[machine] = entry

    preflight_result = terminal_by_step.get(
        ("provisioning-batch", "preflight")
    )
    latest_preflight = latest_event_by_step.get(
        ("provisioning-batch", "preflight")
    )
    expected_names = sorted(vagrant_started)
    required_steps_succeeded = (
        len(expected_names) == expected_target_count
        and len(registration_successes) == expected_target_count
        and all(
            terminal_by_step.get((machine, step), {}).get("status")
            == "succeeded"
            and latest_event_by_step.get((machine, step), {}).get("status")
            == "succeeded"
            and (
                machine,
                step,
                terminal_by_step[(machine, step)]["attempt"],
                "succeeded",
            ) in paired_successes
            for machine in expected_names
            for step in REQUIRED_SUCCESSFUL_STEPS
        )
    )
    complete = (
        preflight_result is not None
        and preflight_result["status"] == "succeeded"
        and latest_preflight is not None
        and latest_preflight["status"] == "succeeded"
        and (
            "provisioning-batch",
            "preflight",
            preflight_result["attempt"],
            "succeeded",
        ) in paired_successes
        and required_steps_succeeded
        and bool(preflight_started)
    )
    elapsed_seconds = ""
    target_result = "NOT_MEASURED"
    finished_at = ""
    started_at = ""
    note = (
        "Required provisioning steps did not all succeed for the expected "
        "target count; elapsed-time target is not scored."
    )
    if complete:
        start = min(preflight_started)
        finish = max(
            registration_successes[machine]["created_at"]
            for machine in expected_names
        )
        elapsed = (finish - start).total_seconds()
        if elapsed < 0:
            raise MeasurementError(
                "The provisioning flow finished before preflight started."
            )
        elapsed_seconds = round(elapsed, 6)
        started_at = start.isoformat()
        finished_at = finish.isoformat()
        target_result = (
            "PASS"
            if elapsed <= PROVISIONING_TARGET_SECONDS
            else "FAIL"
        )
        note = (
            "Measured from preflight start to the last successful dashboard "
            "registration."
        )
    return {
        "record_type": "flow_summary",
        "machine_name": "provisioning-batch",
        "step_name": "total-flow",
        "attempt": "",
        "status": "completed" if complete else "incomplete",
        "started_at": started_at,
        "finished_at": finished_at,
        "elapsed_seconds": elapsed_seconds,
        "target_seconds": PROVISIONING_TARGET_SECONDS,
        "target_result": target_result,
        "note": note,
    }


def fetch_logs(execution_id, backend_url, api_key, timeout_seconds=15):
    base_url = validate_loopback_url(backend_url)
    if not api_key or not api_key.strip():
        raise MeasurementError(
            "Set INFRASECURE_API_KEY in the environment; the key is never "
            "written to the report."
        )
    session = requests.Session()
    session.trust_env = False
    try:
        response = session.get(
            f"{base_url}/api/provisioning-logs/",
            params={"execution_id": execution_id},
            headers={"X-API-Key": api_key},
            timeout=timeout_seconds,
            allow_redirects=False,
        )
        if response.status_code != 200:
            raise MeasurementError(
                f"Loopback provisioning-log API returned HTTP "
                f"{response.status_code}."
            )
        payload = response.json()
    except requests.RequestException as error:
        raise MeasurementError(
            f"Loopback API request failed ({type(error).__name__})."
        ) from error
    except ValueError as error:
        raise MeasurementError(
            "Loopback provisioning-log API returned invalid JSON."
        ) from error
    finally:
        session.close()

    if not isinstance(payload, dict):
        raise MeasurementError("Provisioning-log API response is malformed.")
    total = payload.get("total")
    returned = payload.get("returned")
    logs = payload.get("provisioning_logs")
    if (
        isinstance(total, bool)
        or not isinstance(total, int)
        or isinstance(returned, bool)
        or not isinstance(returned, int)
        or not isinstance(logs, list)
        or returned != len(logs)
        or total != returned
    ):
        raise MeasurementError(
            f"The API returned a partial log set (limit {MAX_LOG_ROWS}); "
            "refusing to report incomplete timings."
        )
    return normalize_logs(logs, execution_id)


def build_csv_rows(logs, execution_id, expected_target_count):
    paired_steps = pair_step_events(logs)
    rows = []
    for step in paired_steps:
        rows.append({
            "execution_id": execution_id,
            "record_type": "step",
            **step,
            "target_seconds": "",
            "target_result": "",
        })
    rows.append({
        "execution_id": execution_id,
        **summarize_flow(logs, expected_target_count, paired_steps),
    })
    return rows


def write_csv(path, rows):
    if path.exists():
        raise MeasurementError(
            f"Refusing to overwrite existing CSV: {path}"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Fetch and time existing per-step logs for one completed "
            "InfraSecure provisioning execution."
        )
    )
    parser.add_argument("--execution-id", required=True)
    parser.add_argument(
        "--backend-url",
        default="http://127.0.0.1:5001",
        help="HTTP loopback API base URL (default: http://127.0.0.1:5001)",
    )
    parser.add_argument(
        "--expected-target-count",
        type=int,
        default=1,
        help="target count passed to the provisioner (default: 1)",
    )
    parser.add_argument(
        "--output-csv",
        type=Path,
        required=True,
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        parsed_id = uuid.UUID(args.execution_id)
        execution_id = str(parsed_id)
        if execution_id != args.execution_id:
            raise MeasurementError(
                "--execution-id must be a canonical UUID."
            )
        if not 1 <= args.expected_target_count <= 69:
            raise MeasurementError(
                "--expected-target-count must be between 1 and 69."
            )
        logs = fetch_logs(
            execution_id,
            args.backend_url,
            os.environ.get("INFRASECURE_API_KEY"),
        )
        rows = build_csv_rows(
            logs,
            execution_id,
            args.expected_target_count,
        )
        write_csv(args.output_csv, rows)
        summary = rows[-1]
        print(
            f"Provisioning timings written to {args.output_csv}; "
            f"elapsed={summary['elapsed_seconds'] or 'NOT_MEASURED'} seconds; "
            f"30-minute target={summary['target_result']}."
        )
        return (
            0 if summary["target_result"] == "PASS"
            else 1 if summary["target_result"] == "FAIL"
            else 2
        )
    except (MeasurementError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
