#!/usr/bin/env python3
"""Sequentially collect controlled-simulation runs through the loopback API."""

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
)
from dotenv import load_dotenv


LAB_NETWORK = ipaddress.ip_network("192.168.56.0/24")
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_API_URL = "http://127.0.0.1:5001"
SAFE_FAILURE_REASONS = frozenset({
    "recovery_lock",
    "snapshot_timeout",
    "ssh_timeout",
    "recovery_timeout",
    "snapshot_error",
    "recovery_error",
    "evidence_error",
    "database_error",
    "ssh_error",
    "scenario_error",
    "worker_error",
})
RECOVERY_STATUSES = frozenset({
    "pending",
    "running",
    "completed",
    "failed",
    "cancelled",
    "interrupted",
})
ATTACK_RUN_STATUSES = frozenset({
    "pending",
    "running",
    "completed",
    "failed",
    "abandoned",
})
SCENARIO_TEST_NAMES = {
    "safe_shell_telemetry": "test_safe_shell_telemetry",
    "cron_comment_file": "test_cron_comment_file_cleanup",
    "log_removal_canary": "test_log_canary_cleanup",
    "temporary_local_account": "test_temporary_local_account_cleanup",
    "account_discovery": "test_local_account_discovery_cleanup",
    "system_information_discovery": (
        "test_system_information_discovery_cleanup"
    ),
    "network_configuration_discovery": (
        "test_network_configuration_discovery_cleanup"
    ),
    "process_discovery": "test_process_discovery_cleanup",
    "authorized_keys_sidecar": "test_authorized_keys_sidecar_cleanup",
    "sudo_timestamp_lifecycle": "test_sudo_timestamp_cleanup",
    "single_ssh_auth_failure": "single_ssh_auth_failure",
}
CSV_FIELDS = (
    "logged_at_utc",
    "system_id",
    "scenario",
    "run_number",
    "attempt",
    "retry_happened",
    "api_status",
    "outcome",
    "attack_run_id",
    "run_started_at",
    "run_completed_at",
    "log_count",
    "recovery_id",
    "recovery_status",
    "failure_reason",
)


class CollectionError(RuntimeError):
    def __init__(self, reason, details=None):
        super().__init__(reason)
        self.reason = reason
        self.details = details or {}


def validate_api_base_url(value):
    if not isinstance(value, str):
        raise CollectionError("invalid_loopback_api_url")
    try:
        parsed = urlsplit(value)
        address = ipaddress.ip_address(parsed.hostname or "")
        port = parsed.port
    except ValueError as error:
        raise CollectionError("invalid_loopback_api_url") from error

    if (
        parsed.scheme not in {"http", "https"}
        or not address.is_loopback
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise CollectionError("invalid_loopback_api_url")
    host = (
        f"[{address.compressed}]"
        if address.version == 6
        else address.compressed
    )
    return f"{parsed.scheme}://{host}" + (
        f":{port}" if port is not None else ""
    )


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class LoopbackApiClient:
    def __init__(
        self,
        base_url=DEFAULT_API_URL,
        *,
        system_id,
        api_key,
        timeout=30,
    ):
        if (
            isinstance(system_id, bool)
            or not isinstance(system_id, int)
            or system_id < 1
        ):
            raise CollectionError("invalid_system_id")
        if (
            not isinstance(api_key, str)
            or not api_key.strip()
            or api_key != api_key.strip()
        ):
            raise CollectionError("api_key_not_configured")
        self.base_url = validate_api_base_url(base_url)
        self.system_id = system_id
        self.api_key = api_key
        self.timeout = timeout
        self.opener = build_opener(
            ProxyHandler({}),
            _NoRedirectHandler(),
        )

    def request(self, method, path, payload=None):
        if method == "GET":
            if payload is not None or not (
                path == f"/api/systems/{self.system_id}"
                or path == f"/api/recovery/system/{self.system_id}"
                or re.fullmatch(r"/api/recovery/\d+", path)
                or re.fullmatch(r"/api/attack-runs/\d+", path)
                or re.fullmatch(r"/api/attack-runs/\d+/status", path)
                or re.fullmatch(
                    r"/api/log-samples/attack-run/\d+",
                    path,
                )
            ):
                raise CollectionError("api_request_not_allowlisted")
            encoded = None
        elif method == "POST":
            if (
                path != "/api/attack-runs/simulate"
                or not isinstance(payload, dict)
                or payload.get("system_id") != self.system_id
                or payload.get("scenario") not in SCENARIO_TEST_NAMES
            ):
                raise CollectionError("simulation_request_not_allowlisted")
            encoded = json.dumps(payload).encode("utf-8")
        else:
            raise CollectionError("read_only_api_client")
        request = Request(
            self.base_url + quote(path, safe="/"),
            data=encoded,
            headers={
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
            },
            method=method,
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                status = response.status
                body = response.read()
        except HTTPError as error:
            status = error.code
            body = error.read()
        except (OSError, URLError, TimeoutError) as error:
            raise CollectionError("loopback_api_unavailable") from error

        try:
            data = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise CollectionError("invalid_api_json") from error
        if not isinstance(data, dict):
            raise CollectionError("invalid_api_response")
        return status, data


class CsvOutcomeLog:
    def __init__(self, path):
        self.stream = Path(path).open(
            "x",
            encoding="utf-8",
            newline="",
        )
        self.writer = csv.DictWriter(
            self.stream,
            fieldnames=CSV_FIELDS,
            extrasaction="raise",
        )
        self.writer.writeheader()
        self.stream.flush()

    def write(self, **values):
        row = {field: "" for field in CSV_FIELDS}
        row.update(values)
        self.writer.writerow(row)
        self.stream.flush()

    def close(self):
        self.stream.close()


def parse_plan(values):
    plan = []
    for value in values:
        scenario, separator, count_text = value.partition("=")
        if (
            not separator
            or scenario not in SCENARIO_TEST_NAMES
            or not count_text.isdecimal()
            or int(count_text) < 1
        ):
            raise CollectionError(
                "each --plan must be SCENARIO=POSITIVE_RUN_COUNT"
            )
        plan.append((scenario, int(count_text)))
    if not plan:
        raise CollectionError("at least one --plan is required")
    return plan


def _request_ok(client, method, path, payload=None):
    status, data = client.request(method, path, payload)
    if status < 200 or status >= 300:
        raise CollectionError("loopback_api_request_failed")
    return data


def validate_system(client):
    system_id = client.system_id
    response = _request_ok(client, "GET", f"/api/systems/{system_id}")
    system = response.get("system")
    if not isinstance(system, dict):
        raise CollectionError("invalid_system_response")
    if system.get("id") != system_id:
        raise CollectionError("wrong_target_system")
    if str(system.get("environment", "")).casefold() != "lab":
        raise CollectionError("target_is_not_lab")
    if str(system.get("status", "")).casefold() != "active":
        raise CollectionError("target_is_not_active")
    try:
        address = ipaddress.ip_address(system.get("ip_address", ""))
    except (TypeError, ValueError) as error:
        raise CollectionError("target_ip_is_invalid") from error
    if address not in LAB_NETWORK:
        raise CollectionError("target_is_outside_lab_network")


def _running_recoveries(client):
    response = _request_ok(
        client,
        "GET",
        f"/api/recovery/system/{client.system_id}",
    )
    recoveries = response.get("recoveries")
    if not isinstance(recoveries, list):
        raise CollectionError("invalid_recovery_response")
    running = []
    for recovery in recoveries:
        if (
            not isinstance(recovery, dict)
            or recovery.get("recovery_status") not in RECOVERY_STATUSES
        ):
            raise CollectionError("invalid_recovery_response")
        if recovery["recovery_status"] == "running":
            running.append(recovery)
    return running


def wait_for_recovery_clear(
    client,
    timeout_seconds,
    poll_interval_seconds,
    clock=time.monotonic,
    sleep=time.sleep,
):
    deadline = clock() + timeout_seconds
    while True:
        if not _running_recoveries(client):
            return
        remaining = deadline - clock()
        if remaining <= 0:
            raise CollectionError("recovery_lock_timeout")
        sleep(min(poll_interval_seconds, remaining))


def wait_for_recovery_finished(
    client,
    recovery_id,
    timeout_seconds,
    poll_interval_seconds,
    clock=time.monotonic,
    sleep=time.sleep,
):
    deadline = clock() + timeout_seconds
    while True:
        response = _request_ok(
            client,
            "GET",
            f"/api/recovery/{recovery_id}",
        )
        status = response.get("recovery_status")
        if status not in RECOVERY_STATUSES:
            raise CollectionError("invalid_recovery_response")
        if status in {"completed", "failed", "cancelled", "interrupted"}:
            return response
        remaining = deadline - clock()
        if remaining <= 0:
            raise CollectionError("recovery_completion_timeout")
        sleep(min(poll_interval_seconds, remaining))


def wait_for_attack_run(
    client,
    attack_run_id,
    timeout_seconds,
    poll_interval_seconds,
    clock=time.monotonic,
    sleep=time.sleep,
):
    deadline = clock() + timeout_seconds
    while True:
        response = _request_ok(
            client,
            "GET",
            f"/api/attack-runs/{attack_run_id}/status",
        )
        run = response.get("attack_run")
        status = (
            run.get("execution_status")
            if isinstance(run, dict)
            else response.get("status")
        )
        if status not in ATTACK_RUN_STATUSES:
            raise CollectionError("invalid_attack_run_status_response")
        if status in {"completed", "failed", "abandoned"}:
            return response
        remaining = deadline - clock()
        if remaining <= 0:
            raise CollectionError("attack_run_completion_timeout")
        sleep(min(poll_interval_seconds, remaining))


def _response_failure_reason(response):
    def safe_value(value):
        if not isinstance(value, str):
            return ""
        parts = value.split(";")
        return value if parts and all(
            part in SAFE_FAILURE_REASONS for part in parts
        ) else ""

    if not isinstance(response, dict):
        return ""
    run = response.get("attack_run")
    if isinstance(run, dict) and isinstance(run.get("failure_reason"), str):
        value = safe_value(run["failure_reason"])
        if value:
            return value
    value = response.get("failure_reason")
    return safe_value(value)


def _timestamps_are_valid(started_at, completed_at):
    if not isinstance(started_at, str) or not isinstance(completed_at, str):
        return False
    try:
        start = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        end = datetime.fromisoformat(completed_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    return (
        start.tzinfo is not None
        and end.tzinfo is not None
        and end >= start
    )


def is_recovery_lock(status, response):
    if status == 409:
        message = response.get("error", "")
        if isinstance(message, str) and (
            "still restoring" in message.casefold()
            or "already running for this vm" in message.casefold()
        ):
            return True
    return _response_failure_reason(response) == "recovery_lock"


def _run_summary(client, response, timeout_seconds, poll_interval_seconds):
    run = response.get("attack_run")
    if (
        not isinstance(run, dict)
        or isinstance(run.get("id"), bool)
        or not isinstance(run.get("id"), int)
    ):
        raise CollectionError("missing_attack_run")
    run_id = run["id"]

    run_response = _request_ok(
        client,
        "GET",
        f"/api/attack-runs/{run_id}",
    )
    stored_run = run_response.get("attack_run")
    if not isinstance(stored_run, dict):
        raise CollectionError("invalid_attack_run_response")

    logs_response = _request_ok(
        client,
        "GET",
        f"/api/log-samples/attack-run/{run_id}",
    )
    log_count = logs_response.get("total")
    if isinstance(log_count, bool) or not isinstance(log_count, int):
        raise CollectionError("invalid_log_count")

    recovery = response.get("recovery")
    recovery_id = (
        recovery.get("id") if isinstance(recovery, dict) else None
    )
    if recovery_id is None:
        recovery_id = response.get("recovery_id")
    recovery_status = None
    if isinstance(recovery_id, int) and not isinstance(recovery_id, bool):
        recovery = wait_for_recovery_finished(
            client,
            recovery_id,
            timeout_seconds,
            poll_interval_seconds,
        )
        recovery_status = recovery.get("recovery_status")

    summary = {
        "attack_run_id": run_id,
        "run_started_at": stored_run.get("started_at", ""),
        "run_completed_at": stored_run.get("completed_at", ""),
        "log_count": log_count,
        "recovery_id": recovery_id or "",
        "recovery_status": recovery_status or "",
        "failure_reason": "",
    }
    reason = _response_failure_reason({"attack_run": stored_run})
    if not reason:
        reason = _response_failure_reason(response)
    if (
        stored_run.get("execution_status") != "completed"
        or not _timestamps_are_valid(
            stored_run.get("started_at"),
            stored_run.get("completed_at"),
        )
        or log_count < 1
        or recovery_status != "completed"
    ):
        raise CollectionError(
            reason or "run_verification_failed",
            details=summary,
        )

    return summary


def _failure_summary(client, response, timeout_seconds, poll_interval_seconds):
    run = response.get("attack_run")
    if (
        not isinstance(run, dict)
        or isinstance(run.get("id"), bool)
        or not isinstance(run.get("id"), int)
    ):
        return {
            "attack_run_id": "",
            "run_started_at": "",
            "run_completed_at": "",
            "log_count": "",
            "recovery_id": "",
            "recovery_status": "",
            "failure_reason": (
                _response_failure_reason(response) or "unexplained_failure"
            ),
        }

    run_id = run["id"]
    stored_run_response = _request_ok(
        client,
        "GET",
        f"/api/attack-runs/{run_id}",
    )
    stored_run = stored_run_response.get("attack_run", run)
    if not isinstance(stored_run, dict):
        raise CollectionError("invalid_attack_run_response")
    logs_response = _request_ok(
        client,
        "GET",
        f"/api/log-samples/attack-run/{run_id}",
    )
    recovery = response.get("recovery")
    recovery_id = (
        recovery.get("id") if isinstance(recovery, dict) else None
    )
    if recovery_id is None:
        recovery_id = response.get("recovery_id")
    recovery_status = ""
    if isinstance(recovery_id, int) and not isinstance(recovery_id, bool):
        recovery = wait_for_recovery_finished(
            client,
            recovery_id,
            timeout_seconds,
            poll_interval_seconds,
        )
        recovery_status = recovery.get("recovery_status", "")
    reason = _response_failure_reason({"attack_run": stored_run})
    if not reason:
        reason = _response_failure_reason(response)
    return {
        "attack_run_id": run_id,
        "run_started_at": stored_run.get("started_at", ""),
        "run_completed_at": stored_run.get("completed_at", ""),
        "log_count": logs_response.get("total", ""),
        "recovery_id": recovery_id or "",
        "recovery_status": recovery_status,
        "failure_reason": reason or "unexplained_failure",
    }


def _embedded_summary(response):
    run = response.get("attack_run")
    if not isinstance(run, dict):
        run = {}
    recovery = response.get("recovery")
    if not isinstance(recovery, dict):
        recovery = {}
    recovery_id = recovery.get("id", response.get("recovery_id", ""))
    return {
        "attack_run_id": run.get("id", ""),
        "run_started_at": run.get("started_at", ""),
        "run_completed_at": run.get("completed_at", ""),
        "log_count": "",
        "recovery_id": recovery_id,
        "recovery_status": recovery.get("recovery_status", ""),
        "failure_reason": _response_failure_reason(response),
    }


def _write_outcome(
    logger,
    system_id,
    scenario,
    run_number,
    attempt,
    retry_happened,
    api_status,
    outcome,
    summary=None,
    failure_reason="",
):
    values = summary or {}
    logger.write(
        logged_at_utc=datetime.now(timezone.utc).isoformat(),
        system_id=system_id,
        scenario=scenario,
        run_number=run_number,
        attempt=attempt,
        retry_happened=str(bool(retry_happened)).lower(),
        api_status=api_status,
        outcome=outcome,
        attack_run_id=values.get("attack_run_id", ""),
        run_started_at=values.get("run_started_at", ""),
        run_completed_at=values.get("run_completed_at", ""),
        log_count=values.get("log_count", ""),
        recovery_id=values.get("recovery_id", ""),
        recovery_status=values.get("recovery_status", ""),
        failure_reason=(
            failure_reason
            or values.get("failure_reason", "")
        ),
    )


def run_one(
    client,
    logger,
    scenario,
    run_number,
    recovery_timeout_seconds,
    poll_interval_seconds,
):
    for attempt in (1, 2):
        retry_happened = attempt > 1
        try:
            wait_for_recovery_clear(
                client,
                recovery_timeout_seconds,
                poll_interval_seconds,
            )
        except CollectionError as error:
            _write_outcome(
                logger,
                client.system_id,
                scenario,
                run_number,
                attempt,
                retry_happened,
                "",
                "failed_before_simulation",
                failure_reason=error.reason,
            )
            return False

        try:
            status, response = client.request(
                "POST",
                "/api/attack-runs/simulate",
                {"system_id": client.system_id, "scenario": scenario},
            )
        except CollectionError as error:
            _write_outcome(
                logger,
                client.system_id,
                scenario,
                run_number,
                attempt,
                retry_happened,
                "",
                "api_request_failed",
                failure_reason=error.reason,
            )
            return False

        if is_recovery_lock(status, response):
            should_retry = attempt == 1
            _write_outcome(
                logger,
                client.system_id,
                scenario,
                run_number,
                attempt,
                retry_happened,
                status,
                (
                    "retrying_after_recovery_lock"
                    if should_retry
                    else "failed_recovery_lock"
                ),
                _embedded_summary(response),
                failure_reason="recovery_lock",
            )
            if should_retry:
                continue
            return False

        if status == 202:
            run = response.get("attack_run")
            if (
                not isinstance(run, dict)
                or isinstance(run.get("id"), bool)
                or not isinstance(run.get("id"), int)
            ):
                _write_outcome(
                    logger,
                    client.system_id,
                    scenario,
                    run_number,
                    attempt,
                    retry_happened,
                    status,
                    "failed",
                    failure_reason="missing_attack_run",
                )
                return False
            try:
                response = wait_for_attack_run(
                    client,
                    run["id"],
                    recovery_timeout_seconds,
                    poll_interval_seconds,
                )
            except CollectionError as error:
                _write_outcome(
                    logger,
                    client.system_id,
                    scenario,
                    run_number,
                    attempt,
                    retry_happened,
                    status,
                    "failed",
                    _embedded_summary(response),
                    failure_reason=error.reason,
                )
                return False
            stored_run = response.get("attack_run")
            if (
                not isinstance(stored_run, dict)
                or stored_run.get("execution_status") != "completed"
            ):
                try:
                    summary = _failure_summary(
                        client,
                        response,
                        recovery_timeout_seconds,
                        poll_interval_seconds,
                    )
                except CollectionError as error:
                    summary = {
                        **_embedded_summary(response),
                        "failure_reason": error.reason,
                    }
                if summary.get("failure_reason") == "recovery_lock":
                    should_retry = attempt == 1
                    _write_outcome(
                        logger,
                        client.system_id,
                        scenario,
                        run_number,
                        attempt,
                        retry_happened,
                        status,
                        (
                            "retrying_after_recovery_lock"
                            if should_retry
                            else "failed_recovery_lock"
                        ),
                        summary,
                        failure_reason="recovery_lock",
                    )
                    if should_retry:
                        continue
                    return False
                _write_outcome(
                    logger,
                    client.system_id,
                    scenario,
                    run_number,
                    attempt,
                    retry_happened,
                    status,
                    "failed",
                    summary,
                )
                return False
        elif status != 201:
            try:
                summary = _failure_summary(
                    client,
                    response,
                    recovery_timeout_seconds,
                    poll_interval_seconds,
                )
            except CollectionError as error:
                summary = {"failure_reason": error.reason}
            _write_outcome(
                logger,
                client.system_id,
                scenario,
                run_number,
                attempt,
                retry_happened,
                status,
                "failed",
                summary,
            )
            return False

        try:
            summary = _run_summary(
                client,
                response,
                recovery_timeout_seconds,
                poll_interval_seconds,
            )
        except CollectionError as error:
            _write_outcome(
                logger,
                client.system_id,
                scenario,
                run_number,
                attempt,
                retry_happened,
                status,
                "failed_verification",
                error.details or _embedded_summary(response),
                failure_reason=error.reason,
            )
            return False
        _write_outcome(
            logger,
            client.system_id,
            scenario,
            run_number,
            attempt,
            retry_happened,
            status,
            "completed",
            summary,
        )
        return True
    return False


def run_plan(
    client,
    logger,
    plan,
    recovery_timeout_seconds,
    poll_interval_seconds,
):
    validate_system(client)
    for scenario, count in plan:
        for run_number in range(1, count + 1):
            if not run_one(
                client,
                logger,
                scenario,
                run_number,
                recovery_timeout_seconds,
                poll_interval_seconds,
            ):
                return False
    return True


def parse_positive_system_id(value):
    try:
        system_id = int(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(
            "system ID must be a positive integer"
        ) from error
    if system_id < 1:
        raise argparse.ArgumentTypeError(
            "system ID must be a positive integer"
        )
    return system_id


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Run an explicit sequence of controlled scenarios on a registered "
            "lab system through the loopback API."
        )
    )
    parser.add_argument(
        "--system-id",
        type=parse_positive_system_id,
        required=True,
        help="Registered lab system ID to validate and target.",
    )
    parser.add_argument(
        "--plan",
        action="append",
        required=True,
        metavar="SCENARIO=COUNT",
        help="Scenario and positive run count; repeat to define sequence.",
    )
    parser.add_argument(
        "--csv-log",
        type=Path,
        required=True,
        help="New CSV output path; existing files are not overwritten.",
    )
    parser.add_argument(
        "--api-base-url",
        default=DEFAULT_API_URL,
        help="Loopback API origin (default: %(default)s).",
    )
    parser.add_argument(
        "--recovery-timeout-seconds",
        type=int,
        default=900,
    )
    parser.add_argument(
        "--poll-interval-seconds",
        type=float,
        default=5,
    )
    parser.add_argument(
        "--http-timeout-seconds",
        type=float,
        default=30,
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        load_dotenv(ROOT / "backend" / ".env")
        plan = parse_plan(args.plan)
        if (
            args.recovery_timeout_seconds < 1
            or args.poll_interval_seconds <= 0
            or args.http_timeout_seconds <= 0
        ):
            raise CollectionError("timeouts_must_be_positive")
        client = LoopbackApiClient(
            args.api_base_url,
            system_id=args.system_id,
            api_key=os.getenv("INFRASECURE_API_KEY", ""),
            timeout=args.http_timeout_seconds,
        )
        logger = CsvOutcomeLog(args.csv_log)
    except (CollectionError, OSError) as error:
        reason = error.reason if isinstance(error, CollectionError) else (
            "csv_log_unavailable"
        )
        print(f"Collection not started: {reason}", file=sys.stderr)
        return 2

    try:
        success = run_plan(
            client,
            logger,
            plan,
            args.recovery_timeout_seconds,
            args.poll_interval_seconds,
        )
    except CollectionError as error:
        print(f"Collection stopped: {error.reason}", file=sys.stderr)
        return 1
    finally:
        logger.close()
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
