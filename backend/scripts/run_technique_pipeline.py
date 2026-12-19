#!/usr/bin/env python3
"""Run and report a fail-fast, single-technique lab pipeline."""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from dotenv import load_dotenv


ROOT = Path(__file__).resolve().parents[2]
LAB_NETWORK = ipaddress.ip_network("192.168.56.0/24")
DEFAULT_API_URL = "http://127.0.0.1:5001"
DEFAULT_POLL_SECONDS = 5.0
DEFAULT_SIMULATION_INTERVAL_SECONDS = 155.0
DEFAULT_RUN_TIMEOUT_SECONDS = 1800
DEFAULT_RECOVERY_TIMEOUT_SECONDS = 900
MIN_EVALUATION_RUNS_PER_LABEL = 5
SUPPORTED_TECHNIQUES = {
    "T1059.004": {
        "name": "Command and Scripting Interpreter: Unix Shell",
        "scenario": "safe_shell_telemetry",
        "test_name": "test_safe_shell_telemetry",
    },
    "T1053.003": {
        "name": "Scheduled Task/Job: Cron",
        "scenario": "cron_comment_file",
        "test_name": "test_cron_comment_file_cleanup",
    },
    "T1070.002": {
        "name": "Indicator Removal: Clear Linux or Mac System Logs",
        "scenario": "log_removal_canary",
        "test_name": "test_log_canary_cleanup",
    },
    "T1136.001": {
        "name": "Create Account: Local Account",
        "scenario": "temporary_local_account",
        "test_name": "test_temporary_local_account_cleanup",
    },
    "T1087.001": {
        "name": "Account Discovery: Local Account",
        "scenario": "account_discovery",
        "test_name": "test_local_account_discovery_cleanup",
    },
    "T1082": {
        "name": "System Information Discovery",
        "scenario": "system_information_discovery",
        "test_name": "test_system_information_discovery_cleanup",
    },
    "T1016": {
        "name": "System Network Configuration Discovery",
        "scenario": "network_configuration_discovery",
        "test_name": "test_network_configuration_discovery_cleanup",
    },
    "T1057": {
        "name": "Process Discovery",
        "scenario": "process_discovery",
        "test_name": "test_process_discovery_cleanup",
    },
    "T1098.004": {
        "name": "Account Manipulation: SSH Authorized Keys",
        "scenario": "authorized_keys_sidecar",
        "test_name": "test_authorized_keys_sidecar_cleanup",
    },
    "T1548.003": {
        "name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "scenario": "sudo_timestamp_lifecycle",
        "test_name": "test_sudo_timestamp_cleanup",
    },
}
JOURNAL_SOURCE_PAIRS = {
    ("ssh.service", "systemd:journal:ssh"),
    ("auditd", "systemd:journal:auditd"),
}
TERMINAL_RUN_STATUSES = {"completed", "failed", "abandoned"}
TERMINAL_RECOVERY_STATUSES = {
    "completed",
    "failed",
    "cancelled",
    "interrupted",
}
SAFE_API_ERROR = re.compile(r"[A-Za-z0-9_.-]{1,80}\Z")


class PipelineFailure(RuntimeError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def validate_api_base_url(value):
    try:
        parsed = urlsplit(value)
        host = ipaddress.ip_address(parsed.hostname or "")
        port = parsed.port
    except (AttributeError, ValueError) as error:
        raise PipelineFailure("invalid_loopback_api_url") from error

    if (
        parsed.scheme != "http"
        or not host.is_loopback
        or port is None
        or not 1 <= port <= 65535
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise PipelineFailure("invalid_loopback_api_url")
    rendered_host = (
        f"[{host.compressed}]" if host.version == 6 else host.compressed
    )
    return f"http://{rendered_host}:{port}"


def positive_integer(value):
    try:
        parsed = int(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(
            "must be a positive integer"
        ) from error
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def aware_timestamp(value, field):
    if not isinstance(value, str) or not value:
        raise PipelineFailure(f"missing_{field}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise PipelineFailure(f"invalid_{field}") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PipelineFailure(f"invalid_{field}")
    return parsed.astimezone(timezone.utc)


def _is_positive_id(value):
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value > 0
    )


class LoopbackApiClient:
    def __init__(self, base_url, api_key, system_id, timeout_seconds=30):
        self.base_url = validate_api_base_url(base_url)
        if not isinstance(api_key, str) or not api_key.strip():
            raise PipelineFailure("api_key_not_configured")
        if api_key != api_key.strip():
            raise PipelineFailure("api_key_has_surrounding_whitespace")
        if not _is_positive_id(system_id):
            raise PipelineFailure("invalid_system_id")
        self.api_key = api_key
        self.system_id = system_id
        self.timeout_seconds = timeout_seconds
        self.opener = build_opener(
            ProxyHandler({}),
            _NoRedirectHandler(),
        )

    def _path_is_allowed(self, method, path, payload):
        if method == "GET":
            patterns = (
                rf"/api/systems/{self.system_id}",
                rf"/api/recovery/system/{self.system_id}",
                r"/api/recovery/\d+",
                r"/api/recovery/attack-run/\d+",
                r"/api/attack-runs/\d+",
                r"/api/attack-runs/\d+/status",
                r"/api/log-samples/\d+",
                r"/api/log-samples/attack-run/\d+",
                r"/api/ai-rules/\d+",
                r"/api/evaluations/\d+",
                r"/api/baseline-comparisons/evaluation/\d+",
            )
            return (
                path == "/api/results/summary"
                or any(re.fullmatch(pattern, path) for pattern in patterns)
            ) and payload is None

        if method != "POST" or not isinstance(payload, dict):
            return False
        if path == "/api/attack-runs/simulate":
            return (
                payload.get("system_id") == self.system_id
                and payload.get("scenario")
                in {
                    item["scenario"]
                    for item in SUPPORTED_TECHNIQUES.values()
                }
                and set(payload) == {"system_id", "scenario"}
            )
        if path == "/api/ai-rules/analyze-event":
            return (
                set(payload) == {"log_sample_id"}
                and _is_positive_id(payload.get("log_sample_id"))
            )
        if path == "/api/evaluations/run-labeled":
            return (
                set(payload) == {"ai_rule_id", "labeled_events"}
                and _is_positive_id(payload.get("ai_rule_id"))
                and isinstance(payload.get("labeled_events"), list)
            )
        return (
            re.fullmatch(r"/api/ai-rules/\d+/validate", path) is not None
            and payload == {}
        )

    def request(self, method, path, payload=None):
        if not self._path_is_allowed(method, path, payload):
            raise PipelineFailure("api_request_not_allowlisted")

        body = (
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
            if method == "POST"
            else None
        )
        request = Request(
            self.base_url + path,
            data=body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
            },
            method=method,
        )
        try:
            with self.opener.open(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                status_code = response.status
                response_body = response.read()
        except HTTPError as error:
            status_code = error.code
            response_body = error.read()
        except (OSError, URLError, TimeoutError) as error:
            raise PipelineFailure(
                f"loopback_api_unavailable_{type(error).__name__}"
            ) from error

        try:
            data = (
                json.loads(response_body.decode("utf-8"))
                if response_body
                else {}
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise PipelineFailure("invalid_api_json") from error
        if not isinstance(data, dict):
            raise PipelineFailure("invalid_api_response")
        return status_code, data


class TechniquePipelineRunner:
    def __init__(
        self,
        client,
        *,
        system_id,
        technique_id,
        run_count,
        attack_sample_ids,
        benign_sample_ids,
        execute,
        poll_interval_seconds=DEFAULT_POLL_SECONDS,
        simulation_interval_seconds=DEFAULT_SIMULATION_INTERVAL_SECONDS,
        run_timeout_seconds=DEFAULT_RUN_TIMEOUT_SECONDS,
        recovery_timeout_seconds=DEFAULT_RECOVERY_TIMEOUT_SECONDS,
        clock=time.monotonic,
        sleep=time.sleep,
    ):
        if technique_id not in SUPPORTED_TECHNIQUES:
            raise PipelineFailure("unsupported_technique")
        if not _is_positive_id(system_id):
            raise PipelineFailure("invalid_system_id")
        if not _is_positive_id(run_count):
            raise PipelineFailure("invalid_run_count")
        if not attack_sample_ids or len(set(attack_sample_ids)) != len(
            attack_sample_ids
        ):
            raise PipelineFailure("attack_seed_sample_ids_required_and_unique")
        if (
            len(benign_sample_ids) < MIN_EVALUATION_RUNS_PER_LABEL
            or len(set(benign_sample_ids)) != len(
                benign_sample_ids
            )
        ):
            raise PipelineFailure(
                "at_least_five_unique_benign_seed_sample_ids_required"
            )
        if any(not _is_positive_id(item) for item in (
            *attack_sample_ids,
            *benign_sample_ids,
        )):
            raise PipelineFailure("invalid_seed_sample_id")
        if (
            poll_interval_seconds <= 0
            or simulation_interval_seconds < 0
            or run_timeout_seconds <= 0
            or recovery_timeout_seconds <= 0
        ):
            raise PipelineFailure("timeouts_must_be_positive")

        self.client = client
        self.system_id = system_id
        self.technique_id = technique_id
        self.technique = SUPPORTED_TECHNIQUES[technique_id]
        self.run_count = run_count
        self.attack_sample_ids = list(attack_sample_ids)
        self.benign_sample_ids = list(benign_sample_ids)
        self.execute = execute
        self.poll_interval_seconds = poll_interval_seconds
        self.simulation_interval_seconds = simulation_interval_seconds
        self.run_timeout_seconds = run_timeout_seconds
        self.recovery_timeout_seconds = recovery_timeout_seconds
        self.clock = clock
        self.sleep = sleep
        self.last_simulation_started = None
        self.report = {
            "format_version": 1,
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "pipeline": {
                "system_id": system_id,
                "technique_id": technique_id,
                "technique_name": self.technique["name"],
                "scenario": self.technique["scenario"],
                "requested_runs": run_count,
                "execution_requested": bool(execute),
                "api_origin": client.base_url,
            },
            "documented_checks": [
                "Active lab system and target address in 192.168.56.0/24.",
                "Simulation completed with verified action evidence and UTC timestamps.",
                "Per-run recovery completed before the next simulation.",
                "At least one structured, supported, non-test journal sample was collected.",
                "AI rule passed Splunk syntax and source-event matching validation.",
                "Completed evaluation used grouped run windows and excluded the source event from test.",
                "Evaluation and both technique-specific baseline comparisons were persisted.",
                "Dashboard results summary endpoint reflected the new records.",
            ],
            "preflight": {"status": "pending", "checks": []},
            "runs": [],
            "overall": {
                "status": "pending",
                "completed_runs": 0,
                "failed_run_number": None,
                "failure_reason": None,
            },
            "performance_claim": (
                "Pipeline PASS/FAIL covers the listed workflow integrity checks. "
                "It is not a detection-accuracy acceptance result; no such "
                "threshold is defined here. Null metrics remain not measured."
            ),
        }

    def _call(self, method, path, payload=None, expected_status=(200,)):
        status, response = self.client.request(method, path, payload)
        if status not in expected_status:
            api_error = response.get("error")
            suffix = (
                f"_{api_error}"
                if isinstance(api_error, str)
                and SAFE_API_ERROR.fullmatch(api_error)
                else ""
            )
            raise PipelineFailure(f"api_http_{status}{suffix}")
        return response

    def _stage(self, record, name, operation):
        stage = {"status": "running", "failure_reason": None}
        record.setdefault("stages", {})[name] = stage
        started = self.clock()
        try:
            result = operation()
            stage["status"] = "passed"
            return result
        except PipelineFailure as error:
            stage["status"] = "failed"
            stage["failure_reason"] = error.reason
            raise
        finally:
            stage["duration_seconds"] = round(
                max(0.0, self.clock() - started),
                6,
            )

    @staticmethod
    def _check(record, name, passed, details=None):
        check = {
            "name": name,
            "status": "PASS" if passed else "FAIL",
            "details": details or {},
        }
        record.setdefault("checks", []).append(check)
        if not passed:
            raise PipelineFailure(f"check_failed_{name}")

    def _summary(self):
        data = self._call("GET", "/api/results/summary")
        required_sections = {
            "attack_runs",
            "log_samples",
            "ai_rules",
            "evaluations",
            "baseline_comparisons",
            "recoveries",
        }
        if not required_sections.issubset(data):
            raise PipelineFailure("invalid_dashboard_summary")
        for key in ("attack_runs", "ai_rules", "evaluations", "recoveries"):
            section = data.get(key)
            if (
                not isinstance(section, dict)
                or isinstance(section.get("total"), bool)
                or not isinstance(section.get("total"), int)
                or section["total"] < 0
                or not isinstance(section.get("by_status"), dict)
                or any(
                    isinstance(count, bool)
                    or not isinstance(count, int)
                    or count < 0
                    for count in section["by_status"].values()
                )
            ):
                raise PipelineFailure("invalid_dashboard_summary")
        for key in ("log_samples", "baseline_comparisons"):
            section = data.get(key)
            if (
                not isinstance(section, dict)
                or isinstance(section.get("total"), bool)
                or not isinstance(section.get("total"), int)
            ):
                raise PipelineFailure("invalid_dashboard_summary")
        return data

    @staticmethod
    def _summary_count(summary, section, status=None):
        values = summary.get(section, {})
        if status is not None:
            return values.get("by_status", {}).get(status, 0)
        return values.get("total", 0)

    def _validate_system(self):
        response = self._call(
            "GET",
            f"/api/systems/{self.system_id}",
        )
        system = response.get("system")
        if not isinstance(system, dict):
            raise PipelineFailure("invalid_system_response")
        if (
            not _is_positive_id(system.get("id"))
            or system.get("id") != self.system_id
        ):
            raise PipelineFailure("wrong_target_system")
        if (
            str(system.get("environment", "")).casefold() != "lab"
            or str(system.get("status", "")).casefold() != "active"
        ):
            raise PipelineFailure("target_not_active_lab_system")
        try:
            address = ipaddress.ip_address(system.get("ip_address", ""))
        except (TypeError, ValueError) as error:
            raise PipelineFailure("target_ip_invalid") from error
        if address not in LAB_NETWORK:
            raise PipelineFailure("target_outside_allowlisted_lab_network")
        return system

    def _load_labeled_sample(self, sample_id, positive, system):
        sample_response = self._call(
            "GET",
            f"/api/log-samples/{sample_id}",
        )
        sample = sample_response.get("log_sample")
        if (
            not isinstance(sample, dict)
            or not _is_positive_id(sample.get("id"))
            or sample.get("id") != sample_id
        ):
            raise PipelineFailure("invalid_seed_log_sample")
        if not _is_positive_id(sample.get("attack_run_id")):
            raise PipelineFailure("seed_sample_missing_attack_run")
        if (
            not isinstance(sample.get("source"), str)
            or not sample["source"].startswith("journald:")
        ):
            raise PipelineFailure("seed_sample_not_journald")
        parsed = sample.get("parsed_data")
        if (
            not isinstance(parsed, dict)
            or str(parsed.get("test_only", "")).casefold()
            in {"true", "1", "yes"}
        ):
            raise PipelineFailure("seed_sample_test_only_or_unstructured")
        journal = parsed.get("journal_event")
        if not isinstance(journal, dict):
            raise PipelineFailure("seed_sample_missing_journal_event")
        unit = journal.get("_SYSTEMD_UNIT")
        if str(journal.get("SYSLOG_FACILITY", "")) == "22":
            unit = "auditd"
        pair = next(
            (
                candidate
                for candidate in JOURNAL_SOURCE_PAIRS
                if candidate[0] == unit
            ),
            None,
        )
        if pair is None:
            raise PipelineFailure("seed_sample_unsupported_journal_source")
        message = journal.get("MESSAGE")
        if not isinstance(message, str) or not message.strip():
            raise PipelineFailure("seed_sample_missing_message")
        event_host = (
            journal.get("_HOSTNAME")
            or system.get("hostname")
            or system.get("name")
        )
        if not isinstance(event_host, str) or not event_host.strip():
            raise PipelineFailure("seed_sample_missing_host")
        if sample["source"] != f"journald:{event_host}":
            raise PipelineFailure("seed_sample_source_host_mismatch")

        run_id = sample["attack_run_id"]
        run_response = self._call("GET", f"/api/attack-runs/{run_id}")
        run = run_response.get("attack_run")
        if (
            not isinstance(run, dict)
            or not _is_positive_id(run.get("id"))
            or run.get("id") != run_id
        ):
            raise PipelineFailure("invalid_seed_attack_run")
        if (
            run.get("system_id") != self.system_id
            or run.get("execution_status") != "completed"
        ):
            raise PipelineFailure("seed_run_not_completed_on_target")
        started_at = aware_timestamp(run.get("started_at"), "run_started_at")
        completed_at = aware_timestamp(
            run.get("completed_at"),
            "run_completed_at",
        )
        sample_at = aware_timestamp(
            sample.get("timestamp"),
            "sample_timestamp",
        )
        if (
            completed_at <= started_at
            or sample_at < started_at
            or sample_at > completed_at
        ):
            raise PipelineFailure("seed_sample_outside_run_window")

        if positive:
            evidence_source = parsed.get("evidence_source")
            expected_origin = (
                "controlled_lab_auditd"
                if evidence_source == "auditd"
                else "controlled_lab_simulation"
            )
            event_identity = json.dumps(
                {
                    "execution_id": parsed.get("execution_id"),
                    "evidence_source": evidence_source,
                    "event": journal,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            if (
                run.get("technique_id") != self.technique_id
                or parsed.get("technique_id") != self.technique_id
                or parsed.get("system_id") != self.system_id
                or parsed.get("execution_id") != run.get("execution_id")
                or parsed.get("event_origin") != expected_origin
                or parsed.get("evidence_verification") != "action_specific"
                or evidence_source not in {"journal", "auditd"}
                or parsed.get("_splunk_event_id")
                != hashlib.sha256(
                    event_identity.encode("utf-8")
                ).hexdigest()
            ):
                raise PipelineFailure("attack_seed_technique_mismatch")
            if (
                run.get("evidence_status") != "verified"
                or not isinstance(run.get("evidence_details"), dict)
                or run["evidence_details"].get("verification_status")
                != "verified"
            ):
                raise PipelineFailure("attack_seed_evidence_not_verified")
        else:
            workload_id = str(run.get("attack_name") or "").removeprefix(
                "benign_admin_workload:"
            )
            expected_origin = (
                "native_auditd"
                if pair[0] == "auditd"
                else "native_systemd_journal"
            )
            cursor = journal.get("__CURSOR")
            message = str(journal.get("MESSAGE", ""))
            expected_message = (
                re.search(r'\bkey="?infrasecure_execve"?\b', message)
                and re.search(r"\bauid=1000\b", message)
                if pair[0] == "auditd"
                else (
                    "Accepted publickey for vagrant " in message
                    or "session opened for user vagrant" in message
                )
            )
            if (
                run.get("technique_id") != "BENIGN"
                or run.get("test_name") != "benign_admin_workload"
                or re.fullmatch(r"[0-9a-f]{32}", workload_id) is None
                or parsed.get("label") != "benign"
                or parsed.get("sample_type") != "benign_admin_workload"
                or parsed.get("workload_id") != workload_id
                or not isinstance(parsed.get("session_id"), str)
                or re.fullmatch(
                    r"[0-9a-f]{32}",
                    parsed["session_id"],
                ) is None
                or parsed.get("event_origin") != expected_origin
                or parsed.get("test_only") is not False
                or not isinstance(cursor, str)
                or parsed.get("_splunk_event_id")
                != hashlib.sha256(cursor.encode("utf-8")).hexdigest()
                or not expected_message
            ):
                raise PipelineFailure("benign_seed_provenance_mismatch")

        return {
            "sample_id": sample_id,
            "run_id": run_id,
            "positive": positive,
            "host": event_host,
            "source_pair": pair,
            "started_at": started_at,
            "completed_at": completed_at,
        }

    @staticmethod
    def _validate_nonoverlapping_samples(samples):
        by_run = {}
        for sample in samples:
            existing = by_run.get(sample["run_id"])
            if existing is not None:
                if existing["positive"] is not sample["positive"]:
                    raise PipelineFailure("run_has_conflicting_labels")
                if existing["sample_id"] != sample["sample_id"]:
                    raise PipelineFailure(
                        "one_seed_sample_per_independent_run_required"
                    )
            by_run[sample["run_id"]] = sample
        chronological = sorted(
            by_run.values(),
            key=lambda item: item["started_at"],
        )
        for previous, following in zip(chronological, chronological[1:]):
            if previous["completed_at"] >= following["started_at"]:
                raise PipelineFailure("labeled_run_windows_overlap")

    def _preflight(self):
        system = self._validate_system()
        attack_samples = [
            self._load_labeled_sample(sample_id, True, system)
            for sample_id in self.attack_sample_ids
        ]
        benign_samples = [
            self._load_labeled_sample(sample_id, False, system)
            for sample_id in self.benign_sample_ids
        ]
        attack_run_count = len({
            item["run_id"] for item in attack_samples
        })
        benign_run_count = len({
            item["run_id"] for item in benign_samples
        })
        if attack_run_count + self.run_count < MIN_EVALUATION_RUNS_PER_LABEL:
            raise PipelineFailure(
                "insufficient_attack_runs_after_requested_simulations"
            )
        if benign_run_count < MIN_EVALUATION_RUNS_PER_LABEL:
            raise PipelineFailure("five_independent_benign_seed_runs_required")

        all_samples = attack_samples + benign_samples
        host = attack_samples[0]["host"]
        pair = attack_samples[0]["source_pair"]
        if any(
            sample["host"] != host or sample["source_pair"] != pair
            for sample in all_samples
        ):
            raise PipelineFailure("seed_journal_scope_mismatch")
        self._validate_nonoverlapping_samples(all_samples)
        summary = self._summary()
        self.report["pipeline"]["target"] = {
            "name": system.get("name"),
            "hostname": system.get("hostname"),
            "ip_address": system.get("ip_address"),
        }
        self.report["preflight"]["checks"] = [
            {
                "name": "allowlisted_active_lab_target",
                "status": "PASS",
                "details": {
                    "system_id": self.system_id,
                    "ip_address": system.get("ip_address"),
                },
            },
            {
                "name": "independent_labeled_seed_windows",
                "status": "PASS",
                "details": {
                    "attack_runs": len({
                        item["run_id"] for item in attack_samples
                    }),
                    "planned_attack_runs": attack_run_count + self.run_count,
                    "benign_runs": benign_run_count,
                    "minimum_runs_per_label": (
                        MIN_EVALUATION_RUNS_PER_LABEL
                    ),
                    "supported_journal_pair": list(pair),
                    "overlapping_windows": False,
                },
            },
        ]
        self.report["preflight"]["seed_sample_ids"] = {
            "attack": self.attack_sample_ids,
            "benign": self.benign_sample_ids,
        }
        self.report["preflight"]["initial_dashboard_summary"] = summary
        self.report["preflight"]["status"] = "passed"
        return {
            "system": system,
            "attack_samples": attack_samples,
            "benign_samples": benign_samples,
            "labeled_samples": all_samples,
            "initial_summary": summary,
            "host": host,
            "source_pair": pair,
        }

    def _wait_for_recovery_clear(self):
        deadline = self.clock() + self.recovery_timeout_seconds
        polls = 0
        while True:
            response = self._call(
                "GET",
                f"/api/recovery/system/{self.system_id}",
            )
            recoveries = response.get("recoveries")
            if not isinstance(recoveries, list):
                raise PipelineFailure("invalid_recovery_list")
            if any(not isinstance(item, dict) for item in recoveries):
                raise PipelineFailure("invalid_recovery_list")
            running = [
                item for item in recoveries
                if item.get("recovery_status") == "running"
            ]
            if len(running) == 0:
                return {"polls": polls, "running_recoveries": 0}
            remaining = deadline - self.clock()
            if remaining <= 0:
                raise PipelineFailure("recovery_clear_timeout")
            polls += 1
            self.sleep(min(self.poll_interval_seconds, remaining))

    def _wait_for_attack_run(self, attack_run_id):
        deadline = self.clock() + self.run_timeout_seconds
        polls = 0
        while True:
            response = self._call(
                "GET",
                f"/api/attack-runs/{attack_run_id}/status",
            )
            run = response.get("attack_run")
            if not isinstance(run, dict):
                raise PipelineFailure("invalid_attack_run_status")
            status = run.get("execution_status")
            if status in TERMINAL_RUN_STATUSES:
                return response, polls
            if status not in {"pending", "running"}:
                raise PipelineFailure("invalid_attack_run_status")
            remaining = deadline - self.clock()
            if remaining <= 0:
                raise PipelineFailure("attack_run_timeout")
            polls += 1
            self.sleep(min(self.poll_interval_seconds, remaining))

    def _wait_for_recovery(self, recovery_id):
        deadline = self.clock() + self.recovery_timeout_seconds
        polls = 0
        while True:
            response = self._call(
                "GET",
                f"/api/recovery/{recovery_id}",
            )
            recovery = response.get("recovery", response)
            if not isinstance(recovery, dict):
                raise PipelineFailure("invalid_recovery_status")
            status = recovery.get("recovery_status")
            if status in TERMINAL_RECOVERY_STATUSES:
                return recovery, polls
            if status not in {"pending", "running"}:
                raise PipelineFailure("invalid_recovery_status")
            remaining = deadline - self.clock()
            if remaining <= 0:
                raise PipelineFailure("recovery_completion_timeout")
            polls += 1
            self.sleep(min(self.poll_interval_seconds, remaining))

    def _get_run_recovery(self, attack_run_id, status_response):
        recovery = status_response.get("recovery")
        if isinstance(recovery, dict) and _is_positive_id(recovery.get("id")):
            return recovery
        response = self._call(
            "GET",
            f"/api/recovery/attack-run/{attack_run_id}",
        )
        recoveries = response.get("recoveries")
        if not isinstance(recoveries, list) or not recoveries:
            raise PipelineFailure("run_recovery_not_recorded")
        valid = [
            item for item in recoveries
            if isinstance(item, dict) and _is_positive_id(item.get("id"))
        ]
        if not valid:
            raise PipelineFailure("run_recovery_not_recorded")
        return max(valid, key=lambda item: item["id"])

    def _wait_before_next_simulation(self):
        if self.last_simulation_started is None:
            return
        elapsed = self.clock() - self.last_simulation_started
        remaining = self.simulation_interval_seconds - elapsed
        if remaining > 0:
            self.sleep(remaining)

    def _simulate(self, run_record):
        self.last_simulation_started = self.clock()
        response = self._call(
            "POST",
            "/api/attack-runs/simulate",
            {
                "system_id": self.system_id,
                "scenario": self.technique["scenario"],
            },
            expected_status=(202,),
        )
        accepted = response.get("attack_run")
        if not isinstance(accepted, dict) or not _is_positive_id(
            accepted.get("id")
        ):
            raise PipelineFailure("simulation_missing_attack_run_id")
        attack_run_id = accepted["id"]
        run_record["attack_run_id"] = attack_run_id
        terminal_response, poll_count = self._wait_for_attack_run(
            attack_run_id
        )
        run = terminal_response.get("attack_run")
        run_record["execution_status"] = run.get("execution_status")
        run_record["evidence_status"] = run.get("evidence_status")
        run_record["execution_failure_reason"] = run.get("failure_reason")
        run_record["run_started_at"] = run.get("started_at")
        run_record["run_completed_at"] = run.get("completed_at")
        run_record["simulation_status_polls"] = poll_count
        recovery = self._get_run_recovery(
            attack_run_id,
            terminal_response,
        )
        run_record["recovery_id"] = recovery["id"]
        return terminal_response

    def _complete_recovery(self, run_record, status_response):
        recovery = self._get_run_recovery(
            run_record["attack_run_id"],
            status_response,
        )
        recovery, polls = self._wait_for_recovery(recovery["id"])
        run_record["recovery_id"] = recovery["id"]
        run_record["recovery_status"] = recovery["recovery_status"]
        run_record["recovery_status_polls"] = polls
        if recovery["recovery_status"] != "completed":
            raise PipelineFailure(
                f"recovery_terminal_{recovery['recovery_status']}"
            )
        return self._wait_for_recovery_clear()

    def _validate_completed_run(self, record, status_response):
        run = status_response["attack_run"]
        started = aware_timestamp(run.get("started_at"), "run_started_at")
        completed = aware_timestamp(
            run.get("completed_at"),
            "run_completed_at",
        )
        self._check(
            record,
            "simulation_completed",
            run.get("execution_status") == "completed",
            {"execution_status": run.get("execution_status")},
        )
        self._check(
            record,
            "technique_and_test_name_match",
            (
                run.get("system_id") == self.system_id
                and run.get("technique_id") == self.technique_id
                and run.get("test_name") == self.technique["test_name"]
            ),
            {
                "system_id": run.get("system_id"),
                "technique_id": run.get("technique_id"),
                "test_name": run.get("test_name"),
            },
        )
        self._check(
            record,
            "action_evidence_verified",
            (
                run.get("evidence_status") == "verified"
                and isinstance(run.get("evidence_details"), dict)
                and run["evidence_details"].get("verification_status")
                == "verified"
                and isinstance(run.get("execution_id"), str)
                and re.fullmatch(
                    r"[0-9a-f]{32}",
                    run["execution_id"],
                ) is not None
            ),
            {"evidence_status": run.get("evidence_status")},
        )
        record["execution_id"] = run.get("execution_id")
        self._check(
            record,
            "utc_execution_window_valid",
            completed >= started,
            {
                "started_at": run.get("started_at"),
                "completed_at": run.get("completed_at"),
            },
        )
        self._check(
            record,
            "recovery_completed",
            record.get("recovery_status") == "completed",
            {
                "recovery_id": record.get("recovery_id"),
                "recovery_status": record.get("recovery_status"),
            },
        )

    def _collect_sample(self, record, context):
        response = self._call(
            "GET",
            f"/api/log-samples/attack-run/{record['attack_run_id']}",
        )
        samples = response.get("log_samples")
        total = response.get("total")
        if (
            not isinstance(samples, list)
            or isinstance(total, bool)
            or not isinstance(total, int)
            or total != len(samples)
        ):
            raise PipelineFailure("invalid_collected_log_samples")
        candidates = []
        for sample in samples:
            if not isinstance(sample, dict):
                continue
            parsed = sample.get("parsed_data")
            journal = (
                parsed.get("journal_event")
                if isinstance(parsed, dict)
                else None
            )
            unit = journal.get("_SYSTEMD_UNIT") if isinstance(journal, dict) else None
            if (
                isinstance(journal, dict)
                and str(journal.get("SYSLOG_FACILITY", "")) == "22"
            ):
                unit = "auditd"
            pair = next(
                (
                    candidate
                    for candidate in JOURNAL_SOURCE_PAIRS
                    if candidate[0] == unit
                ),
                None,
            )
            if (
                sample.get("attack_run_id") == record["attack_run_id"]
                and isinstance(sample.get("source"), str)
                and sample["source"] == f"journald:{context['host']}"
                and isinstance(parsed, dict)
                and str(parsed.get("test_only", "")).casefold()
                not in {"true", "1", "yes"}
                and parsed.get("technique_id") == self.technique_id
                and parsed.get("system_id") == self.system_id
                and parsed.get("execution_id") == record.get("execution_id")
                and parsed.get("evidence_verification") == "action_specific"
                and parsed.get("evidence_source") in {"journal", "auditd"}
                and parsed.get("event_origin") == (
                    "controlled_lab_auditd"
                    if parsed.get("evidence_source") == "auditd"
                    else "controlled_lab_simulation"
                )
                and isinstance(parsed.get("_splunk_event_id"), str)
                and pair == context["source_pair"]
                and isinstance(journal.get("MESSAGE"), str)
                and journal["MESSAGE"].strip()
            ):
                identity = json.dumps(
                    {
                        "execution_id": parsed["execution_id"],
                        "evidence_source": parsed["evidence_source"],
                        "event": journal,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                if parsed["_splunk_event_id"] == hashlib.sha256(
                    identity.encode("utf-8")
                ).hexdigest():
                    candidates.append(sample)
        if not candidates:
            raise PipelineFailure("no_supported_collected_event")
        valid_candidates = [
            item for item in candidates if _is_positive_id(item.get("id"))
        ]
        if not valid_candidates:
            raise PipelineFailure("collected_sample_missing_id")
        chosen = min(valid_candidates, key=lambda item: item["id"])
        parsed = chosen["parsed_data"]
        journal = parsed["journal_event"]
        event_host = (
            journal.get("_HOSTNAME")
            or context["system"].get("hostname")
            or context["system"].get("name")
        )
        sample_started = aware_timestamp(
            record.get("run_started_at"),
            "run_started_at",
        )
        sample_completed = aware_timestamp(
            record.get("run_completed_at"),
            "run_completed_at",
        )
        sample_timestamp = aware_timestamp(
            chosen.get("timestamp"),
            "sample_timestamp",
        )
        if (
            event_host != context["host"]
            or sample_completed <= sample_started
            or sample_timestamp < sample_started
            or sample_timestamp > sample_completed
        ):
            raise PipelineFailure("collected_sample_window_mismatch")
        current_sample_context = {
            "sample_id": chosen["id"],
            "run_id": record["attack_run_id"],
            "positive": True,
            "host": event_host,
            "source_pair": context["source_pair"],
            "started_at": sample_started,
            "completed_at": sample_completed,
        }
        context["current_attack_sample_context"] = current_sample_context
        self._validate_nonoverlapping_samples(
            context["labeled_samples"]
            + context["generated_attack_samples"]
            + [current_sample_context]
        )
        record["sample_window"] = {
            "started_at": sample_started.isoformat(),
            "completed_at": sample_completed.isoformat(),
            "event_timestamp": sample_timestamp.isoformat(),
        }
        record["log_sample_count"] = total
        record["source_log_sample_id"] = chosen["id"]
        self._check(
            record,
            "supported_controlled_event_collected",
            True,
            {
                "collected_count": total,
                "source_log_sample_id": chosen["id"],
                "journal_source_pair": list(context["source_pair"]),
            },
        )
        return chosen["id"]

    def _generate_rule(self, record, sample_id):
        response = self._call(
            "POST",
            "/api/ai-rules/analyze-event",
            {"log_sample_id": sample_id},
            expected_status=(200, 201),
        )
        analysis = response.get("analysis")
        if not isinstance(analysis, dict):
            raise PipelineFailure("invalid_ai_analysis_response")
        rule_id = analysis.get("ai_rule_id")
        if not _is_positive_id(rule_id):
            raise PipelineFailure("generated_rule_not_persisted")
        if analysis.get("log_sample_id") != sample_id:
            raise PipelineFailure("generated_rule_source_mismatch")
        rule_validation = analysis.get("rule_validation")
        if (
            not isinstance(rule_validation, dict)
            or rule_validation.get("valid") is not True
        ):
            raise PipelineFailure("generated_rule_not_valid")
        record["ai_rule_id"] = rule_id
        record["rule_created"] = response.get("created") is True
        self._check(
            record,
            "ai_rule_generated_and_stored",
            True,
            {
                "ai_rule_id": rule_id,
                "source_log_sample_id": sample_id,
                "created": record["rule_created"],
            },
        )
        return rule_id

    def _validate_rule(self, record, rule_id):
        response = self._call(
            "POST",
            f"/api/ai-rules/{rule_id}/validate",
            {},
        )
        validation = response.get("validation")
        rule_validation = (
            validation.get("rule_validation")
            if isinstance(validation, dict)
            else None
        )
        passed = (
            isinstance(rule_validation, dict)
            and rule_validation.get("splunk_syntax_verified") is True
            and rule_validation.get("sample_event_matched") is True
        )
        if isinstance(rule_validation, dict):
            record["rule_validation"] = {
                "splunk_syntax_verified": rule_validation.get(
                    "splunk_syntax_verified"
                ),
                "sample_event_matched": rule_validation.get(
                    "sample_event_matched"
                ),
                "matching_event_count": rule_validation.get(
                    "matching_event_count"
                ),
            }
        self._check(
            record,
            "splunk_rule_and_source_event_validated",
            passed,
            record.get("rule_validation", {}),
        )

    def _evaluation_payload(self, context, sample_id):
        attack_ids = list(self.attack_sample_ids)
        for previous_id in context["generated_attack_sample_ids"]:
            if previous_id not in attack_ids:
                attack_ids.append(previous_id)
        if sample_id not in attack_ids:
            attack_ids.append(sample_id)
        labeled_events = [
            {
                "log_sample_id": item,
                "is_positive": True,
                "label_reason": (
                    f"Completed controlled lab simulation for "
                    f"{self.technique_id}."
                ),
            }
            for item in attack_ids
        ]
        labeled_events.extend({
            "log_sample_id": item,
            "is_positive": False,
            "label_reason": (
                "Completed benign administrative workload run."
            ),
        } for item in self.benign_sample_ids)
        return labeled_events

    def _evaluate(self, record, context, rule_id):
        labeled_events = self._evaluation_payload(
            context,
            record["source_log_sample_id"],
        )
        response = self._call(
            "POST",
            "/api/evaluations/run-labeled",
            {
                "ai_rule_id": rule_id,
                "labeled_events": labeled_events,
            },
            expected_status=(201,),
        )
        evaluation = response.get("evaluation")
        if not isinstance(evaluation, dict) or not _is_positive_id(
            evaluation.get("id")
        ):
            raise PipelineFailure("evaluation_not_persisted")
        self._check(
            record,
            "evaluation_completed",
            evaluation.get("evaluation_status") == "completed",
            {"evaluation_id": evaluation.get("id")},
        )
        details = evaluation.get("evaluation_details")
        split = (
            details.get("train_test_split")
            if isinstance(details, dict)
            else None
        )
        if not isinstance(split, dict):
            raise PipelineFailure("evaluation_missing_split_evidence")
        source_run_id = record["attack_run_id"]
        test_run_ids = split.get("test_attack_run_ids")
        train_run_ids = split.get("train_attack_run_ids")
        source_event_excluded = (
            split.get("source_attack_run_id") == source_run_id
            and split.get("source_log_sample_id")
            == record["source_log_sample_id"]
            and split.get("source_event_in_test_set") is False
            and isinstance(test_run_ids, list)
            and source_run_id not in test_run_ids
            and isinstance(train_run_ids, list)
            and source_run_id in train_run_ids
        )
        self._check(
            record,
            "source_event_excluded_from_test",
            source_event_excluded,
            {
                "source_attack_run_id": split.get("source_attack_run_id"),
                "source_log_sample_id": split.get("source_log_sample_id"),
                "source_event_in_test_set": split.get(
                    "source_event_in_test_set"
                ),
            },
        )
        if not isinstance(details, dict) or details.get(
            "evaluation_method"
        ) != "splunk_rest_attack_run_window_holdout":
            raise PipelineFailure("evaluation_method_mismatch")
        if details.get("actual_lab_events") is not True:
            raise PipelineFailure("evaluation_not_actual_lab_data")
        comparisons = response.get("baseline_comparisons")
        if not isinstance(comparisons, list):
            raise PipelineFailure("invalid_baseline_comparison_response")
        kinds = {
            item.get("baseline_kind")
            for item in comparisons
            if isinstance(item, dict)
        }
        if kinds != {"splunk_style_rule", "manual_rule"}:
            raise PipelineFailure("paired_baselines_missing")
        self._check(
            record,
            "both_documented_rule_baselines_evaluated",
            kinds == {"splunk_style_rule", "manual_rule"},
            {"baseline_kinds": sorted(kinds)},
        )

        record["evaluation_id"] = evaluation["id"]
        record["evaluation_metrics"] = {
            "recall": evaluation.get("detection_rate"),
            "false_positive_rate": evaluation.get("false_positive_rate"),
            "detection_delay_seconds": evaluation.get("time_to_detect"),
            "confidence_score": evaluation.get("confidence_score"),
        }
        return evaluation["id"]

    def _store_and_verify(self, record, rule_id, evaluation_id):
        rule_response = self._call(
            "GET",
            f"/api/ai-rules/{rule_id}",
        )
        rule = rule_response.get("ai_rule")
        if (
            not isinstance(rule, dict)
            or rule.get("id") != rule_id
            or rule.get("source_log_sample_id")
            != record["source_log_sample_id"]
        ):
            raise PipelineFailure("stored_rule_verification_failed")
        evaluation_response = self._call(
            "GET",
            f"/api/evaluations/{evaluation_id}",
        )
        evaluation = evaluation_response.get("evaluation")
        if (
            not isinstance(evaluation, dict)
            or evaluation.get("id") != evaluation_id
            or evaluation.get("ai_rule_id") != rule_id
            or evaluation.get("evaluation_status") != "completed"
        ):
            raise PipelineFailure("stored_evaluation_verification_failed")
        baselines_response = self._call(
            "GET",
            f"/api/baseline-comparisons/evaluation/{evaluation_id}",
        )
        comparisons = baselines_response.get("comparisons")
        kinds = {
            item.get("baseline_kind")
            for item in comparisons
            if isinstance(item, dict)
        } if isinstance(comparisons, list) else set()
        if (
            baselines_response.get("total") != 2
            or kinds != {"splunk_style_rule", "manual_rule"}
        ):
            raise PipelineFailure("stored_baseline_verification_failed")
        record["stored_baseline_comparison_ids"] = sorted(
            item["id"]
            for item in comparisons
            if isinstance(item, dict) and _is_positive_id(item.get("id"))
        )
        self._check(
            record,
            "rule_evaluation_and_baselines_persisted",
            True,
            {
                "ai_rule_id": rule_id,
                "evaluation_id": evaluation_id,
                "baseline_comparison_ids": record[
                    "stored_baseline_comparison_ids"
                ],
            },
        )

    def _verify_dashboard_summary(self, record, before):
        after = self._summary()
        expected_deltas = {
            "attack_runs": (
                self._summary_count(before, "attack_runs", "completed") + 1,
                self._summary_count(after, "attack_runs", "completed"),
            ),
            "log_samples": (
                self._summary_count(before, "log_samples") + 1,
                self._summary_count(after, "log_samples"),
            ),
            "ai_rules": (
                self._summary_count(before, "ai_rules", "candidate") + 1,
                self._summary_count(after, "ai_rules", "candidate"),
            ),
            "evaluations": (
                self._summary_count(before, "evaluations", "completed") + 1,
                self._summary_count(after, "evaluations", "completed"),
            ),
            "baseline_comparisons": (
                self._summary_count(before, "baseline_comparisons") + 2,
                self._summary_count(after, "baseline_comparisons"),
            ),
            "recoveries": (
                self._summary_count(before, "recoveries", "completed") + 1,
                self._summary_count(after, "recoveries", "completed"),
            ),
        }
        passed = all(
            actual >= expected
            for expected, actual in expected_deltas.values()
        )
        record["dashboard_summary"] = after
        record["dashboard_summary_expected_minimums"] = {
            key: {
                "minimum": expected,
                "observed": actual,
                "passed": actual >= expected,
            }
            for key, (expected, actual) in expected_deltas.items()
        }
        self._check(
            record,
            "dashboard_summary_reflects_new_records",
            passed,
            record["dashboard_summary_expected_minimums"],
        )

    def _run_one(self, run_number, context):
        record = {
            "run_number": run_number,
            "status": "running",
            "pass_fail": "PENDING",
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
            "failure_reason": None,
            "checks": [],
            "stages": {},
        }
        started = self.clock()
        self.report["runs"].append(record)
        try:
            before = self._stage(
                record,
                "recovery_before",
                self._wait_for_recovery_clear,
            )
            record["recovery_clear_before_polls"] = before["polls"]
            self._stage(
                record,
                "rate_limit_wait",
                self._wait_before_next_simulation,
            )
            before = self._stage(
                record,
                "dashboard_summary_before",
                self._summary,
            )
            status_response = self._stage(
                record,
                "simulate",
                lambda: self._simulate(record),
            )
            recovery_clear = self._stage(
                record,
                "recovery_after",
                lambda: self._complete_recovery(record, status_response),
            )
            record["recovery_clear_polls"] = recovery_clear["polls"]
            self._stage(
                record,
                "verify_simulation",
                lambda: self._validate_completed_run(record, status_response),
            )
            source_sample_id = self._stage(
                record,
                "collect",
                lambda: self._collect_sample(record, context),
            )
            rule_id = self._stage(
                record,
                "generate_rule",
                lambda: self._generate_rule(record, source_sample_id),
            )
            self._stage(
                record,
                "validate_rule",
                lambda: self._validate_rule(record, rule_id),
            )
            evaluation_id = self._stage(
                record,
                "evaluate",
                lambda: self._evaluate(record, context, rule_id),
            )
            self._stage(
                record,
                "store",
                lambda: self._store_and_verify(
                    record,
                    rule_id,
                    evaluation_id,
                ),
            )
            self._stage(
                record,
                "dashboard_summary",
                lambda: self._verify_dashboard_summary(record, before),
            )
            context["generated_attack_sample_ids"].append(source_sample_id)
            context["generated_attack_samples"].append(
                context.pop("current_attack_sample_context")
            )
            record["status"] = "passed"
            record["pass_fail"] = "PASS"
            return True
        except PipelineFailure as error:
            record["status"] = "failed"
            record["pass_fail"] = "FAIL"
            record["pipeline_failure_reason"] = error.reason
            if not record.get("failure_reason"):
                record["failure_reason"] = (
                    record.get("execution_failure_reason") or error.reason
                )
            return False
        finally:
            record["duration_seconds"] = round(
                max(0.0, self.clock() - started),
                6,
            )
            record["completed_at_utc"] = datetime.now(
                timezone.utc
            ).isoformat()

    def run(self):
        try:
            context = self._stage(
                self.report["preflight"],
                "validation",
                self._preflight,
            )
        except PipelineFailure as error:
            self.report["preflight"]["status"] = "failed"
            self.report["preflight"]["failure_reason"] = error.reason
            self.report["overall"].update({
                "status": "FAIL",
                "failure_reason": error.reason,
            })
            return self.report

        if not self.execute:
            self.report["overall"].update({
                "status": "PREFLIGHT_ONLY",
                "failure_reason": None,
            })
            return self.report

        context["generated_attack_sample_ids"] = []
        context["generated_attack_samples"] = []
        for run_number in range(1, self.run_count + 1):
            if not self._run_one(run_number, context):
                self.report["overall"].update({
                    "status": "FAIL",
                    "completed_runs": sum(
                        1
                        for item in self.report["runs"]
                        if item["pass_fail"] == "PASS"
                    ),
                    "failed_run_number": run_number,
                    "failure_reason": (
                        self.report["runs"][-1].get("execution_failure_reason")
                        or self.report["runs"][-1]["failure_reason"]
                    ),
                })
                return self.report

        self.report["overall"].update({
            "status": "PASS",
            "completed_runs": self.run_count,
            "failed_run_number": None,
            "failure_reason": None,
        })
        return self.report


def _metric_text(value):
    return "Not measured" if value is None else f"{value:.4f}"


def render_markdown(report):
    pipeline = report["pipeline"]
    overall = report["overall"]
    lines = [
        "# InfraSecure technique pipeline report",
        "",
        f"- Generated (UTC): {report['created_at_utc']}",
        f"- Overall result: **{overall['status']}**",
        f"- System: {pipeline.get('target', {}).get('name', 'Not measured')} "
        f"(ID {pipeline['system_id']}; "
        f"{pipeline.get('target', {}).get('ip_address', 'Not measured')})",
        f"- Technique: {pipeline['technique_id']} — "
        f"{pipeline['technique_name']}",
        f"- Scenario: `{pipeline['scenario']}`",
        f"- Requested runs: {pipeline['requested_runs']}",
        f"- Completed runs: {overall['completed_runs']}",
        f"- Failure reason: {overall['failure_reason'] or 'None'}",
        "",
        report["performance_claim"],
        "",
        "## Per-run results",
        "",
        "| Run | Result | Duration (s) | Simulation (s) | Recovery (s) | "
        "Collect (s) | Rule (s) | Validation (s) | Evaluation (s) | "
        "Store (s) | Dashboard summary (s) | Failure reason |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for run in report["runs"]:
        stages = run.get("stages", {})
        durations = {
            name: stages.get(name, {}).get("duration_seconds")
            for name in (
                "simulate",
                "recovery_after",
                "collect",
                "generate_rule",
                "validate_rule",
                "evaluate",
                "store",
                "dashboard_summary",
            )
        }
        show = lambda value: (
            "Not measured" if value is None else f"{value:.3f}"
        )
        lines.append(
            f"| {run['run_number']} | {run['pass_fail']} | "
            f"{show(run.get('duration_seconds'))} | "
            f"{show(durations['simulate'])} | "
            f"{show(durations['recovery_after'])} | "
            f"{show(durations['collect'])} | "
            f"{show(durations['generate_rule'])} | "
            f"{show(durations['validate_rule'])} | "
            f"{show(durations['evaluate'])} | "
            f"{show(durations['store'])} | "
            f"{show(durations['dashboard_summary'])} | "
            f"{run.get('failure_reason') or 'None'} |"
        )
        lines.extend([
            "",
            (
                f"### Run {run['run_number']} record"
            ),
            "",
            f"- Attack run: {run.get('attack_run_id', 'Not measured')}",
            f"- Log sample: {run.get('source_log_sample_id', 'Not measured')}",
            f"- AI rule: {run.get('ai_rule_id', 'Not measured')}",
            f"- Evaluation: {run.get('evaluation_id', 'Not measured')}",
            f"- Recovery: {run.get('recovery_id', 'Not measured')} "
            f"({run.get('recovery_status', 'Not measured')})",
            f"- Detection recall: "
            f"{_metric_text(run.get('evaluation_metrics', {}).get('recall'))}",
            f"- False-positive rate: "
            f"{_metric_text(run.get('evaluation_metrics', {}).get('false_positive_rate'))}",
            f"- Detection delay (s): "
            f"{_metric_text(run.get('evaluation_metrics', {}).get('detection_delay_seconds'))}",
            f"- Stored confidence score: "
            f"{_metric_text(run.get('evaluation_metrics', {}).get('confidence_score'))}",
            "",
            "| Documented check | Result |",
            "|---|---|",
        ])
        for check in run.get("checks", []):
            lines.append(f"| `{check['name']}` | {check['status']} |")
        if run.get("dashboard_summary_expected_minimums"):
            lines.extend([
                "",
                "Dashboard summary aggregate minimums:",
                "",
                "| Record type | Minimum count | Observed count | Check |",
                "|---|---:|---:|---|",
            ])
            for name, result in run[
                "dashboard_summary_expected_minimums"
            ].items():
                lines.append(
                    f"| {name} | {result['minimum']} | "
                    f"{result['observed']} | "
                    f"{'PASS' if result['passed'] else 'FAIL'} |"
                )
        lines.append("")

    lines.extend([
        "## Documented check basis",
        "",
        "- `documentation/controlled-attack-simulations.md`: allowlisted lab "
        "target, completed execution with verified evidence, recorded times, "
        "collected logs, and completed snapshot recovery.",
        "- `documentation/evaluation-workflow.md`: supported journal evidence, "
        "completed non-overlapping labeled run windows, grouped train/test "
        "partition, source event excluded from test, and persisted AI plus "
        "Splunk-style/manual baseline results.",
        "- `/api/results/summary`: aggregate visibility of newly stored run, "
        "log, rule, evaluation, comparison, and recovery records. Refresh the "
        "browser dashboard to view its current totals.",
        "",
        "A pipeline PASS is not a claim that the AI rule met an accuracy or "
        "latency target. Null metrics are shown as Not measured; the runner "
        "does not invent performance thresholds or fill missing results.",
        "",
    ])
    return "\n".join(lines)


def write_report(output_dir, report):
    output_dir = Path(output_dir)
    if not output_dir.is_dir() or any(output_dir.iterdir()):
        raise FileExistsError(
            "Report directory is missing or already contains files"
        )
    json_path = output_dir / "pipeline-report.json"
    markdown_path = output_dir / "pipeline-report.md"
    if json_path.exists() or markdown_path.exists():
        raise FileExistsError("Pipeline report outputs already exist")
    with json_path.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")
    with markdown_path.open("x", encoding="utf-8") as handle:
        handle.write(render_markdown(report))
    return json_path, markdown_path


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Preflight or explicitly execute a repeated, fail-fast "
            "single-technique pipeline against one allowlisted lab system."
        )
    )
    parser.add_argument("--system-id", type=positive_integer, required=True)
    parser.add_argument(
        "--technique",
        choices=sorted(SUPPORTED_TECHNIQUES),
        required=True,
    )
    parser.add_argument("--runs", type=positive_integer, required=True)
    parser.add_argument(
        "--attack-log-sample-id",
        type=positive_integer,
        action="append",
        required=True,
        help=(
            "Completed, verified sample from an independent prior run of "
            "the selected technique; repeat for additional attack runs."
        ),
    )
    parser.add_argument(
        "--benign-log-sample-id",
        type=positive_integer,
        action="append",
        required=True,
        help=(
            "Sample from an independent completed benign workload run; "
            f"provide at least {MIN_EVALUATION_RUNS_PER_LABEL}."
        ),
    )
    parser.add_argument(
        "--api-base-url",
        default=DEFAULT_API_URL,
        help="HTTP loopback API origin (default: %(default)s).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="New directory for pipeline-report.json and pipeline-report.md.",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Required to start simulations; without it, only preflight runs.",
    )
    parser.add_argument(
        "--poll-interval-seconds",
        type=float,
        default=DEFAULT_POLL_SECONDS,
    )
    parser.add_argument(
        "--simulation-interval-seconds",
        type=float,
        default=DEFAULT_SIMULATION_INTERVAL_SECONDS,
        help="Minimum spacing between simulation submissions (default 155).",
    )
    parser.add_argument(
        "--run-timeout-seconds",
        type=int,
        default=DEFAULT_RUN_TIMEOUT_SECONDS,
    )
    parser.add_argument(
        "--recovery-timeout-seconds",
        type=int,
        default=DEFAULT_RECOVERY_TIMEOUT_SECONDS,
    )
    parser.add_argument(
        "--http-timeout-seconds",
        type=int,
        default=30,
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if (
        args.poll_interval_seconds <= 0
        or args.simulation_interval_seconds < 0
        or args.run_timeout_seconds <= 0
        or args.recovery_timeout_seconds <= 0
        or args.http_timeout_seconds <= 0
    ):
        print("error: timeouts must be positive", file=sys.stderr)
        return 2

    load_dotenv(ROOT / "backend" / ".env")
    try:
        client = LoopbackApiClient(
            args.api_base_url,
            os.getenv("INFRASECURE_API_KEY", ""),
            args.system_id,
            timeout_seconds=args.http_timeout_seconds,
        )
        runner = TechniquePipelineRunner(
            client,
            system_id=args.system_id,
            technique_id=args.technique,
            run_count=args.runs,
            attack_sample_ids=args.attack_log_sample_id,
            benign_sample_ids=args.benign_log_sample_id,
            execute=args.execute,
            poll_interval_seconds=args.poll_interval_seconds,
            simulation_interval_seconds=args.simulation_interval_seconds,
            run_timeout_seconds=args.run_timeout_seconds,
            recovery_timeout_seconds=args.recovery_timeout_seconds,
        )
        args.output_dir.mkdir(parents=True, exist_ok=False)
        report = runner.run()
        json_path, markdown_path = write_report(args.output_dir, report)
    except (PipelineFailure, OSError, ValueError) as error:
        reason = (
            error.reason
            if isinstance(error, PipelineFailure)
            else type(error).__name__
        )
        print(f"error: {reason}", file=sys.stderr)
        return 2

    print(
        f"Pipeline report: {markdown_path}; "
        f"JSON evidence: {json_path}; "
        f"result={report['overall']['status']}."
    )
    return 0 if report["overall"]["status"] in {
        "PASS",
        "PREFLIGHT_ONLY",
    } else 1


if __name__ == "__main__":
    raise SystemExit(main())
