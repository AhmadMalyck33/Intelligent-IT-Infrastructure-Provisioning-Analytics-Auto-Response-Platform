#!/usr/bin/env python3
"""Export run-window journal events for grouped CV without changing source data."""

import argparse
import csv
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path


BACKEND_PATH = Path(__file__).resolve().parents[1]
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))

from app import create_app
from app.core.config import get_journal_source_pair
from app.extensions import db
from app.models import AttackRun, System
from app.services.benign_workload_service import BenignWorkloadService
from app.services.simulation_target_service import (
    UnsupportedSimulationTarget,
    resolve_simulation_target,
)


DEFAULT_GRACE_SECONDS = 5
REQUIRED_JOURNAL_FIELDS = (
    "__CURSOR",
    "__REALTIME_TIMESTAMP",
    "_HOSTNAME",
    "MESSAGE",
)
COMMON_MARKER_WORDS = (
    "canary",
    "infrasecure",
    "scenario=",
    "test_name",
    "run_id",
)
COLLECTION_PROCESS_MARKERS = (
    "journalctl",
    "vagrant ssh",
    "vagrant status",
    "vagrant.exe",
    "export_grouped_cv_events",
    "collection process",
)
TIMESTAMP_PATTERN = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
SYSLOG_TIMESTAMP_PATTERN = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b",
    re.IGNORECASE,
)
AUDIT_TIMESTAMP_PATTERN = re.compile(r"\bmsg=audit\([0-9.]+:\d+\)")
RUN_UUID_PATTERN = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)


class ExportError(RuntimeError):
    """Raised when an export cannot preserve the requested evidence."""


@dataclass(frozen=True)
class RunWindow:
    run_id: int
    system_id: int
    host: str
    label: str
    started_at: datetime
    completed_at: datetime
    target: object
    technique_id: str
    technique_name: str
    attack_name: str
    test_name: str
    ground_truth_provenance: dict

    @property
    def window_id(self):
        return f"window-{self.run_id}"


def is_benign_workload_run(run):
    return any((
        str(run.technique_id or "").upper() == "BENIGN",
        run.test_name == "benign_admin_workload",
        str(run.attack_name or "").startswith(
            "benign_admin_workload:"
        ),
    ))


def provenance_label(run):
    if run.execution_status != "completed":
        return None
    if str(run.technique_id or "").upper() == "BASELINE":
        return None
    benign_signals = (
        str(run.technique_id or "").upper() == "BENIGN",
        run.test_name == "benign_admin_workload",
        str(run.attack_name or "").startswith(
            "benign_admin_workload:"
        ),
    )
    if any(benign_signals) and not all(benign_signals):
        raise ExportError(
            f"Run {run.id} has inconsistent benign-workload provenance."
        )
    label = "benign" if all(benign_signals) else "attack"
    _ground_truth_provenance(run, label)
    return label


def _ground_truth_provenance(run, label):
    verified_sample_ids = []
    workload_id = None
    if label == "benign":
        workload_id = str(run.attack_name or "").removeprefix(
            "benign_admin_workload:"
        )
        if (
            re.fullmatch(r"[0-9a-f]{32}", workload_id) is None
            or run.test_name != "benign_admin_workload"
        ):
            raise ExportError(
                f"Run {run.id} has invalid benign workload provenance."
            )

    for sample in getattr(run, "log_samples", ()):
        parsed = sample.parsed_data
        if not isinstance(parsed, dict):
            continue
        event = parsed.get("journal_event")
        if not isinstance(event, dict):
            continue
        if label == "benign":
            cursor = event.get("__CURSOR")
            expected_event_id = (
                hashlib.sha256(cursor.encode("utf-8")).hexdigest()
                if isinstance(cursor, str) and cursor
                else None
            )
            valid = (
                parsed.get("label") == "benign"
                and parsed.get("sample_type") == "benign_admin_workload"
                and parsed.get("workload_id") == workload_id
                and isinstance(parsed.get("session_id"), str)
                and re.fullmatch(
                    r"[0-9a-f]{32}",
                    parsed["session_id"],
                ) is not None
                and parsed.get("_splunk_event_id") == expected_event_id
                and BenignWorkloadService.is_benign_event(event)
            )
        else:
            evidence_source = parsed.get("evidence_source")
            execution_id = parsed.get("execution_id")
            event_identity = json.dumps(
                {
                    "execution_id": execution_id,
                    "evidence_source": evidence_source,
                    "event": event,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            expected_event_id = hashlib.sha256(
                event_identity.encode("utf-8")
            ).hexdigest()
            expected_origin = (
                "controlled_lab_auditd"
                if evidence_source == "auditd"
                else "controlled_lab_simulation"
            )
            valid = (
                run.evidence_status == "verified"
                and isinstance(run.evidence_details, dict)
                and run.evidence_details.get("verification_status")
                == "verified"
                and parsed.get("technique_id") == run.technique_id
                and parsed.get("execution_id") == run.execution_id
                and parsed.get("system_id") == run.system_id
                and parsed.get("event_origin") == expected_origin
                and parsed.get("evidence_verification") == "action_specific"
                and evidence_source in {"journal", "auditd"}
                and parsed.get("_splunk_event_id") == expected_event_id
            )
        if valid and isinstance(sample.id, int) and sample.id > 0:
            verified_sample_ids.append(sample.id)

    if not verified_sample_ids:
        raise ExportError(
            f"Run {run.id} has no verified event samples for its label."
        )
    if label == "attack":
        technique_id = str(run.technique_id or "").upper()
        if re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", technique_id) is None:
            raise ExportError(
                f"Run {run.id} has no valid ATT&CK technique provenance."
            )
        return {
            "kind": "verified_attack_run",
            "execution_status": "completed",
            "evidence_status": "verified",
            "technique_id": technique_id,
            "execution_id": run.execution_id,
            "evidence_verification": "action_specific",
            "evidence_sample_ids": sorted(set(verified_sample_ids)),
        }
    return {
        "kind": "benign_workload_run",
        "technique_id": "BENIGN",
        "test_name": "benign_admin_workload",
        "workload_id": workload_id,
        "evidence_sample_ids": sorted(set(verified_sample_ids)),
    }


def as_utc(value, field_name):
    if not isinstance(value, datetime):
        raise ExportError(f"{field_name} is missing or is not a timestamp.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ExportError(f"{field_name} must include a timezone.")
    return value.astimezone(timezone.utc)


def make_run_window(run, system, target):
    label = provenance_label(run)
    if label is None:
        raise ExportError(
            f"Run {run.id} is not a completed attack or benign workload run."
        )
    if (
        isinstance(run.id, bool)
        or not isinstance(run.id, int)
        or run.id <= 0
        or run.system_id != system.id
    ):
        raise ExportError(
            f"Run {run.id} has inconsistent run/system identifiers."
        )
    if (
        str(system.environment or "").lower() != "lab"
        or not system.hostname
    ):
        raise ExportError(
            f"Run {run.id} does not resolve to a named lab host."
        )
    started_at = as_utc(run.started_at, f"Run {run.id} start")
    completed_at = as_utc(run.completed_at, f"Run {run.id} end")
    if completed_at <= started_at:
        raise ExportError(
            f"Run {run.id} has a non-positive collection window."
        )
    return RunWindow(
        run_id=run.id,
        system_id=system.id,
        host=system.hostname,
        label=label,
        started_at=started_at,
        completed_at=completed_at,
        target=target,
        technique_id=str(run.technique_id or ""),
        technique_name=str(run.technique_name or ""),
        attack_name=str(run.attack_name or ""),
        test_name=str(run.test_name or ""),
        ground_truth_provenance=_ground_truth_provenance(run, label),
    )


def validate_non_overlapping_windows(windows, grace_seconds):
    if grace_seconds < 0:
        raise ExportError("The collection grace period cannot be negative.")
    run_ids = [window.run_id for window in windows]
    if len(run_ids) != len(set(run_ids)):
        raise ExportError("Duplicate run identifiers were selected.")
    grace = timedelta(seconds=grace_seconds)
    ordered = sorted(windows, key=lambda window: (window.host, window.started_at))
    for previous, following in zip(ordered, ordered[1:]):
        if previous.host == following.host and (
            previous.completed_at + grace
            >= following.started_at - grace
        ):
            raise ExportError(
                f"Run windows {previous.run_id} and {following.run_id} "
                f"overlap on host {previous.host} after applying the "
                f"{grace_seconds}-second grace period."
            )


def format_systemd_time(value):
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def build_journal_command(window, grace_seconds):
    grace = timedelta(seconds=grace_seconds)
    since = format_systemd_time(window.started_at - grace)
    until = format_systemd_time(window.completed_at + grace)
    return (
        "sudo -n env SYSTEMD_COLORS=0 journalctl "
        f"--since {shlex.quote(since)} "
        f"--until {shlex.quote(until)} "
        "--no-pager --output=json"
    )


def parse_journal_events(output):
    events = []
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as error:
            raise ExportError(
                f"Journal output line {line_number} is not JSON; "
                "export aborted without writing a file."
            ) from error
        if not isinstance(event, dict):
            raise ExportError(
                f"Journal output line {line_number} is not an object."
            )
        events.append(event)
    return events


def event_timestamp(event):
    value = event.get("__REALTIME_TIMESTAMP")
    if isinstance(value, bool):
        raise ExportError("A journal event has an invalid timestamp.")
    if isinstance(value, str) and value.isdecimal():
        microseconds = int(value)
    elif isinstance(value, int) and value >= 0:
        microseconds = value
    else:
        raise ExportError(
            "A journal event has no usable __REALTIME_TIMESTAMP."
        )
    try:
        return datetime.fromtimestamp(
            microseconds // 1_000_000,
            tz=timezone.utc,
        ).replace(microsecond=microseconds % 1_000_000)
    except (OverflowError, OSError, ValueError) as error:
        raise ExportError(
            "A journal event timestamp is out of range."
        ) from error


def events_in_window(events, window, grace_seconds):
    grace = timedelta(seconds=grace_seconds)
    lower = window.started_at - grace
    upper = window.completed_at + grace
    selected = []
    for event in events:
        timestamp = event_timestamp(event)
        if lower <= timestamp <= upper:
            selected.append(event)
    return selected


def build_export_record(
    window,
    event,
    *,
    hostnames=None,
    marker_catalog=None,
):
    message = event.get("MESSAGE")
    raw_event_text = message if isinstance(message, str) else ""
    pair = get_journal_source_pair(event)
    source = pair[1] if pair else None
    unit = event.get("_SYSTEMD_UNIT")
    facility = event.get("SYSLOG_FACILITY")
    scenario_markers = sorted(marker_values(window))
    host_catalog = sorted(hostnames or {window.host})
    scenario_marker_catalog = sorted(
        marker_catalog
        if marker_catalog is not None
        else scenario_markers
    )
    leakage_flags = scan_event_text(
        raw_event_text,
        window,
        host_catalog,
        marker_catalog=scenario_marker_catalog,
    )
    return {
        "window_id": window.window_id,
        "group_id": window.run_id,
        "run_id": window.run_id,
        "host": window.host,
        "event_host": event.get("_HOSTNAME"),
        "source": source,
        "journal_unit": unit if isinstance(unit, str) else "",
        "journal_facility": str(facility) if facility is not None else "",
        "event_id": event.get("__CURSOR"),
        "raw_event_text": raw_event_text,
        "label": window.label,
        "category": (
            window.technique_id
            if window.label == "attack"
            else "None"
        ),
        "technique_id": window.technique_id,
        "provenance": (
            "attack_run" if window.label == "attack"
            else "benign_workload_run"
        ),
        "ground_truth_provenance": window.ground_truth_provenance,
        "scenario_markers": scenario_markers,
        "host_catalog": host_catalog,
        "scenario_marker_catalog": scenario_marker_catalog,
        "window_started_at": format_systemd_time(window.started_at),
        "window_completed_at": format_systemd_time(window.completed_at),
        "leakage_flags": sorted(leakage_flags),
    }


def marker_values(window):
    return {
        value.casefold()
        for value in (
            window.technique_id,
            window.technique_name,
            window.attack_name,
            window.test_name,
        )
        if value and len(value) >= 3
    }


def scan_event_text(
    text,
    window,
    hostnames,
    marker_catalog=(),
):
    folded = text.casefold()
    flags = set()
    markers = marker_values(window) | {
        marker.casefold() for marker in marker_catalog
    }
    if any(marker in folded for marker in markers):
        flags.add("technique_or_scenario")
    if any(word in folded for word in COMMON_MARKER_WORDS):
        flags.add("marker_word")
    if any(marker in folded for marker in COLLECTION_PROCESS_MARKERS):
        flags.add("collection_process")
    if (
        re.search(
            r"\b(?:run|group|attack[_ -]?run|execution)[_ -]?id\s*"
            r"[:=]\s*[A-Za-z0-9-]+",
            folded,
        )
        or re.search(
            r"\b(?:run|group|attack[_ -]?run|execution)\s+"
            r"[A-Za-z0-9-]+\b",
            folded,
        )
        or RUN_UUID_PATTERN.search(text)
    ):
        flags.add("run_id")
    if any(
        hostname and re.search(
            rf"(?<![A-Za-z0-9._-]){re.escape(hostname.casefold())}"
            rf"(?![A-Za-z0-9._-])",
            folded,
        )
        for hostname in hostnames
    ):
        flags.add("hostname")
    if (
        TIMESTAMP_PATTERN.search(text)
        or SYSLOG_TIMESTAMP_PATTERN.search(text)
        or AUDIT_TIMESTAMP_PATTERN.search(text)
    ):
        flags.add("timestamp")
    for value in (window.started_at, window.completed_at):
        timestamp_forms = {
            value.isoformat().casefold(),
            format_systemd_time(value).casefold(),
        }
        if any(form in folded for form in timestamp_forms):
            flags.add("timestamp")
    return flags


def summarize_leaks(records, windows, hostnames):
    by_id = {window.run_id: window for window in windows}
    marker_catalog = set().union(
        *(marker_values(window) for window in windows)
    )
    counts = {
        label: {
            "events": 0,
            "events_with_flags": 0,
            "flag_counts": Counter(),
        }
        for label in ("attack", "benign")
    }
    for record in records:
        label = record["label"]
        entry = counts[label]
        entry["events"] += 1
        window = by_id[record["group_id"]]
        flags = scan_event_text(
            record["raw_event_text"],
            window,
            hostnames,
            marker_catalog=marker_catalog,
        )
        if flags:
            entry["events_with_flags"] += 1
        entry["flag_counts"].update(flags)

    attack_markers = counts["attack"]["events_with_flags"]
    benign_markers = counts["benign"]["events_with_flags"]
    if counts["benign"]["events"] == 0:
        marker_comparison = (
            "inconclusive: no benign event text was available for comparison"
        )
    elif attack_markers and not benign_markers:
        marker_comparison = "markers appear only in attack event text"
    elif not attack_markers and benign_markers:
        marker_comparison = "markers appear only in benign event text"
    elif attack_markers and benign_markers:
        marker_comparison = "markers appear in both labels"
    else:
        marker_comparison = "no configured markers found in either label"

    return {
        label: {
            **values,
            "flag_counts": dict(values["flag_counts"]),
        }
        for label, values in counts.items()
    }, marker_comparison


def source_check(events_by_label, host_mismatches):
    per_label = {}
    mismatches = list(host_mismatches)
    fields_by_label = {}
    event_sources_by_label = {}
    for label in ("attack", "benign"):
        events = events_by_label[label]
        missing = Counter()
        observed_fields = set()
        event_sources = Counter()
        for event in events:
            observed_fields.update(event)
            for field in REQUIRED_JOURNAL_FIELDS:
                if field not in event or event[field] in (None, ""):
                    missing[field] += 1
            pair = get_journal_source_pair(event)
            if pair is None:
                missing["supported_event_source"] += 1
            else:
                event_sources[pair[1]] += 1
        fields_by_label[label] = observed_fields
        event_sources_by_label[label] = event_sources
        per_label[label] = {
            "events": len(events),
            "missing_required_field_counts": dict(missing),
            "observed_fields": sorted(observed_fields),
        }
        if missing:
            mismatches.append(
                f"{label} events are missing one or more required journald fields"
            )

    both_labels_present = (
        per_label["attack"]["events"] > 0
        and per_label["benign"]["events"] > 0
    )
    fields_only_in_attack = (
        sorted(fields_by_label["attack"] - fields_by_label["benign"])
        if both_labels_present
        else []
    )
    fields_only_in_benign = (
        sorted(fields_by_label["benign"] - fields_by_label["attack"])
        if both_labels_present
        else []
    )
    if both_labels_present and (
        fields_only_in_attack or fields_only_in_benign
    ):
        mismatches.append(
            "attack and benign events have different observed journald fields"
        )
    source_sets_match = (
        set(event_sources_by_label["attack"])
        == set(event_sources_by_label["benign"])
        if both_labels_present
        else False
    )
    if both_labels_present and not source_sets_match:
        mismatches.append(
            "attack and benign events have different supported event sources"
        )

    empirical_status = (
        "matched"
        if (
            both_labels_present
            and not mismatches
        )
        else (
            "mismatch"
            if both_labels_present
            else "not_verifiable_without_events_from_both_labels"
        )
    )
    return {
        "collector": "Vagrant SSH invoking journalctl",
        "log_format": "journalctl --output=json; one JSON object per line",
        "same_collector_by_export_implementation": True,
        "same_log_format_by_export_implementation": True,
        "required_journal_fields": list(REQUIRED_JOURNAL_FIELDS),
        "per_label": per_label,
        "fields_only_in_attack": fields_only_in_attack,
        "fields_only_in_benign": fields_only_in_benign,
        "event_sources_by_label": {
            label: dict(counts)
            for label, counts in event_sources_by_label.items()
        },
        "event_source_sets_match": source_sets_match,
        "empirical_status": empirical_status,
        "mismatches": sorted(set(mismatches)),
    }


def summarize_activity_type(event):
    unit = event.get("_SYSTEMD_UNIT")
    message = event.get("MESSAGE")
    if (
        unit in {"ssh.service", "sshd.service"}
        and isinstance(message, str)
        and (
            "Accepted publickey for vagrant " in message
            or "session opened for user vagrant" in message
        )
    ):
        return "ssh_login"

    if (
        str(event.get("SYSLOG_FACILITY", "")) == "22"
        and isinstance(message, str)
        and "infrasecure_execve" in message
        and re.search(r"\bauid=1000\b", message)
    ):
        executable = event.get("_EXE")
        if not isinstance(executable, str) or not executable:
            match = re.search(r'\bexe="([^"]+)"', message)
            executable = match.group(1) if match else None
        if executable:
            return f"execve:{Path(executable).name}"
        return "auditd_execve:unresolved_executable"
    return None


def build_readiness(windows, records, events_by_label):
    runs_by_technique = Counter(
        window.technique_id
        for window in windows
        if window.label == "attack"
        and window.technique_id not in {"", "UNMAPPED", "BASELINE"}
    )
    benign_activity_types = {
        activity
        for event in events_by_label["benign"]
        if (activity := summarize_activity_type(event)) is not None
    }
    return {
        "techniques": len(runs_by_technique),
        "runs_per_technique": dict(sorted(runs_by_technique.items())),
        "events_per_label": dict(Counter(
            record["label"] for record in records
        )),
        "benign_activity_types": sorted(benign_activity_types),
        "benign_activity_type_count": len(benign_activity_types),
        "windows_per_class": dict(Counter(
            window.label for window in windows
        )),
    }


def build_pilot_report(
    windows,
    records,
    events_by_label,
    host_mismatches,
    hostnames,
    grace_seconds,
):
    leak_counts, marker_comparison = summarize_leaks(
        records,
        windows,
        hostnames,
    )
    window_event_counts = Counter(
        record["window_id"] for record in records
    )
    return {
        "mode": "pilot",
        "export_file_written": False,
        "grace_seconds": grace_seconds,
        "leak_check": {
            "counts_per_label": leak_counts,
            "comparison": marker_comparison,
            "markers_removed": False,
        },
        "source_field_parity": source_check(
            events_by_label,
            host_mismatches,
        ),
        "events_per_window": [
            {
                "window_id": window.window_id,
                "group_id": window.run_id,
                "label": window.label,
                "event_count": window_event_counts.get(
                    window.window_id,
                    0,
                ),
            }
            for window in windows
        ],
    }


def write_jsonl_exclusive(path, records):
    path = Path(path)
    if not path.parent.is_dir():
        raise ExportError(
            f"Output directory does not exist: {path.parent}"
        )
    try:
        with path.open("x", encoding="utf-8", newline="\n") as output:
            for record in records:
                output.write(json.dumps(
                    record,
                    ensure_ascii=False,
                    separators=(",", ":"),
                ))
                output.write("\n")
    except FileExistsError as error:
        raise ExportError(
            f"Refusing to overwrite existing export: {path}"
        ) from error
    return path


def _vagrant_environment(target):
    environment = os.environ.copy()
    if target.additional_targets is not None:
        environment["INFRASURE_ADDITIONAL_TARGETS"] = str(
            target.additional_targets
        )
    return environment


def _parse_machine_state(output, machine_name):
    for row in csv.reader(output.splitlines()):
        if len(row) >= 4 and row[1] == machine_name and row[2] == "state":
            return row[3]
    raise ExportError(
        f"Vagrant did not report a state for machine {machine_name}."
    )


def _run_vagrant(executable, target, args, timeout):
    try:
        result = subprocess.run(
            [str(executable), *args],
            cwd=str(target.lab_directory),
            env=_vagrant_environment(target),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise ExportError(
            f"Vagrant {' '.join(args[:2])} timed out."
        ) from error
    except OSError as error:
        raise ExportError(
            f"Vagrant could not be started: {type(error).__name__}."
        ) from error
    if result.returncode != 0:
        raise ExportError(
            f"Vagrant {' '.join(args[:2])} exited with "
            f"status {result.returncode}; event contents were not printed."
        )
    return result.stdout


def _verify_machine_running(executable, target, timeout):
    output = _run_vagrant(
        executable,
        target,
        ["status", target.machine_name, "--machine-readable"],
        timeout,
    )
    state = _parse_machine_state(output, target.machine_name)
    if state != "running":
        raise ExportError(
            f"Refusing to start lab machine {target.machine_name}; "
            f"current Vagrant state is {state}."
        )


def _fetch_window_events(executable, window, grace_seconds, timeout):
    command = build_journal_command(window, grace_seconds)
    output = _run_vagrant(
        executable,
        window.target,
        [
            "ssh",
            window.target.machine_name,
            "-c",
            command,
        ],
        timeout,
    )
    events = parse_journal_events(output)
    return events_in_window(events, window, grace_seconds)


def _print_summary(summary):
    print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Read completed lab-run windows from systemd journal for a "
            "no-file pilot report or provenance-labeled JSONL export. "
            "It never starts VMs or updates the database."
        )
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--output",
        type=Path,
        help="New JSONL path; existing files are never overwritten.",
    )
    mode.add_argument(
        "--pilot",
        action="store_true",
        help="Print leak, source/field parity, and per-window counts only.",
    )
    parser.add_argument(
        "--grace-seconds",
        type=int,
        default=DEFAULT_GRACE_SECONDS,
        help=(
            "Seconds added before/after each run window for host clock "
            f"skew; default {DEFAULT_GRACE_SECONDS}."
        ),
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=90,
        help="Timeout for each read-only Vagrant command.",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.grace_seconds < 0:
        raise SystemExit("--grace-seconds cannot be negative.")
    if args.timeout_seconds < 1:
        raise SystemExit("--timeout-seconds must be positive.")
    if args.output is not None and args.output.exists():
        raise SystemExit(f"Refusing to overwrite existing export: {args.output}")

    executable = (
        os.getenv("VAGRANT_EXECUTABLE")
        or shutil.which("vagrant")
        or (
            r"C:\Program Files\Vagrant\bin\vagrant.exe"
            if Path(r"C:\Program Files\Vagrant\bin\vagrant.exe").is_file()
            else None
        )
    )
    if not executable:
        raise SystemExit("Vagrant executable was not found.")

    app = create_app({
        "RECOVERY_RECONCILER_ON_STARTUP": False,
        "ATTACK_RUN_RECONCILER_ON_STARTUP": False,
    })
    try:
        with app.app_context():
            pairs = (
                db.session.query(AttackRun, System)
                .join(System, AttackRun.system_id == System.id)
                .filter(AttackRun.execution_status == "completed")
                .order_by(AttackRun.started_at, AttackRun.id)
                .all()
            )
            windows = []
            for run, system in pairs:
                label = provenance_label(run)
                if label is None:
                    continue
                if str(system.environment or "").lower() != "lab":
                    raise ExportError(
                        f"Run {run.id} is not registered as a lab target."
                    )
                target = resolve_simulation_target(system)
                windows.append(make_run_window(run, system, target))

            validate_non_overlapping_windows(
                windows,
                args.grace_seconds,
            )

            unique_targets = {
                (
                    str(window.target.lab_directory),
                    window.target.machine_name,
                ): window.target
                for window in windows
            }
            for target in unique_targets.values():
                _verify_machine_running(
                    executable,
                    target,
                    args.timeout_seconds,
                )

            events_by_label = {"attack": [], "benign": []}
            records = []
            host_mismatches = []
            all_hostnames = {window.host for window in windows}
            marker_catalog = set().union(
                *(marker_values(window) for window in windows)
            )
            for window in windows:
                events = _fetch_window_events(
                    executable,
                    window,
                    args.grace_seconds,
                    args.timeout_seconds,
                )
                events_by_label[window.label].extend(events)
                for event in events:
                    event_host = event.get("_HOSTNAME")
                    if event_host != window.host:
                        host_mismatches.append(
                            f"run {window.run_id}: expected host "
                            f"{window.host}, observed {event_host!r}"
                        )
                    records.append(build_export_record(
                        window,
                        event,
                        hostnames=all_hostnames,
                        marker_catalog=marker_catalog,
                    ))

            if args.pilot:
                _print_summary(build_pilot_report(
                    windows,
                    records,
                    events_by_label,
                    host_mismatches,
                    all_hostnames,
                    args.grace_seconds,
                ))
                return 0

            leak_counts, marker_comparison = summarize_leaks(
                records,
                windows,
                all_hostnames,
            )
            source_report = source_check(
                events_by_label,
                host_mismatches,
            )
            if host_mismatches:
                raise ExportError(
                    "Observed journal hosts do not match their run targets; "
                    "use --pilot to inspect the mismatch."
                )
            if source_report["empirical_status"] != "matched":
                raise ExportError(
                    "Attack and benign events have inconsistent journald "
                    "fields or event sources, or one label has no events; "
                    "use --pilot to inspect parity."
                )
            readiness = build_readiness(
                windows,
                records,
                events_by_label,
            )
            output_path = write_jsonl_exclusive(args.output, records)
            _print_summary({
                "output": str(output_path),
                "grace_seconds": args.grace_seconds,
                "label_counts": dict(Counter(
                    record["label"] for record in records
                )),
                "leak_check": {
                    "counts_per_label": leak_counts,
                    "comparison": marker_comparison,
                    "markers_removed": False,
                },
                "source_check": source_report,
                "readiness": readiness,
                "events_per_window": [
                    {
                        "window_id": window.window_id,
                        "group_id": window.run_id,
                        "label": window.label,
                        "event_count": sum(
                            record["window_id"] == window.window_id
                            for record in records
                        ),
                    }
                    for window in windows
                ],
            })
    except (ExportError, UnsupportedSimulationTarget) as error:
        raise SystemExit(f"Export refused: {error}") from error
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
