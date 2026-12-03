import hashlib
import ipaddress
import json
import re
import shlex
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app

from app.extensions import db
from app.models import AttackRun, LogSample
from app.services.splunk_hec_service import (
    SplunkHecError,
    SplunkHecService,
)


class AttackSimulationError(RuntimeError):
    def __init__(self, message, attack_run):
        super().__init__(message)
        self.attack_run = attack_run


class AttackSimulationService:
    """Execute the fixed, non-destructive lab telemetry scenario."""

    TARGET_IP = "192.168.56.30"
    SCENARIO = "safe_shell_telemetry"
    TECHNIQUE_ID = "T1059.004"
    TECHNIQUE_NAME = "Unix Shell"
    DESCRIPTION = (
        "Harmless logger command executed over Vagrant SSH; "
        "no credential guessing, persistence, or system configuration changes."
    )
    SSH_AUTH_SCENARIO = "single_ssh_auth_failure"
    SSH_AUTH_TECHNIQUE_ID = "UNMAPPED"
    SSH_AUTH_TECHNIQUE_NAME = (
        "Unmapped single authentication failure"
    )
    SSH_AUTH_DESCRIPTION = (
        "One no-password SSH authentication attempt for a generated "
        "nonexistent local account; no password guessing was performed."
    )

    @classmethod
    def run_safe_shell_telemetry(cls, system):
        return cls._run_scenario(
            system=system,
            scenario=cls.SCENARIO,
            technique_id=cls.TECHNIQUE_ID,
            technique_name=cls.TECHNIQUE_NAME,
            attack_name="Safe shell command telemetry",
            description=cls.DESCRIPTION,
            event_type="controlled_simulation",
            log_level="INFO",
            execute_and_collect=cls._execute_shell_and_collect,
            event_matches=cls._matches_shell_marker,
        )

    @classmethod
    def run_single_ssh_auth_failure(cls, system):
        return cls._run_scenario(
            system=system,
            scenario=cls.SSH_AUTH_SCENARIO,
            technique_id=cls.SSH_AUTH_TECHNIQUE_ID,
            technique_name=cls.SSH_AUTH_TECHNIQUE_NAME,
            attack_name="Single failed SSH authentication (no password)",
            description=cls.SSH_AUTH_DESCRIPTION,
            event_type="authentication_failure",
            log_level="WARNING",
            execute_and_collect=cls._execute_ssh_auth_failure_and_collect,
            event_matches=cls._matches_ssh_auth_failure,
        )

    @classmethod
    def _run_scenario(
        cls,
        system,
        scenario,
        technique_id,
        technique_name,
        attack_name,
        description,
        event_type,
        log_level,
        execute_and_collect,
        event_matches,
    ):
        if (
            system.environment.lower() != "lab"
            or system.ip_address != cls.TARGET_IP
        ):
            raise ValueError("Unsupported target for this simulation.")

        started_at = datetime.now(timezone.utc)
        attack_run = AttackRun(
            system_id=system.id,
            technique_id=technique_id,
            technique_name=technique_name,
            attack_name=attack_name,
            execution_status="running",
            started_at=started_at,
            description=description,
        )
        db.session.add(attack_run)
        db.session.commit()

        try:
            events, evidence_key = execute_and_collect()
            matching_events = [
                event for event in events
                if event_matches(event, evidence_key)
            ]

            if not matching_events:
                raise RuntimeError(
                    "The target journal did not contain matching "
                    "simulation evidence."
                )

            log_samples = []
            for event in matching_events:
                timestamp_value = event.get("__REALTIME_TIMESTAMP")
                if not isinstance(timestamp_value, str):
                    raise ValueError(
                        "The journal event has no valid event timestamp."
                    )

                timestamp = datetime.fromtimestamp(
                    int(timestamp_value) / 1_000_000,
                    tz=timezone.utc,
                )
                host = str(event.get("_HOSTNAME") or system.hostname or "ubuntu")
                event_identity = json.dumps(
                    {
                        "system_id": system.id,
                        "simulation_type": scenario,
                        "journal_event": event,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                parsed_data = {
                    "simulation_type": scenario,
                    "technique_id": technique_id,
                    "system_id": system.id,
                    "event_origin": "controlled_lab_simulation",
                    "journal_event": event,
                    "_splunk_event_id": hashlib.sha256(
                        event_identity.encode("utf-8")
                    ).hexdigest(),
                }
                log_samples.append(LogSample(
                    attack_run_id=attack_run.id,
                    source=f"journald:{host}"[:100],
                    event_type=event_type,
                    log_level=log_level,
                    raw_log=json.dumps(event, sort_keys=True),
                    parsed_data=parsed_data,
                    timestamp=timestamp,
                ))

            db.session.add_all(log_samples)
            attack_run.source_ip = cls._source_ip_from_event(
                matching_events[0]
            )
            attack_run.execution_status = "completed"
            attack_run.completed_at = datetime.now(timezone.utc)
            db.session.commit()
        except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as error:
            db.session.rollback()
            attack_run = db.session.get(AttackRun, attack_run.id)
            attack_run.execution_status = "failed"
            attack_run.completed_at = datetime.now(timezone.utc)
            db.session.commit()
            raise AttackSimulationError(
                "Simulation execution or evidence verification failed.",
                attack_run,
            ) from error

        splunk_delivery = cls._forward_to_splunk(
            system,
            attack_run,
            log_samples,
        )

        return {
            "attack_run": attack_run,
            "log_samples": log_samples,
            "splunk_delivery": splunk_delivery,
        }

    @classmethod
    def _execute_shell_and_collect(cls):
        executable = (
            current_app.config.get("VAGRANT_EXECUTABLE")
            or shutil.which("vagrant")
        )
        if not executable:
            raise FileNotFoundError("Vagrant executable was not found.")

        default_lab_dir = Path(__file__).resolve().parents[3] / "infrastructure"
        lab_dir = Path(
            current_app.config.get("VAGRANT_LAB_DIR", default_lab_dir)
        )
        timeout = current_app.config.get(
            "ATTACK_SIMULATION_TIMEOUT",
            20,
        )
        run_tag = f"infrasecure-{uuid.uuid4().hex}"
        marker = f"InfraSecure safe shell telemetry run_id={uuid.uuid4().hex}"
        logger_command = (
            f"logger --tag {shlex.quote(run_tag)} -- "
            f"{shlex.quote(marker)}"
        )
        cls._run_vagrant(
            executable,
            ["ssh", "default", "-c", logger_command],
            lab_dir,
            timeout,
        )

        journal_command = (
            "sudo env SYSTEMD_COLORS=0 journalctl --identifier "
            f"{shlex.quote(run_tag)} --no-pager --output=json"
        )
        events = cls._collect_journal_events(
            executable,
            lab_dir,
            timeout,
            journal_command,
            cls._matches_shell_marker,
            marker,
        )
        return events, marker

    @classmethod
    def _execute_ssh_auth_failure_and_collect(cls):
        executable = (
            current_app.config.get("VAGRANT_EXECUTABLE")
            or shutil.which("vagrant")
        )
        if not executable:
            raise FileNotFoundError("Vagrant executable was not found.")

        default_lab_dir = Path(__file__).resolve().parents[3] / "infrastructure"
        lab_dir = Path(
            current_app.config.get("VAGRANT_LAB_DIR", default_lab_dir)
        )
        timeout = current_app.config.get(
            "ATTACK_SIMULATION_TIMEOUT",
            20,
        )
        username = f"infra-{uuid.uuid4().hex[:12]}"
        ssh_arguments = [
            "ssh",
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "PreferredAuthentications=none",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "NumberOfPasswordPrompts=0",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "LogLevel=ERROR",
            f"{username}@127.0.0.1",
            "true",
        ]
        ssh_command = " ".join(
            shlex.quote(argument)
            for argument in ssh_arguments
        )
        attempt_command = "\n".join([
            "set -eu",
            "sudo systemctl is-active --quiet ssh",
            f"username={shlex.quote(username)}",
            'if getent passwd "$username" >/dev/null 2>&1; then exit 73; fi',
            f"if {ssh_command}; then exit 74; fi",
            'printf "%s\\n" "$username"',
        ])
        output = cls._run_vagrant(
            executable,
            ["ssh", "default", "-c", attempt_command],
            lab_dir,
            timeout,
        )

        if username not in output.split():
            raise RuntimeError(
                "The target did not confirm the expected SSH failure attempt."
            )

        journal_command = (
            "sudo env SYSTEMD_COLORS=0 journalctl "
            "--unit=ssh --since '5 minutes ago' "
            f"--grep {shlex.quote(username)} "
            "--no-pager --output=json"
        )
        events = cls._collect_journal_events(
            executable,
            lab_dir,
            timeout,
            journal_command,
            cls._matches_ssh_auth_failure,
            username,
        )
        return events, username

    @staticmethod
    def _parse_journal_events(output):
        events = []
        malformed_lines = 0

        for line in output.splitlines():
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                malformed_lines += 1
                continue

            if isinstance(event, dict):
                events.append(event)
            else:
                malformed_lines += 1

        if malformed_lines:
            current_app.logger.warning(
                "Skipped %s non-JSON journal output line(s).",
                malformed_lines,
            )

        return events

    @classmethod
    def _collect_journal_events(
        cls,
        executable,
        lab_dir,
        timeout,
        journal_command,
        event_matches,
        evidence_key,
    ):
        events = []

        for attempt in range(3):
            output = cls._run_vagrant(
                executable,
                ["ssh", "default", "-c", journal_command],
                lab_dir,
                timeout,
            )
            events = cls._parse_journal_events(output)

            if any(
                event_matches(event, evidence_key)
                for event in events
            ):
                return events

            if attempt < 2:
                time.sleep(0.5)

        return events

    @staticmethod
    def _matches_shell_marker(event, marker):
        return event.get("MESSAGE") == marker

    @staticmethod
    def _matches_ssh_auth_failure(event, username):
        message = event.get("MESSAGE", "")
        if not isinstance(message, str):
            return False

        return (
            f"Invalid user {username} " in message
            or f"Failed none for invalid user {username} " in message
        )

    @staticmethod
    def _source_ip_from_event(event):
        message = event.get("MESSAGE", "")
        if not isinstance(message, str):
            return None

        match = re.search(r"\bfrom ([0-9A-Fa-f:.]+)\b", message)
        if not match:
            return None

        try:
            return str(ipaddress.ip_address(match.group(1)))
        except ValueError:
            return None

    @staticmethod
    def _run_vagrant(executable, arguments, working_directory, timeout):
        result = subprocess.run(
            [str(executable), *arguments],
            cwd=str(working_directory),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True,
        )
        return result.stdout

    @classmethod
    def _forward_to_splunk(cls, system, attack_run, log_samples):
        acknowledged = 0

        for log_sample in log_samples:
            parsed_data = log_sample.parsed_data
            journal_event = parsed_data["journal_event"]
            host = str(
                journal_event.get("_HOSTNAME")
                or system.hostname
                or system.name
            )
            event = {
                "attack_run_id": attack_run.id,
                "system_id": system.id,
                "system_name": system.name,
                "simulation_type": parsed_data["simulation_type"],
                "event_origin": parsed_data["event_origin"],
                "event_type": log_sample.event_type,
                "log_level": log_sample.log_level,
                "test_only": False,
                "_infrasecure_event_id": parsed_data["_splunk_event_id"],
                "technique_id": parsed_data["technique_id"],
                "journal_event": journal_event,
            }

            try:
                result = SplunkHecService.send_event(
                    event,
                    host,
                    log_sample.timestamp,
                )
            except SplunkHecError:
                current_app.logger.exception(
                    "Splunk HEC delivery failed for attack run %s",
                    attack_run.id,
                )
                return {
                    "status": "failed",
                    "acknowledged": acknowledged,
                    "total": len(log_samples),
                }

            if result["status"] == "acknowledged":
                acknowledged += 1

        status = (
            "acknowledged"
            if acknowledged == len(log_samples)
            else "not_configured"
        )
        return {
            "status": status,
            "acknowledged": acknowledged,
            "total": len(log_samples),
        }
