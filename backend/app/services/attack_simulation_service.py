import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import AttackRun, LogSample, RecoveryLog
from app.services.attack_run_snapshot_service import AttackRunSnapshotService
from app.services.splunk_hec_service import (
    SplunkHecError,
    SplunkHecService,
)
from app.services.simulation_target_service import resolve_simulation_target


class AttackSimulationError(RuntimeError):
    def __init__(
        self,
        message,
        attack_run,
        recovery_id=None,
        recovery=None,
    ):
        super().__init__(message)
        self.attack_run = attack_run
        self.recovery_id = recovery_id
        self.recovery = recovery


TECHNIQUE_SCENARIOS = {
    "safe_shell_telemetry": {
        "technique_id": "T1059.004",
        "technique_name": "Unix Shell",
        "attack_name": "Safe shell command telemetry",
        "test_name": "test_safe_shell_telemetry",
        "description": (
            "Harmless logger command executed over Vagrant SSH; "
            "no credential guessing, persistence, or system configuration changes."
        ),
        "variables": [],
        "actions": [],
        "cleanup": [":"],
    },
    "cron_comment_file": {
        "technique_id": "T1053.003",
        "technique_name": "Cron",
        "attack_name": "Cron comment-file canary",
        "test_name": "test_cron_comment_file_cleanup",
        "description": (
            "Creates and removes a comment-only file in /etc/cron.d; "
            "it contains no executable schedule."
        ),
        "variables": [
            'artifact="/etc/cron.d/infrasecure-sim-$run_id"',
            "artifact_created=0",
        ],
        "actions": [
            'if sudo test -e "$artifact"; then exit 73; fi',
            "artifact_created=1",
            "printf '%s\\n' '# InfraSecure comment-only canary; no job is scheduled.' "
            '| sudo tee "$artifact" >/dev/null',
            'sudo chmod 0644 "$artifact"',
        ],
        "cleanup": [
            'if [ "$artifact_created" -eq 1 ]; then '
            'sudo rm -f -- "$artifact" || cleanup_status=$?; fi',
        ],
    },
    "log_removal_canary": {
        "technique_id": "T1070.002",
        "technique_name": "Clear Linux or Mac System Logs",
        "attack_name": "Disposable log canary lifecycle",
        "test_name": "test_log_canary_cleanup",
        "description": (
            "Creates and removes only a uniquely named canary under /var/log; "
            "no existing logs are read, truncated, or deleted."
        ),
        "variables": [
            'artifact_dir="/var/log/infrasecure-sim-$run_id"',
            'artifact="$artifact_dir/canary.log"',
            "artifact_created=0",
        ],
        "actions": [
            'if sudo test -e "$artifact_dir"; then exit 73; fi',
            "artifact_created=1",
            'sudo install -d -m 0700 "$artifact_dir"',
            "printf '%s\\n' 'InfraSecure disposable log canary' "
            '| sudo tee "$artifact" >/dev/null',
        ],
        "cleanup": [
            'if [ "$artifact_created" -eq 1 ]; then '
            'sudo rm -f -- "$artifact" || cleanup_status=$?; '
            'sudo rmdir -- "$artifact_dir" || cleanup_status=$?; fi',
        ],
    },
    "temporary_local_account": {
        "technique_id": "T1136.001",
        "technique_name": "Local Account",
        "attack_name": "Locked temporary system account",
        "test_name": "test_temporary_local_account_cleanup",
        "description": (
            "Creates a uniquely named locked system account without a home "
            "directory or login shell, then removes that account."
        ),
        "variables": [
            'account="infra_sim_$account_id"',
            "account_created=0",
        ],
        "actions": [
            'if getent passwd "$account" >/dev/null 2>&1; then exit 73; fi',
            "account_created=1",
            "sudo useradd --system --no-create-home --no-user-group "
            '--shell /usr/sbin/nologin "$account"',
            'sudo passwd --lock "$account" >/dev/null',
        ],
        "cleanup": [
            'if [ "$account_created" -eq 1 ] && '
            'getent passwd "$account" >/dev/null 2>&1; then '
            'sudo userdel -- "$account" || cleanup_status=$?; fi',
        ],
    },
    "account_discovery": {
        "technique_id": "T1087.001",
        "technique_name": "Local Account",
        "attack_name": "Local account discovery",
        "test_name": "test_local_account_discovery_cleanup",
        "description": (
            "Performs a read-only local account lookup; no account state changes."
        ),
        "variables": [],
        "actions": ['getent passwd root >/dev/null'],
        "cleanup": [":"],
    },
    "system_information_discovery": {
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "attack_name": "System information discovery",
        "test_name": "test_system_information_discovery_cleanup",
        "description": "Runs a read-only local uname query; no state changes.",
        "variables": [],
        "actions": ["uname --all >/dev/null"],
        "cleanup": [":"],
    },
    "network_configuration_discovery": {
        "technique_id": "T1016",
        "technique_name": "System Network Configuration Discovery",
        "attack_name": "Local network configuration discovery",
        "test_name": "test_network_configuration_discovery_cleanup",
        "description": (
            "Reads local interface addresses without sending network traffic."
        ),
        "variables": [],
        "actions": ["ip --brief address show >/dev/null"],
        "cleanup": [":"],
    },
    "process_discovery": {
        "technique_id": "T1057",
        "technique_name": "Process Discovery",
        "attack_name": "Local process discovery",
        "test_name": "test_process_discovery_cleanup",
        "description": "Reads the local process list; no state changes.",
        "variables": [],
        "actions": ["ps -eo comm= >/dev/null"],
        "cleanup": [":"],
    },
    "authorized_keys_sidecar": {
        "technique_id": "T1098.004",
        "technique_name": "SSH Authorized Keys",
        "attack_name": "Authorized-keys sidecar canary",
        "test_name": "test_authorized_keys_sidecar_cleanup",
        "description": (
            "Creates and removes a comment-only sidecar beside authorized_keys; "
            "it is not a key file and does not change SSH access."
        ),
        "variables": [
            'ssh_dir="/home/vagrant/.ssh"',
            'artifact="$ssh_dir/authorized_keys.infrasecure-$run_id"',
            "artifact_created=0",
        ],
        "actions": [
            'if ! sudo test -d "$ssh_dir"; then exit 76; fi',
            'if sudo test -e "$artifact"; then exit 73; fi',
            "artifact_created=1",
            "printf '%s\\n' '# InfraSecure canary; no SSH key is present.' "
            '| sudo tee "$artifact" >/dev/null',
            'sudo chmod 0600 "$artifact"',
        ],
        "cleanup": [
            'if [ "$artifact_created" -eq 1 ]; then '
            'sudo rm -f -- "$artifact" || cleanup_status=$?; fi',
        ],
    },
    "sudo_timestamp_lifecycle": {
        "technique_id": "T1548.003",
        "technique_name": "Sudo and Sudo Caching",
        "attack_name": "Sudo timestamp lifecycle",
        "test_name": "test_sudo_timestamp_cleanup",
        "description": (
            "Validates non-interactive sudo access and invalidates only this "
            "session's sudo timestamp during cleanup."
        ),
        "variables": [],
        "actions": ["sudo -n -v"],
        "cleanup": ["sudo -K || cleanup_status=$?"],
    },
}

ATTACK_RUN_FAILURES = (
    OSError,
    subprocess.SubprocessError,
    ValueError,
    RuntimeError,
    TypeError,
    KeyError,
    OverflowError,
    SQLAlchemyError,
)


class AttackSimulationService:
    """Execute fixed, reversible scenarios on the allowlisted lab target."""

    TARGET_IP = "192.168.56.30"
    SCENARIO = "safe_shell_telemetry"
    SUPPORTED_SCENARIOS = frozenset(TECHNIQUE_SCENARIOS)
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
        return cls.run_technique_scenario(system, cls.SCENARIO)

    @classmethod
    def run_technique_scenario(cls, system, scenario):
        if scenario not in TECHNIQUE_SCENARIOS:
            raise ValueError("Unsupported technique scenario.")

        definition = TECHNIQUE_SCENARIOS[scenario]
        return cls._run_scenario(
            system=system,
            scenario=scenario,
            technique_id=definition["technique_id"],
            technique_name=definition["technique_name"],
            attack_name=definition["attack_name"],
            test_name=definition["test_name"],
            description=definition["description"],
            event_type="controlled_simulation",
            log_level="INFO",
            execute_and_collect=lambda target: cls._execute_scenario_and_collect(
                target,
                scenario,
            ),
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
            test_name=cls.SSH_AUTH_SCENARIO,
            description=cls.SSH_AUTH_DESCRIPTION,
            event_type="authentication_failure",
            log_level="WARNING",
            execute_and_collect=(
                lambda target: cls._execute_ssh_auth_failure_and_collect(
                    target
                )
            ),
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
        test_name,
        description,
        event_type,
        log_level,
        execute_and_collect,
        event_matches,
    ):
        target = resolve_simulation_target(system)

        started_at = datetime.now(timezone.utc)
        attack_run = AttackRun(
            system_id=system.id,
            technique_id=technique_id,
            technique_name=technique_name,
            attack_name=attack_name,
            test_name=test_name,
            execution_status="running",
            started_at=started_at,
            description=description,
        )
        db.session.add(attack_run)
        db.session.commit()

        snapshot_context = None
        splunk_delivery = {
            "status": "not_attempted",
            "acknowledged": 0,
            "total": 0,
        }
        simulation_error = None
        failure_stage = "snapshot"
        try:
            snapshot_context = (
                AttackRunSnapshotService.begin_for_attack(
                    system,
                    attack_run,
                    target,
                )
            )
            failure_stage = "scenario"
            (
                events,
                evidence_key,
                scenario_started_at,
                scenario_completed_at,
            ) = execute_and_collect(target)
            if scenario_started_at is not None:
                attack_run.started_at = scenario_started_at
            if scenario_completed_at is not None:
                attack_run.completed_at = scenario_completed_at
            db.session.commit()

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
            if attack_run.completed_at is None:
                attack_run.completed_at = datetime.now(timezone.utc)
            db.session.commit()
            splunk_delivery = cls._forward_to_splunk(
                system,
                attack_run,
                log_samples,
            )
        except ATTACK_RUN_FAILURES as error:
            db.session.rollback()
            attack_run = db.session.get(AttackRun, attack_run.id)
            attack_run.execution_status = "failed"
            attack_run.failure_reason = cls._failure_reason(
                error,
                failure_stage,
            )
            if attack_run.completed_at is None:
                attack_run.completed_at = datetime.now(timezone.utc)
            db.session.commit()
            simulation_error = error

        recovery = None
        if snapshot_context is not None:
            try:
                recovery = AttackRunSnapshotService.restore_after_attack(
                    snapshot_context,
                    splunk_delivery,
                )
            except ATTACK_RUN_FAILURES as error:
                db.session.rollback()
                attack_run = db.session.get(AttackRun, attack_run.id)
                attack_run.execution_status = "failed"
                recovery_failure_reason = cls._failure_reason(
                    error,
                    "recovery",
                )
                if attack_run.failure_reason:
                    attack_run.failure_reason += (
                        f";{recovery_failure_reason}"
                    )
                else:
                    attack_run.failure_reason = recovery_failure_reason
                if attack_run.completed_at is None:
                    attack_run.completed_at = datetime.now(timezone.utc)
                db.session.commit()
                raise AttackSimulationError(
                    "Simulation evidence was recorded, but automatic VM restoration failed.",
                    attack_run,
                    recovery_id=getattr(
                        error,
                        "recovery_id",
                        snapshot_context["recovery"].id,
                    ),
                    recovery=snapshot_context["recovery"],
                ) from error

        if simulation_error is not None:
            recovery_id = (
                recovery.id
                if recovery is not None
                else getattr(simulation_error, "recovery_id", None)
            )
            raise AttackSimulationError(
                "Simulation execution or evidence verification failed: "
                f"{simulation_error}",
                attack_run,
                recovery_id=recovery_id,
                recovery=(
                    recovery
                    if recovery is not None
                    else db.session.get(RecoveryLog, recovery_id)
                    if recovery_id is not None
                    else None
                ),
            ) from simulation_error

        return {
            "attack_run": attack_run,
            "log_samples": log_samples,
            "splunk_delivery": splunk_delivery,
            "recovery": recovery,
        }

    @staticmethod
    def _failure_reason(error, stage):
        chain = []
        cause = error
        while cause is not None and cause not in chain:
            chain.append(cause)
            cause = cause.__cause__

        messages = " ".join(
            str(item).casefold()
            for item in chain
            if str(item)
        )
        if any(isinstance(item, SQLAlchemyError) for item in chain):
            return "database_error"
        if any(
            "already running" in str(item).casefold()
            or "still restoring" in str(item).casefold()
            for item in chain
        ):
            return "recovery_lock"

        if any(
            isinstance(item, subprocess.TimeoutExpired)
            for item in chain
        ) or "timed out" in messages or "timeout" in messages:
            return {
                "snapshot": "snapshot_timeout",
                "scenario": "ssh_timeout",
                "recovery": "recovery_timeout",
            }[stage]

        if stage == "snapshot":
            return "snapshot_error"
        if stage == "recovery":
            return "recovery_error"
        if "evidence" in messages or isinstance(
            error,
            (ValueError, KeyError, TypeError),
        ):
            return "evidence_error"
        if any(isinstance(item, OSError) for item in chain):
            return "ssh_error"
        return "scenario_error"

    @classmethod
    def _execute_scenario_and_collect(cls, target, scenario):
        executable = cls._vagrant_executable()
        if not executable:
            raise FileNotFoundError("Vagrant executable was not found.")

        timeout = current_app.config.get(
            "ATTACK_SIMULATION_TIMEOUT",
            20,
        )
        run_id = uuid.uuid4().hex
        run_tag = f"infrasecure-{scenario}-{run_id}"
        marker = (
            f"InfraSecure scenario={scenario} "
            f"test_name={TECHNIQUE_SCENARIOS[scenario]['test_name']} "
            f"run_id={run_id}"
        )
        remote_command = cls._build_scenario_command(
            scenario,
            run_id,
            run_tag,
            marker,
        )
        output = cls._run_vagrant(
            executable,
            ["ssh", target.machine_name, "-c", remote_command],
            target,
            timeout,
        )
        scenario_started_at, scenario_completed_at = (
            cls._parse_scenario_timestamps(output)
        )

        journal_command = (
            "sudo env SYSTEMD_COLORS=0 journalctl --identifier "
            f"{shlex.quote(run_tag)} --since '5 minutes ago' "
            "--no-pager --output=json"
        )
        events = cls._collect_journal_events(
            executable,
            target,
            timeout,
            journal_command,
            cls._matches_shell_marker,
            marker,
        )
        return (
            events,
            marker,
            scenario_started_at,
            scenario_completed_at,
        )

    @staticmethod
    def _build_scenario_command(scenario, run_id, run_tag, marker):
        definition = TECHNIQUE_SCENARIOS[scenario]
        variables = definition["variables"]
        if scenario == "temporary_local_account":
            variables = [
                f"account_id={shlex.quote(run_id[:22])}",
                *variables,
            ]
        lines = [
            "set -eu",
            f"run_id={shlex.quote(run_id)}",
            f"run_tag={shlex.quote(run_tag)}",
            f"marker={shlex.quote(marker)}",
            *variables,
            "cleanup() {",
            "  result=$?",
            "  trap - EXIT HUP INT TERM",
            "  set +e",
            "  cleanup_status=0",
            *[
                f"  {command}"
                for command in definition["cleanup"]
            ],
            '  run_completed_at=$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)',
            '  printf "INFRASECURE_RUN_END=%s\\n" "$run_completed_at"',
            '  if [ "$result" -eq 0 ]; then result="$cleanup_status"; fi',
            '  exit "$result"',
            "}",
            "trap cleanup EXIT HUP INT TERM",
            'run_started_at=$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)',
            'printf "INFRASECURE_RUN_START=%s\\n" "$run_started_at"',
            *definition["actions"],
            'logger --tag "$run_tag" -- "$marker"',
        ]
        return "\n".join(lines)

    @staticmethod
    def _parse_scenario_timestamps(output):
        timestamps = {}
        for line in output.splitlines():
            key, separator, value = line.partition("=")
            if separator and key in {
                "INFRASECURE_RUN_START",
                "INFRASECURE_RUN_END",
            }:
                timestamps[key] = value.strip()

        if set(timestamps) != {
            "INFRASECURE_RUN_START",
            "INFRASECURE_RUN_END",
        }:
            raise RuntimeError(
                "The target did not return both scenario timestamps."
            )

        try:
            started_at = datetime.strptime(
                timestamps["INFRASECURE_RUN_START"],
                "%Y-%m-%dT%H:%M:%S.%fZ",
            ).replace(tzinfo=timezone.utc)
            completed_at = datetime.strptime(
                timestamps["INFRASECURE_RUN_END"],
                "%Y-%m-%dT%H:%M:%S.%fZ",
            ).replace(tzinfo=timezone.utc)
        except ValueError as error:
            raise ValueError(
                "The target returned an invalid scenario timestamp."
            ) from error

        if completed_at < started_at:
            raise ValueError(
                "The target scenario end timestamp precedes its start."
            )
        return started_at, completed_at

    @classmethod
    def _execute_ssh_auth_failure_and_collect(cls, target):
        executable = cls._vagrant_executable()
        if not executable:
            raise FileNotFoundError("Vagrant executable was not found.")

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
            ["ssh", target.machine_name, "-c", attempt_command],
            target,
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
            target,
            timeout,
            journal_command,
            cls._matches_ssh_auth_failure,
            username,
        )
        return events, username, None, None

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
        target,
        timeout,
        journal_command,
        event_matches,
        evidence_key,
    ):
        events = []

        for attempt in range(3):
            output = cls._run_vagrant(
                executable,
                ["ssh", target.machine_name, "-c", journal_command],
                target,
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
    def _run_vagrant(executable, arguments, target, timeout):
        environment = dict(os.environ)
        if target.additional_targets is not None:
            environment["INFRASURE_ADDITIONAL_TARGETS"] = str(
                target.additional_targets
            )
        try:
            result = subprocess.run(
                [str(executable), *arguments],
                cwd=str(target.lab_directory),
                env=environment,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=True,
            )
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(
                f"Vagrant command timed out after {timeout} seconds."
            ) from error
        except subprocess.CalledProcessError as error:
            detail = (error.stderr or error.stdout or "").strip()
            message = (
                f"Vagrant command failed with exit code {error.returncode}"
            )
            if detail:
                message += f": {detail[-1000:]}"
            raise RuntimeError(message) from error
        return result.stdout

    @staticmethod
    def _vagrant_executable():
        executable = (
            current_app.config.get("VAGRANT_EXECUTABLE")
            or shutil.which("vagrant")
        )
        if not executable and Path(
            r"C:\Program Files\Vagrant\bin\vagrant.exe"
        ).is_file():
            executable = r"C:\Program Files\Vagrant\bin\vagrant.exe"
        return executable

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
