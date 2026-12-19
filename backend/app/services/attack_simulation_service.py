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
from datetime import datetime, timedelta, timezone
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


class VagrantCommandError(RuntimeError):
    def __init__(self, message, *, returncode=None, stdout="", stderr=""):
        super().__init__(message)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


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

ATTACK_RUN_TERMINAL_FAILURES = (
    Exception,
    KeyboardInterrupt,
    SystemExit,
)

SCENARIO_AUDIT_COMMANDS = {
    "account_discovery": ("getent", "passwd", "root"),
    "system_information_discovery": ("uname", "--all"),
    "network_configuration_discovery": (
        "ip",
        "--brief",
        "address",
        "show",
    ),
    "process_discovery": ("ps", "-eo", "comm="),
    "sudo_timestamp_lifecycle": ("sudo", "-n", "-v"),
}
SCENARIO_AUDIT_PATHS = {
    "cron_comment_file": "/etc/cron.d/infrasecure-sim-{execution_id}",
    "log_removal_canary": "/var/log/infrasecure-sim-{execution_id}/canary.log",
    "authorized_keys_sidecar": (
        "/home/vagrant/.ssh/authorized_keys.infrasecure-{execution_id}"
    ),
}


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
    def prepare_attack_run(cls, system, scenario):
        resolve_simulation_target(system)
        if scenario == cls.SSH_AUTH_SCENARIO:
            technique_id = cls.SSH_AUTH_TECHNIQUE_ID
            technique_name = cls.SSH_AUTH_TECHNIQUE_NAME
            attack_name = "Single failed SSH authentication (no password)"
            test_name = cls.SSH_AUTH_SCENARIO
            description = cls.SSH_AUTH_DESCRIPTION
        else:
            definition = TECHNIQUE_SCENARIOS.get(scenario)
            if definition is None:
                raise ValueError("Unsupported technique scenario.")
            technique_id = definition["technique_id"]
            technique_name = definition["technique_name"]
            attack_name = definition["attack_name"]
            test_name = definition["test_name"]
            description = definition["description"]

        attack_run = AttackRun(
            system_id=system.id,
            technique_id=technique_id,
            technique_name=technique_name,
            attack_name=attack_name,
            test_name=test_name,
            execution_status="pending",
            execution_id=uuid.uuid4().hex,
            evidence_status="pending",
            evidence_details={
                "verification_status": "pending",
                "missing_evidence_reasons": [],
                "worker_status": "queued",
            },
            description=description,
        )
        db.session.add(attack_run)
        db.session.commit()
        return attack_run

    @classmethod
    def run_prepared_attack_run(cls, system, scenario, attack_run):
        if scenario == cls.SSH_AUTH_SCENARIO:
            return cls.run_single_ssh_auth_failure(system, attack_run)
        return cls.run_technique_scenario(system, scenario, attack_run)

    @classmethod
    def run_safe_shell_telemetry(cls, system):
        return cls.run_technique_scenario(system, cls.SCENARIO)

    @classmethod
    def run_technique_scenario(cls, system, scenario, attack_run=None):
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
            execute_and_collect=lambda target, execution_id: (
                cls._execute_scenario_and_collect(
                    target,
                    scenario,
                    execution_id,
                )
            ),
            attack_run=attack_run,
        )

    @classmethod
    def run_single_ssh_auth_failure(cls, system, attack_run=None):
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
                lambda target, execution_id: (
                    cls._execute_ssh_auth_failure_and_collect(
                        target,
                        execution_id,
                    )
                )
            ),
            attack_run=attack_run,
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
        attack_run=None,
    ):
        target = resolve_simulation_target(system)

        started_at = datetime.now(timezone.utc)
        if attack_run is None:
            attack_run = AttackRun(
                system_id=system.id,
                technique_id=technique_id,
                technique_name=technique_name,
                attack_name=attack_name,
                test_name=test_name,
                execution_status="running",
                execution_id=uuid.uuid4().hex,
                evidence_status="pending",
                evidence_details={
                    "verification_status": "pending",
                    "missing_evidence_reasons": [],
                    "worker_status": "running",
                },
                started_at=started_at,
                description=description,
            )
            db.session.add(attack_run)
        else:
            attack_run.execution_status = "running"
            attack_run.execution_id = (
                attack_run.execution_id or uuid.uuid4().hex
            )
            attack_run.evidence_status = "pending"
            attack_run.started_at = started_at
            attack_run.completed_at = None
            details = dict(attack_run.evidence_details or {})
            details["worker_status"] = "running"
            attack_run.evidence_details = details
        db.session.commit()

        snapshot_context = None
        splunk_delivery = {
            "status": "not_attempted",
            "acknowledged": 0,
            "total": 0,
        }
        simulation_error = None
        failure_stage = "snapshot"
        log_samples = []
        evidence_details = {
            "execution_id": attack_run.execution_id,
            "scenario": scenario,
            "verification_status": "execution_unverified",
            "missing_evidence_reasons": ["scenario_execution_not_verified"],
        }
        collection = None
        try:
            snapshot_context = (
                AttackRunSnapshotService.begin_for_attack(
                    system,
                    attack_run,
                    target,
                )
            )
            failure_stage = "scenario_execution"
            collection = execute_and_collect(
                target,
                attack_run.execution_id,
            )
            failure_stage = "evidence_assessment"
            scenario_started_at = collection["started_at"]
            scenario_completed_at = collection["completed_at"]
            if scenario_started_at is not None:
                attack_run.started_at = scenario_started_at
            if scenario_completed_at is not None:
                attack_run.completed_at = scenario_completed_at
            evidence_details, evidence_records = cls._assess_evidence(
                scenario=scenario,
                execution_id=attack_run.execution_id,
                expected_host=target.hostname,
                started_at=scenario_started_at,
                completed_at=scenario_completed_at,
                collection=collection,
            )
            failure_stage = "evidence_persistence"
            log_samples = cls._build_evidence_log_samples(
                system=system,
                attack_run=attack_run,
                technique_id=technique_id,
                scenario=scenario,
                default_event_type=event_type,
                default_log_level=log_level,
                evidence_records=evidence_records,
            )
            db.session.add_all(log_samples)
            ssh_events = evidence_records["journal_action_events"]
            if ssh_events:
                attack_run.source_ip = cls._source_ip_from_event(
                    ssh_events[0]
                )
            attack_run.evidence_status = evidence_details[
                "verification_status"
            ]
            attack_run.evidence_details = evidence_details
            if attack_run.completed_at is None:
                attack_run.completed_at = datetime.now(timezone.utc)
            db.session.commit()
            failure_stage = "hec_delivery"
            splunk_delivery = cls._forward_to_splunk(
                system,
                attack_run,
                log_samples,
            )
            evidence_details["splunk_delivery"] = {
                **splunk_delivery,
                "provenance": "Splunk HEC acknowledgement response",
            }
            execution = evidence_details.get("execution", {})
            if execution.get("status") != "verified":
                simulation_error = RuntimeError(
                    "The scenario action or its cleanup did not complete successfully."
                )
                attack_run.failure_reason = execution.get(
                    "failure_reason",
                    "scenario_execution_error",
                )
            failure_stage = "delivery_persistence"
            attack_run.evidence_details = evidence_details
            db.session.commit()
        except ATTACK_RUN_TERMINAL_FAILURES as error:
            db.session.rollback()
            attack_run = db.session.get(AttackRun, attack_run.id)
            failure_reason = cls._failure_reason(error, failure_stage)
            if failure_stage in {
                "evidence_persistence",
                "hec_delivery",
                "delivery_persistence",
            }:
                if isinstance(error, (KeyboardInterrupt, SystemExit)):
                    missing_reason = "worker_interrupted"
                elif failure_stage == "hec_delivery":
                    missing_reason = "hec_delivery_failed"
                else:
                    missing_reason = "evidence_persistence_failed"
                evidence_details.setdefault(
                    "missing_evidence_reasons",
                    [],
                )
                if missing_reason not in evidence_details[
                    "missing_evidence_reasons"
                ]:
                    evidence_details["missing_evidence_reasons"].append(
                        missing_reason
                    )
                if failure_stage == "hec_delivery":
                    evidence_details["splunk_delivery"] = {
                        **splunk_delivery,
                        "status": "failed",
                        "failure_reason": missing_reason,
                    }
                attack_run.evidence_status = evidence_details.get(
                    "verification_status",
                    "execution_unverified",
                )
            elif failure_stage == "evidence_assessment" and collection:
                missing_reason = "evidence_assessment_failed"
                evidence_details["verification_status"] = "missing"
                evidence_details["execution"] = {
                    **collection["execution"],
                    "started_at": collection["started_at"].isoformat(),
                    "completed_at": collection["completed_at"].isoformat(),
                    "scenario_pid": collection.get("scenario_pid"),
                }
                evidence_details["missing_evidence_reasons"] = [
                    missing_reason,
                ]
                attack_run.evidence_status = "missing"
            else:
                missing_reason = (
                    "worker_interrupted"
                    if isinstance(error, (KeyboardInterrupt, SystemExit))
                    else "scenario_execution_not_verified"
                )
                evidence_details["verification_status"] = (
                    "execution_unverified"
                )
                evidence_details["execution"] = {
                    "status": "not_verified",
                    "provenance": (
                        "Target command did not return verified execution"
                    ),
                }
                evidence_details["missing_evidence_reasons"] = [
                    missing_reason,
                ]
                attack_run.evidence_status = "execution_unverified"
            evidence_details["failure"] = {
                "stage": failure_stage,
                "reason": missing_reason,
                "error_type": type(error).__name__,
            }
            evidence_details["worker_status"] = (
                "interrupted"
                if isinstance(error, (KeyboardInterrupt, SystemExit))
                else "failed"
            )
            attack_run.evidence_details = evidence_details
            attack_run.failure_reason = failure_reason
            if attack_run.completed_at is None:
                attack_run.completed_at = datetime.now(timezone.utc)
            simulation_error = error

        recovery = None
        # If snapshot preparation began (a snapshot was taken or attempted)
        # but we never reached scenario execution, the VM may be left in a
        # bad state with an orphaned snapshot. Always attempt restoration so
        # the target is returned to its original power state.
        if snapshot_context is not None and simulation_error is not None:
            try:
                delivery_for_restoration = {
                    **splunk_delivery,
                    "evidence_verified": (
                        evidence_details.get("verification_status")
                        == "verified"
                    ),
                }
                recovery = AttackRunSnapshotService.restore_after_attack(
                    snapshot_context,
                    delivery_for_restoration,
                )
                evidence_details["restoration"] = {
                    "status": recovery.recovery_status,
                    "post_restore_verified": (
                        (recovery.recovery_details or {}).get(
                            "post_restore_verified",
                            False,
                        )
                    ),
                    "recovery_id": recovery.id,
                }
                attack_run.evidence_details = evidence_details
                db.session.commit()
            except ATTACK_RUN_TERMINAL_FAILURES as restore_error:
                db.session.rollback()
                attack_run = db.session.get(AttackRun, attack_run.id)
                evidence_details["restoration"] = {
                    "status": "failed",
                    "post_restore_verified": False,
                    "recovery_id": getattr(
                        restore_error,
                        "recovery_id",
                        snapshot_context["recovery"].id,
                    ),
                    "missing_evidence_reason": "snapshot_restoration_failed",
                }
                evidence_details["worker_status"] = "failed"
                attack_run.evidence_details = evidence_details
                attack_run.execution_status = "failed"
                recovery_failure_reason = cls._failure_reason(
                    restore_error,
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
                        restore_error,
                        "recovery_id",
                        snapshot_context["recovery"].id,
                    ),
                    recovery=snapshot_context["recovery"],
                ) from restore_error

        if snapshot_context is not None and simulation_error is None:
            try:
                delivery_for_restoration = {
                    **splunk_delivery,
                    "evidence_verified": (
                        evidence_details.get("verification_status")
                        == "verified"
                    ),
                }
                recovery = AttackRunSnapshotService.restore_after_attack(
                    snapshot_context,
                    delivery_for_restoration,
                )
                evidence_details["restoration"] = {
                    "status": recovery.recovery_status,
                    "post_restore_verified": (
                        (recovery.recovery_details or {}).get(
                            "post_restore_verified",
                            False,
                        )
                    ),
                    "recovery_id": recovery.id,
                }
                attack_run.evidence_details = evidence_details
                db.session.commit()
            except ATTACK_RUN_TERMINAL_FAILURES as error:
                db.session.rollback()
                attack_run = db.session.get(AttackRun, attack_run.id)
                evidence_details["restoration"] = {
                    "status": "failed",
                    "post_restore_verified": False,
                    "recovery_id": getattr(
                        error,
                        "recovery_id",
                        snapshot_context["recovery"].id,
                    ),
                    "missing_evidence_reason": "snapshot_restoration_failed",
                }
                evidence_details["worker_status"] = "failed"
                attack_run.evidence_details = evidence_details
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
            attack_run.execution_status = "failed"
            if attack_run.completed_at is None:
                attack_run.completed_at = datetime.now(timezone.utc)
            db.session.commit()
            if isinstance(simulation_error, (KeyboardInterrupt, SystemExit)):
                raise simulation_error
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

        attack_run.execution_status = "completed"
        evidence_details = dict(attack_run.evidence_details or {})
        evidence_details["worker_status"] = "completed"
        attack_run.evidence_details = evidence_details
        if attack_run.completed_at is None:
            attack_run.completed_at = datetime.now(timezone.utc)
        db.session.commit()

        return {
            "attack_run": attack_run,
            "log_samples": log_samples,
            "splunk_delivery": splunk_delivery,
            "evidence_details": attack_run.evidence_details,
            "recovery": recovery,
        }

    @staticmethod
    def _failure_reason(error, stage):
        chain = []
        cause = error
        while cause is not None and cause not in chain:
            chain.append(cause)
            cause = cause.__cause__

        if any(isinstance(item, (KeyboardInterrupt, SystemExit)) for item in chain):
            return "worker_interrupted"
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
            "recovery is unverified" in str(item).casefold()
            for item in chain
        ):
            return "recovery_unverified"

        if any(
            isinstance(item, subprocess.TimeoutExpired)
            for item in chain
        ) or "timed out" in messages or "timeout" in messages:
            return {
                "snapshot": "snapshot_timeout",
                "scenario": "ssh_timeout",
                "scenario_execution": "ssh_timeout",
                "evidence_assessment": "evidence_timeout",
                "hec_delivery": "hec_delivery_timeout",
                "recovery": "recovery_timeout",
            }.get(stage, "operation_timeout")

        if stage == "snapshot":
            return "snapshot_error"
        if stage == "recovery":
            return "recovery_error"
        if isinstance(error, VagrantCommandError):
            return "scenario_command_error"
        if stage == "hec_delivery":
            return "hec_delivery_error"
        if stage == "evidence_assessment":
            return "evidence_error"
        if stage in {"evidence_persistence", "delivery_persistence"}:
            return "database_error"
        if "evidence" in messages or isinstance(
            error,
            (ValueError, KeyError, TypeError),
        ):
            return "evidence_error"
        if any(isinstance(item, OSError) for item in chain):
            return "ssh_error"
        return "scenario_error"

    @staticmethod
    def _event_timestamp(event):
        value = event.get("__REALTIME_TIMESTAMP")
        if not isinstance(value, str) or not value.isdigit():
            return None
        try:
            seconds, microseconds = divmod(int(value), 1_000_000)
            return datetime.fromtimestamp(
                seconds,
                tz=timezone.utc,
            ) + timedelta(microseconds=microseconds)
        except (OverflowError, OSError, ValueError):
            return None

    @staticmethod
    def _deduplicate_events(events):
        unique = []
        seen = set()
        for event in events:
            cursor = event.get("__CURSOR")
            identity = (
                f"cursor:{cursor}"
                if isinstance(cursor, str) and cursor
                else json.dumps(event, sort_keys=True, default=str)
            )
            if identity not in seen:
                seen.add(identity)
                unique.append(event)
        return unique

    @staticmethod
    def _audit_event_id(event):
        stored_id = event.get("audit_event_id")
        if isinstance(stored_id, (str, int)) and str(stored_id):
            return str(stored_id)
        message = event.get("MESSAGE", "")
        match = re.search(
            r"\bmsg=audit\([0-9.]+:(\d+)\)",
            message if isinstance(message, str) else "",
        )
        return match.group(1) if match else None

    @staticmethod
    def _audit_event_type(event):
        stored_type = event.get("audit_type")
        if isinstance(stored_type, str) and stored_type:
            return stored_type
        message = event.get("MESSAGE", "")
        match = re.search(
            r"\btype=([A-Z_]+)\b",
            message if isinstance(message, str) else "",
        )
        return match.group(1) if match else None

    @staticmethod
    def _audit_process_metadata(events):
        process = {}
        for event in events:
            for source, target in (
                ("_PID", "pid"),
                ("pid", "pid"),
                ("ppid", "ppid"),
                ("_COMM", "comm"),
                ("comm", "comm"),
                ("_EXE", "exe"),
                ("exe", "exe"),
            ):
                value = event.get(source)
                if value is not None:
                    process[target] = str(value)
            message = event.get("MESSAGE", "")
            if isinstance(message, str):
                for name in ("pid", "ppid", "comm", "exe"):
                    match = re.search(
                        rf'\b{name}=(?:"([^"]*)"|(\S+))',
                        message,
                    )
                    if match:
                        process[name] = match.group(1) or match.group(2)
        return process

    @classmethod
    def _group_audit_events(cls, events):
        groups = {}
        for event in events:
            audit_event_id = cls._audit_event_id(event)
            fallback = json.dumps(event, sort_keys=True, default=str)
            key = (
                f"audit:{audit_event_id}"
                if audit_event_id is not None
                else f"record:{fallback}"
            )
            group = groups.setdefault(
                key,
                {
                    "audit_event_id": audit_event_id,
                    "events": [],
                    "messages": [],
                },
            )
            if event not in group["events"]:
                group["events"].append(event)
                message = event.get("MESSAGE")
                if isinstance(message, str):
                    group["messages"].append(message)
        for group in groups.values():
            group["process_metadata"] = cls._audit_process_metadata(
                group["events"]
            )
        return list(groups.values())

    @staticmethod
    def _audit_execve_matches(messages, arguments):
        for message in messages:
            if "type=EXECVE" not in message:
                continue
            if all(
                re.search(
                    rf'\ba{index}=(?:"{re.escape(argument)}"|'
                    rf'{re.escape(argument)})(?:\s|$)',
                    message,
                )
                for index, argument in enumerate(arguments)
            ):
                return True
        return False

    @classmethod
    def _audit_group_matches(
        cls,
        scenario,
        execution_id,
        group,
        scenario_pid=None,
    ):
        messages = group["messages"]
        if scenario in SCENARIO_AUDIT_PATHS:
            expected_path = SCENARIO_AUDIT_PATHS[scenario].format(
                execution_id=execution_id,
            )
            return any(
                "type=PATH" in message and expected_path in message
                for message in messages
            )
        if scenario == "temporary_local_account":
            account_name = f"infra_sim_{execution_id[:22]}"
            return cls._audit_execve_matches(
                messages,
                ("useradd", "--system", "--no-create-home"),
            ) and any(
                account_name in message
                for message in messages
            )
        arguments = SCENARIO_AUDIT_COMMANDS.get(scenario)
        process_metadata = group["process_metadata"]
        return bool(
            arguments
            and scenario_pid is not None
            and process_metadata.get("ppid") == str(scenario_pid)
            and cls._audit_execve_matches(messages, arguments)
        )

    @classmethod
    def _assess_evidence(
        cls,
        *,
        scenario,
        execution_id,
        expected_host,
        started_at,
        completed_at,
        collection,
    ):
        collection_errors = collection.get("collection_errors", [])
        journal_events = cls._deduplicate_events(
            collection.get("journal_events", [])
        )
        audit_events = cls._deduplicate_events(
            collection.get("audit_events", [])
        )
        rejected = {
            "host_mismatch": 0,
            "timestamp_outside_window": 0,
            "timestamp_invalid": 0,
        }

        def in_window_for_host(event):
            hostname = event.get("_HOSTNAME")
            if hostname != expected_host:
                rejected["host_mismatch"] += 1
                return False
            event_time = cls._event_timestamp(event)
            if event_time is None:
                rejected["timestamp_invalid"] += 1
                return False
            if event_time < started_at or event_time > completed_at:
                rejected["timestamp_outside_window"] += 1
                return False
            return True

        journal_candidates = [
            event for event in journal_events
            if in_window_for_host(event)
        ]
        evidence_key = collection.get("evidence_key")
        if scenario == cls.SSH_AUTH_SCENARIO:
            journal_action_events = [
                event for event in journal_candidates
                if cls._matches_ssh_auth_failure(event, evidence_key)
            ]
            journal_marker_events = []
        else:
            journal_action_events = []
            journal_marker_events = [
                event for event in journal_candidates
                if cls._matches_shell_marker(event, evidence_key)
            ]

        audit_candidates = [
            event for event in audit_events
            if str(event.get("SYSLOG_FACILITY", "")) == "22"
            and in_window_for_host(event)
        ]
        audit_groups = cls._group_audit_events(audit_candidates)
        matched_audit_groups = [
            group for group in audit_groups
            if cls._audit_group_matches(
                scenario,
                execution_id,
                group,
                collection.get("scenario_pid"),
            )
        ]
        for group in matched_audit_groups:
            if any(execution_id in message for message in group["messages"]):
                group["correlation_basis"] = (
                    "execution_id_host_timestamp_audit_event_id"
                )
            elif scenario in SCENARIO_AUDIT_COMMANDS:
                group["correlation_basis"] = (
                    "execution_pid_host_timestamp_process_metadata"
                )
            elif group["audit_event_id"] is not None:
                group["correlation_basis"] = (
                    "host_timestamp_audit_event_id_process_metadata"
                )
            else:
                group["correlation_basis"] = (
                    "host_timestamp_process_metadata"
                )
        audit_required = (
            scenario in SCENARIO_AUDIT_COMMANDS
            or scenario in SCENARIO_AUDIT_PATHS
            or scenario == "temporary_local_account"
        )

        if scenario == cls.SSH_AUTH_SCENARIO:
            if journal_action_events:
                verification_status = "verified"
            elif journal_candidates:
                verification_status = "partial"
            else:
                verification_status = "missing"
        elif matched_audit_groups:
            verification_status = "verified"
        elif audit_groups:
            verification_status = "partial"
        elif journal_marker_events:
            verification_status = "marker_only"
        else:
            verification_status = "missing"

        missing_reasons = []
        if scenario == cls.SSH_AUTH_SCENARIO and not journal_action_events:
            missing_reasons.append("ssh_authentication_journal_evidence_missing")
        elif audit_required and not matched_audit_groups:
            if any(
                error.get("source") == "auditd"
                for error in collection_errors
            ):
                missing_reasons.append("auditd_collection_failed")
            elif audit_groups:
                missing_reasons.append(
                    "scenario_specific_audit_signature_not_matched"
                )
            else:
                missing_reasons.append(
                    "scenario_specific_audit_evidence_missing"
                )
        elif not audit_required and scenario != cls.SSH_AUTH_SCENARIO:
            if journal_marker_events:
                missing_reasons.append(
                    "generic_marker_is_not_independent_action_evidence"
                )
            else:
                missing_reasons.append("journal_marker_evidence_missing")

        if not journal_marker_events and scenario != cls.SSH_AUTH_SCENARIO:
            if audit_required and matched_audit_groups:
                missing_reasons.append("generic_journal_marker_missing")
        for error in collection_errors:
            if error["reason"] not in missing_reasons:
                missing_reasons.append(error["reason"])
        rejected_events = sum(rejected.values())
        if rejected_events:
            missing_reasons.append("unrelated_host_or_out_of_window_events_rejected")
        if rejected["timestamp_invalid"]:
            missing_reasons.append("event_timestamp_missing_or_invalid")
        if rejected["timestamp_outside_window"]:
            missing_reasons.append("event_timestamp_outside_execution_window")

        journal_status = (
            "action_verified"
            if journal_action_events
            else "marker_collected"
            if journal_marker_events
            else "missing"
        )
        if not audit_required:
            audit_status = "not_required"
        elif matched_audit_groups:
            audit_status = "action_verified"
        elif audit_groups:
            audit_status = "partial"
        elif any(error.get("source") == "auditd" for error in collection_errors):
            audit_status = "collection_failed"
        else:
            audit_status = "missing"

        journal_references = [
            cls._event_reference(event)
            for event in journal_action_events + journal_marker_events
        ]
        audit_references = [
            group["audit_event_id"]
            for group in matched_audit_groups
            if group["audit_event_id"] is not None
        ]
        details = {
            "execution_id": execution_id,
            "scenario": scenario,
            "verification_status": verification_status,
            "execution": {
                **collection["execution"],
                "started_at": started_at.isoformat(),
                "completed_at": completed_at.isoformat(),
                "scenario_pid": collection.get("scenario_pid"),
            },
            "journal_evidence": {
                "status": journal_status,
                "provenance": (
                    "Target journald queried by unique simulation identifier "
                    "and constrained to the execution time window"
                ),
                "event_count": (
                    len(journal_action_events) + len(journal_marker_events)
                ),
                "event_references": journal_references,
            },
            "auditd_evidence": {
                "status": audit_status,
                "provenance": (
                    "Facility-22 audit journal records constrained by target "
                    "host and inclusive execution timestamps"
                ),
                "candidate_event_count": len(audit_candidates),
                "matched_event_groups": len(matched_audit_groups),
                "audit_event_ids": audit_references,
                "process_metadata": [
                    group["process_metadata"]
                    for group in matched_audit_groups
                ],
                "correlation_basis": [
                    group["correlation_basis"]
                    for group in matched_audit_groups
                ],
            },
            "rejected_events": rejected,
            "collection_errors": collection_errors,
            "missing_evidence_reasons": missing_reasons,
            "splunk_delivery": {
                "status": "not_attempted",
                "acknowledged": 0,
                "total": 0,
                "provenance": "Splunk HEC acknowledgement is tracked separately",
            },
        }
        records = {
            "journal_action_events": journal_action_events,
            "journal_marker_events": journal_marker_events,
            "audit_action_groups": matched_audit_groups,
        }
        return details, records

    @staticmethod
    def _event_reference(event):
        cursor = event.get("__CURSOR")
        if isinstance(cursor, str) and cursor:
            return cursor
        message = event.get("MESSAGE")
        return hashlib.sha256(
            str(message or json.dumps(event, sort_keys=True)).encode("utf-8")
        ).hexdigest()

    @classmethod
    def _build_evidence_log_samples(
        cls,
        *,
        system,
        attack_run,
        technique_id,
        scenario,
        default_event_type,
        default_log_level,
        evidence_records,
    ):
        records = [
            (event, "journal", "action_specific")
            for event in evidence_records["journal_action_events"]
        ]
        records.extend(
            (event, "journal", "generic_marker", "execution_id_host_timestamp")
            for event in evidence_records["journal_marker_events"]
        )
        for group in evidence_records["audit_action_groups"]:
            records.extend(
                (
                    event,
                    "auditd",
                    "action_specific",
                    group["correlation_basis"],
                )
                for event in group["events"]
            )

        samples = []
        seen = set()
        for record in records:
            event, evidence_source, verification = record[:3]
            correlation_basis = (
                record[3]
                if len(record) > 3
                else "execution_id_host_timestamp_event_reference"
            )
            reference = cls._event_reference(event)
            unique_key = (evidence_source, reference)
            if unique_key in seen:
                continue
            seen.add(unique_key)
            timestamp = cls._event_timestamp(event)
            if timestamp is None:
                continue
            host = str(
                event.get("_HOSTNAME")
                or system.hostname
                or system.name
            )
            audit_metadata = {
                "audit_event_id": cls._audit_event_id(event),
                "audit_type": cls._audit_event_type(event),
                "process_metadata": cls._audit_process_metadata([event]),
                "correlation_basis": correlation_basis,
            }
            parsed_data = {
                "simulation_type": scenario,
                "technique_id": technique_id,
                "system_id": system.id,
                "execution_id": attack_run.execution_id,
                "event_origin": (
                    "controlled_lab_auditd"
                    if evidence_source == "auditd"
                    else "controlled_lab_simulation"
                ),
                "evidence_source": evidence_source,
                "evidence_verification": verification,
                "journal_event": event,
                **(
                    {"audit_metadata": audit_metadata}
                    if evidence_source == "auditd"
                    else {}
                ),
            }
            event_identity = json.dumps(
                {
                    "execution_id": attack_run.execution_id,
                    "evidence_source": evidence_source,
                    "event": event,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            parsed_data["_splunk_event_id"] = hashlib.sha256(
                event_identity.encode("utf-8")
            ).hexdigest()
            samples.append(LogSample(
                attack_run_id=attack_run.id,
                source=f"journald:{host}"[:100],
                event_type=(
                    f"{default_event_type}_{evidence_source}"[:100]
                ),
                log_level=default_log_level,
                raw_log=json.dumps(event, sort_keys=True),
                parsed_data=parsed_data,
                timestamp=timestamp,
            ))
        return samples

    @classmethod
    def _execute_scenario_and_collect(
        cls,
        target,
        scenario,
        execution_id,
    ):
        executable = cls._vagrant_executable()
        if not executable:
            raise FileNotFoundError("Vagrant executable was not found.")

        timeout = current_app.config.get(
            "ATTACK_SIMULATION_TIMEOUT",
            20,
        )
        run_tag = f"infrasecure-{scenario}-{execution_id}"
        marker = (
            f"InfraSecure execution_id={execution_id} scenario={scenario} "
            f"test_name={TECHNIQUE_SCENARIOS[scenario]['test_name']}"
        )
        remote_command = cls._build_scenario_command(
            scenario,
            execution_id,
            run_tag,
            marker,
        )
        command_error = None
        try:
            output = cls._run_vagrant(
                executable,
                ["ssh", target.machine_name, "-c", remote_command],
                target,
                timeout,
            )
        except VagrantCommandError as error:
            command_error = error
            output = error.stdout
        scenario_started_at, scenario_completed_at = (
            cls._parse_scenario_timestamps(output)
        )
        scenario_pid, action_exit_code, cleanup_exit_code = (
            cls._parse_scenario_execution_status(output)
        )
        execution_status = (
            "verified"
            if command_error is None
            and action_exit_code == 0
            and cleanup_exit_code == 0
            else "failed"
        )
        if cleanup_exit_code:
            execution_failure_reason = "scenario_cleanup_failed"
        elif action_exit_code:
            execution_failure_reason = "scenario_action_failed"
        elif command_error is not None:
            execution_failure_reason = "scenario_command_failed"
        else:
            execution_failure_reason = None

        journal_events = []
        audit_events = []
        collection_errors = []
        journal_command = cls._journal_marker_command(
            execution_id,
            scenario_started_at,
            scenario_completed_at,
        )
        try:
            journal_events = cls._collect_journal_events(
                executable,
                target,
                timeout,
                journal_command,
                cls._matches_shell_marker,
                marker,
            )
        except (KeyboardInterrupt, SystemExit):
            raise
        except ATTACK_RUN_FAILURES as error:
            collection_errors.append({
                "source": "journal",
                "reason": "journal_collection_failed",
                "error_type": type(error).__name__,
            })

        if (
            scenario in SCENARIO_AUDIT_COMMANDS
            or scenario in SCENARIO_AUDIT_PATHS
            or scenario == "temporary_local_account"
        ):
            audit_command = cls._audit_journal_command(
                scenario_started_at,
                scenario_completed_at,
            )
            try:
                audit_events = cls._collect_journal_events(
                    executable,
                    target,
                    timeout,
                    audit_command,
                    lambda event, key: True,
                    None,
                )
            except (KeyboardInterrupt, SystemExit):
                raise
            except ATTACK_RUN_FAILURES as error:
                collection_errors.append({
                    "source": "auditd",
                    "reason": "auditd_collection_failed",
                    "error_type": type(error).__name__,
                })

        return (
            {
                "execution": {
                    "status": execution_status,
                    "provenance": (
                        "Target-reported action and cleanup exit statuses "
                        "with UTC timestamps and a per-run process ID"
                    ),
                    "action_exit_code": action_exit_code,
                    "cleanup_exit_code": cleanup_exit_code,
                    "failure_reason": execution_failure_reason,
                    "command_exit_code": (
                        command_error.returncode
                        if command_error is not None
                        else None
                    ),
                    "command_error_type": (
                        type(command_error).__name__
                        if command_error is not None
                        else None
                    ),
                },
                "scenario_pid": scenario_pid,
                "started_at": scenario_started_at,
                "completed_at": scenario_completed_at,
                "evidence_key": marker,
                "journal_events": journal_events,
                "audit_events": audit_events,
                "collection_errors": collection_errors,
            }
        )

    @staticmethod
    def _journal_marker_command(execution_id, started_at, completed_at):
        message_pattern = f"InfraSecure execution_id={execution_id}"
        return (
            "sudo env SYSTEMD_COLORS=0 journalctl --grep "
            f"{shlex.quote(message_pattern)} "
            f"--since {shlex.quote(started_at.isoformat())} "
            f"--until {shlex.quote(completed_at.isoformat())} "
            "--no-pager --output=json"
        )

    @staticmethod
    def _audit_journal_command(started_at, completed_at):
        return (
            "sudo env SYSTEMD_COLORS=0 journalctl SYSLOG_FACILITY=22 "
            f"--since {shlex.quote(started_at.isoformat())} "
            f"--until {shlex.quote(completed_at.isoformat())} "
            "--no-pager --output=json"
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
            "  action_status=$result",
            "  trap - EXIT HUP INT TERM",
            "  set +e",
            "  cleanup_status=0",
            *[
                f"  {command}"
                for command in definition["cleanup"]
            ],
            '  run_completed_at=$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)',
            '  printf "INFRASECURE_RUN_END=%s\\n" "$run_completed_at"',
            '  printf "INFRASECURE_ACTION_EXIT=%s\\n" "$action_status"',
            '  printf "INFRASECURE_CLEANUP_EXIT=%s\\n" "$cleanup_status"',
            '  if [ "$result" -eq 0 ]; then result="$cleanup_status"; fi',
            '  exit "$result"',
            "}",
            "trap cleanup EXIT HUP INT TERM",
            'run_started_at=$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)',
            'printf "INFRASECURE_RUN_START=%s\\n" "$run_started_at"',
            'printf "INFRASECURE_RUN_PID=%s\\n" "$$"',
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

    @staticmethod
    def _parse_scenario_execution_status(output):
        fields = {}
        for line in output.splitlines():
            key, separator, value = line.partition("=")
            if separator and key in {
                "INFRASECURE_RUN_PID",
                "INFRASECURE_ACTION_EXIT",
                "INFRASECURE_CLEANUP_EXIT",
            }:
                fields[key] = value.strip()

        try:
            scenario_pid = int(fields["INFRASECURE_RUN_PID"])
            action_exit_code = int(fields["INFRASECURE_ACTION_EXIT"])
            cleanup_exit_code = int(fields["INFRASECURE_CLEANUP_EXIT"])
        except (KeyError, ValueError) as error:
            raise RuntimeError(
                "The target did not return valid process and cleanup status markers."
            ) from error

        if scenario_pid <= 0 or action_exit_code < 0 or cleanup_exit_code < 0:
            raise ValueError(
                "The target returned an invalid scenario process or exit status."
            )
        return scenario_pid, action_exit_code, cleanup_exit_code

    @classmethod
    def _execute_ssh_auth_failure_and_collect(cls, target, execution_id):
        executable = cls._vagrant_executable()
        if not executable:
            raise FileNotFoundError("Vagrant executable was not found.")

        timeout = current_app.config.get(
            "ATTACK_SIMULATION_TIMEOUT",
            20,
        )
        username = f"infra-{execution_id[:12]}"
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
            'run_started_at=$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)',
            'printf "INFRASECURE_RUN_START=%s\\n" "$run_started_at"',
            'if getent passwd "$username" >/dev/null 2>&1; then exit 73; fi',
            f"if {ssh_command}; then exit 74; fi",
            'printf "%s\\n" "$username"',
            'run_completed_at=$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)',
            'printf "INFRASECURE_RUN_END=%s\\n" "$run_completed_at"',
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
        scenario_started_at, scenario_completed_at = (
            cls._parse_scenario_timestamps(output)
        )

        journal_command = (
            "sudo env SYSTEMD_COLORS=0 journalctl "
            "--unit=ssh "
            f"--since {shlex.quote(scenario_started_at.isoformat())} "
            f"--until {shlex.quote(scenario_completed_at.isoformat())} "
            f"--grep {shlex.quote(username)} "
            "--no-pager --output=json"
        )
        collection_errors = []
        try:
            journal_events = cls._collect_journal_events(
                executable,
                target,
                timeout,
                journal_command,
                cls._matches_ssh_auth_failure,
                username,
            )
        except (KeyboardInterrupt, SystemExit):
            raise
        except ATTACK_RUN_FAILURES as error:
            journal_events = []
            collection_errors.append({
                "source": "journal",
                "reason": "journal_collection_failed",
                "error_type": type(error).__name__,
            })
        return {
            "execution": {
                "status": "verified",
                "provenance": (
                    "Target wrapper confirmed the no-password SSH attempt "
                    "and returned start/end timestamps"
                ),
            },
            "started_at": scenario_started_at,
            "completed_at": scenario_completed_at,
            "evidence_key": username,
            "journal_events": journal_events,
            "audit_events": [],
            "collection_errors": collection_errors,
        }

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
        message = event.get("MESSAGE")
        return (
            isinstance(message, str)
            and message.rstrip() == marker.rstrip()
        )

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
            raise VagrantCommandError(
                message,
                returncode=error.returncode,
                stdout=error.stdout or error.output or "",
                stderr=error.stderr or "",
            ) from error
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
        if not log_samples:
            return {
                "status": "not_attempted",
                "acknowledged": 0,
                "attempted": 0,
                "failed": 0,
                "total": 0,
                "failures": [],
            }

        acknowledged = 0
        attempted = 0
        not_configured = 0
        failures = []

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
                "execution_id": attack_run.execution_id,
                "evidence_status": attack_run.evidence_status,
                "evidence_source": parsed_data["evidence_source"],
                "evidence_verification": parsed_data[
                    "evidence_verification"
                ],
                "event_type": log_sample.event_type,
                "log_level": log_sample.log_level,
                "test_only": False,
                "_infrasecure_event_id": parsed_data["_splunk_event_id"],
                "technique_id": parsed_data["technique_id"],
                "audit_metadata": parsed_data.get("audit_metadata"),
                "journal_event": journal_event,
            }

            attempted += 1
            try:
                result = SplunkHecService.send_event(
                    event,
                    host,
                    log_sample.timestamp,
                )
            except SplunkHecError as error:
                current_app.logger.exception(
                    "Splunk HEC delivery failed for attack run %s",
                    attack_run.id,
                )
                failures.append({
                    "event_id": parsed_data["_splunk_event_id"],
                    "error_type": type(error).__name__,
                    "reason": str(error),
                })
                continue

            if result["status"] == "acknowledged":
                acknowledged += 1
            elif result["status"] == "not_configured":
                not_configured += 1
            else:
                failures.append({
                    "event_id": parsed_data["_splunk_event_id"],
                    "error_type": "UnexpectedAcknowledgement",
                    "reason": (
                        "Splunk HEC returned an unrecognized delivery status."
                    ),
                })

        if failures:
            status = "partial" if acknowledged else "failed"
        elif not_configured:
            status = (
                "partial"
                if acknowledged
                else "not_configured"
            )
        else:
            status = "acknowledged"
        return {
            "status": status,
            "acknowledged": acknowledged,
            "attempted": attempted,
            "failed": len(failures),
            "total": len(log_samples),
            "failures": failures,
        }
