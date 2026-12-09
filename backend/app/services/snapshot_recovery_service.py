import re
import subprocess
from datetime import datetime, timezone

from flask import current_app
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import RecoveryLog, System
from app.services.simulation_target_service import (
    UnsupportedSimulationTarget,
    resolve_simulation_target,
)
from app.services.vm_control import VMControlError, VirtualBoxControl


class RecoveryRequestError(ValueError):
    """Raised when a recovery request does not match an approved lab target."""


class RecoveryApprovalRequired(PermissionError):
    """Raised unless the request confirms the exact VM and snapshot."""


class BaselineRestoreConfirmationRequired(RecoveryRequestError):
    """Raised when a retained run snapshot requires explicit baseline choice."""


class RecoveryExecutionError(RuntimeError):
    def __init__(self, message, recovery_id=None):
        super().__init__(message)
        self.recovery_id = recovery_id


class SnapshotRecoveryService:
    SNAPSHOT_NAME = "InfraSecure-Recovery-Baseline"
    ATTACK_RUN_SNAPSHOT_PREFIX = "InfraSecure-Attack-Run-"
    MARKER_PATH = "/home/vagrant/.infrasecure-recovery-validation-marker"

    @classmethod
    def build_approval_phrase(cls, target):
        return f"RESTORE {target.virtualbox_name} FROM {cls.SNAPSHOT_NAME}"

    @classmethod
    def execute_approved_restore(
        cls,
        system_id,
        snapshot_identifier,
        approval_confirmation,
        restore_to_baseline=False,
    ):
        if (
            isinstance(system_id, bool)
            or not isinstance(system_id, int)
            or system_id <= 0
        ):
            raise RecoveryRequestError("system_id must be a positive integer")
        if snapshot_identifier != cls.SNAPSHOT_NAME:
            raise RecoveryRequestError(
                "Only the verified recovery baseline snapshot is allowed"
            )
        if not isinstance(restore_to_baseline, bool):
            raise RecoveryRequestError(
                "restore_to_baseline must be a boolean"
            )

        system = db.session.get(System, system_id)
        if system is None:
            raise LookupError("Recovery system not found")
        try:
            target = resolve_simulation_target(system)
        except UnsupportedSimulationTarget as error:
            raise RecoveryRequestError(
                "The registered system is not a verified managed lab VM"
            ) from error
        if not target.managed or not target.expected_vm_uuid:
            raise RecoveryRequestError(
                "Recovery is available only for verified managed VirtualBox VMs"
            )

        approval_phrase = cls.build_approval_phrase(target)
        if approval_confirmation != approval_phrase:
            raise RecoveryApprovalRequired(
                f"Type the exact confirmation phrase: {approval_phrase}"
            )
        if RecoveryLog.query.filter_by(
            system_id=system.id,
            recovery_status="running",
        ).first():
            raise RecoveryRequestError(
                "A recovery operation is already running for this VM"
            )

        snapshot = cls._verify_vm_and_snapshot(
            system,
            target,
            restore_to_baseline=restore_to_baseline,
        )
        recovery = RecoveryLog(
            system_id=system.id,
            recovery_type="SNAPSHOT_RESTORE_TEST",
            snapshot_identifier=cls.SNAPSHOT_NAME,
            recovery_method="VirtualBox snapshot restore with Vagrant health checks",
            recovery_status="running",
            reason="User-approved isolated recovery validation.",
            started_at=datetime.now(timezone.utc),
            recovery_details={
                "test_only": True,
                "vm_name": target.virtualbox_name,
                "vagrant_machine": target.machine_name,
                "vm_uuid": target.expected_vm_uuid,
                "guest_hostname": target.hostname,
                "guest_ip_address": target.ip_address,
                "snapshot_uuid": snapshot["baseline_uuid"],
                "restore_to_baseline_explicit": restore_to_baseline,
                "retained_attack_run_snapshots": snapshot[
                    "retained_attack_run_snapshots"
                ],
                "approval_phrase_verified": True,
                "restoration_executed": False,
                "post_restore_verified": False,
            },
        )
        db.session.add(recovery)
        try:
            db.session.commit()
        except IntegrityError as error:
            db.session.rollback()
            if RecoveryLog.query.filter_by(
                system_id=system.id,
                recovery_status="running",
            ).first():
                raise RecoveryRequestError(
                    "A recovery operation is already running for this VM"
                ) from error
            raise

        vm_start_attempted = False
        marker_created = False
        restoration_executed = False
        verification = {}
        try:
            vm_start_attempted = True
            cls._run_vagrant(target, "up", target.machine_name, "--no-provision")
            cls._verify_guest_identity(target)
            cls._run_vagrant(
                target,
                "ssh",
                target.machine_name,
                "-c",
                f"test ! -e {cls.MARKER_PATH}",
            )
            cls._run_vagrant(
                target,
                "ssh",
                target.machine_name,
                "-c",
                "printf 'InfraSecure recovery validation marker\\n' "
                f"> {cls.MARKER_PATH}",
            )
            marker_created = True
            cls._run_vagrant(target, "halt", target.machine_name)
            vm_start_attempted = False

            cls._run_vbox(
                "snapshot",
                target.virtualbox_name,
                "restore",
                snapshot["baseline_uuid"],
            )
            restoration_executed = True

            vm_start_attempted = True
            cls._run_vagrant(target, "up", target.machine_name, "--no-provision")
            cls._verify_guest_identity(target)
            cls._run_vagrant(
                target,
                "ssh",
                target.machine_name,
                "-c",
                f"test ! -e {cls.MARKER_PATH}",
            )
            verification = {
                "vm_boot_verified": True,
                "expected_hostname_verified": True,
                "expected_private_ip_verified": True,
                "vagrant_ssh_reachable": True,
                "post_snapshot_marker_absent": True,
            }
            cls._run_vagrant(target, "halt", target.machine_name)
            vm_start_attempted = False

            recovery.recovery_status = "completed"
            recovery.completed_at = datetime.now(timezone.utc)
            recovery.recovery_details = {
                **(recovery.recovery_details or {}),
                "restoration_executed": True,
                "post_restore_verified": True,
                "verification": verification,
                "returned_to_powered_off_state": True,
            }
            db.session.commit()
            return recovery
        except (OSError, subprocess.SubprocessError, RecoveryExecutionError) as error:
            cleanup_verified = False
            if vm_start_attempted:
                try:
                    if marker_created and not restoration_executed:
                        cls._run_vagrant(
                            target,
                            "ssh",
                            target.machine_name,
                            "-c",
                            f"rm -f {cls.MARKER_PATH}",
                        )
                    cls._run_vagrant(target, "halt", target.machine_name)
                    cleanup_verified = True
                except (
                    OSError,
                    subprocess.SubprocessError,
                    RecoveryExecutionError,
                ):
                    current_app.logger.exception(
                        "Could not return the recovery VM to its prior power state"
                    )

            recovery.recovery_status = "failed"
            recovery.completed_at = datetime.now(timezone.utc)
            recovery.recovery_details = {
                **(recovery.recovery_details or {}),
                "restoration_executed": restoration_executed,
                "post_restore_verified": False,
                "verification": verification,
                "cleanup_verified": cleanup_verified,
                "failure_type": type(error).__name__,
            }
            db.session.commit()
            current_app.logger.exception(
                "Snapshot recovery validation failed for record %s",
                recovery.id,
            )
            raise RecoveryExecutionError(
                "The recovery attempt failed; inspect the stored recovery record.",
                recovery_id=recovery.id,
            ) from error

    @classmethod
    def _verify_vm_and_snapshot(
        cls,
        system,
        target,
        restore_to_baseline=False,
    ):
        vm_info = cls._run_vbox(
            "showvminfo",
            target.virtualbox_name,
            "--machinereadable",
        ).stdout
        state = re.search(r'^VMState="([^"]+)"$', vm_info, re.MULTILINE)
        vm_uuid = re.search(r'^UUID="([^"]+)"$', vm_info, re.MULTILINE)
        if state is None or state.group(1) != "poweroff":
            raise RecoveryRequestError(
                "The recovery VM must be powered off before restoration"
            )
        if (
            vm_uuid is None
            or vm_uuid.group(1).lower() != target.expected_vm_uuid.lower()
        ):
            raise RecoveryRequestError(
                "The VirtualBox VM UUID does not match its managed registration"
            )

        vagrant_status = cls._run_vagrant(
            target,
            "status",
            target.machine_name,
            "--machine-readable",
        ).stdout
        if VirtualBoxControl.parse_vagrant_status(
            vagrant_status,
            target.machine_name,
        ) != "poweroff":
            raise RecoveryRequestError(
                "Vagrant must recognize the existing managed VM as powered off"
            )

        snapshot_output = cls._run_vbox(
            "snapshot",
            target.virtualbox_name,
            "list",
            "--machinereadable",
        ).stdout
        snapshots = VirtualBoxControl.parse_snapshot_list(snapshot_output)
        baseline_matches = [
            snapshot
            for snapshot in snapshots
            if snapshot["name"] == cls.SNAPSHOT_NAME and snapshot["uuid"]
        ]
        if len(baseline_matches) != 1:
            raise RecoveryRequestError(
                "The approved recovery baseline snapshot is missing or ambiguous"
            )
        baseline_uuid = baseline_matches[0]["uuid"]
        configuration = (
            system.configuration_state
            if isinstance(system.configuration_state, dict)
            else {}
        )
        registered_baseline_name = configuration.get(
            "recovery_baseline_snapshot_name"
        )
        registered_baseline_uuid = configuration.get(
            "recovery_baseline_snapshot_uuid"
        )
        if (
            registered_baseline_name != cls.SNAPSHOT_NAME
            or not isinstance(registered_baseline_uuid, str)
            or registered_baseline_uuid.lower() != baseline_uuid.lower()
        ):
            raise RecoveryRequestError(
                "The baseline snapshot UUID does not match the managed system record"
            )

        retained_run_snapshots = sorted(
            snapshot["name"]
            for snapshot in snapshots
            if snapshot["name"].startswith(cls.ATTACK_RUN_SNAPSHOT_PREFIX)
        )
        if retained_run_snapshots and not restore_to_baseline:
            raise BaselineRestoreConfirmationRequired(
                "A retained per-run snapshot exists; set restore_to_baseline=true "
                "to explicitly restore the approved baseline."
            )

        return {
            "baseline_uuid": baseline_uuid,
            "retained_attack_run_snapshots": retained_run_snapshots,
        }

    @classmethod
    def _verify_guest_identity(cls, target):
        hostname = cls._run_vagrant(
            target,
            "ssh",
            target.machine_name,
            "-c",
            "hostnamectl --static",
        ).stdout.strip()
        if hostname != target.hostname:
            raise RecoveryExecutionError(
                "The guest hostname did not match its managed registration"
            )

        addresses = cls._run_vagrant(
            target,
            "ssh",
            target.machine_name,
            "-c",
            "ip -4 -o addr show",
        ).stdout
        if re.search(
            rf"\b{re.escape(target.ip_address)}/\d+\b",
            addresses,
        ) is None:
            raise RecoveryExecutionError(
                "The guest did not report its registered private lab address"
            )

    @classmethod
    def _run_vbox(cls, *arguments):
        try:
            return VirtualBoxControl.run_vbox(arguments)
        except VMControlError as error:
            raise RecoveryExecutionError(
                "A required VirtualBox command could not be run"
            ) from error

    @classmethod
    def _run_vagrant(cls, target, *arguments):
        try:
            return VirtualBoxControl.run_vagrant(
                arguments,
                working_directory=target.lab_directory,
            )
        except VMControlError as error:
            raise RecoveryExecutionError(
                "A required VirtualBox or Vagrant command could not be run"
            ) from error
