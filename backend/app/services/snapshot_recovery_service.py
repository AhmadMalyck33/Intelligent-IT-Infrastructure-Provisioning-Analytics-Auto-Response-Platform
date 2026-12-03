import ipaddress
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app

from app.extensions import db
from app.models import RecoveryLog, System


class RecoveryRequestError(ValueError):
    """Raised when a recovery request does not match the approved lab target."""


class RecoveryApprovalRequired(PermissionError):
    """Raised unless the request confirms the exact VM and snapshot."""


class RecoveryExecutionError(RuntimeError):
    def __init__(self, message, recovery_id=None):
        super().__init__(message)
        self.recovery_id = recovery_id


class SnapshotRecoveryService:
    VM_NAME = "InfraSecure-target02"
    VAGRANT_MACHINE = "target02"
    SNAPSHOT_NAME = "InfraSecure-Recovery-Baseline"
    TARGET_IP = "192.168.56.31"
    TARGET_HOSTNAME = "infrasecure-target02"
    MARKER_PATH = (
        "/home/vagrant/.infrasecure-recovery-validation-marker"
    )
    APPROVAL_PHRASE = (
        f"RESTORE {VM_NAME} FROM {SNAPSHOT_NAME}"
    )

    @classmethod
    def execute_approved_restore(
        cls,
        system_id,
        snapshot_identifier,
        approval_confirmation,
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
        if approval_confirmation != cls.APPROVAL_PHRASE:
            raise RecoveryApprovalRequired(
                f"Type the exact confirmation phrase: {cls.APPROVAL_PHRASE}"
            )

        system = db.session.get(System, system_id)
        if system is None:
            raise LookupError("Recovery system not found")
        if (
            system.environment != "lab"
            or system.ip_address != cls.TARGET_IP
            or system.hostname != cls.TARGET_HOSTNAME
        ):
            raise RecoveryRequestError(
                "The registered system does not match the dedicated recovery VM"
            )
        try:
            address = ipaddress.ip_address(system.ip_address)
        except ValueError as error:
            raise RecoveryRequestError(
                "The registered recovery VM address is invalid"
            ) from error
        if not address.is_private:
            raise RecoveryRequestError(
                "The recovery VM must use a private lab address"
            )
        if RecoveryLog.query.filter_by(
            system_id=system.id,
            recovery_status="running",
        ).first():
            raise RecoveryRequestError(
                "A recovery operation is already running for this VM"
            )

        snapshot_uuid = cls._verify_vm_and_snapshot()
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
                "vm_name": cls.VM_NAME,
                "vagrant_machine": cls.VAGRANT_MACHINE,
                "snapshot_uuid": snapshot_uuid,
                "approval_phrase_verified": True,
                "restoration_executed": False,
                "post_restore_verified": False,
            },
        )
        db.session.add(recovery)
        db.session.commit()

        vm_start_attempted = False
        marker_created = False
        restoration_executed = False
        verification = {}
        try:
            vm_start_attempted = True
            cls._run_vagrant("up", cls.VAGRANT_MACHINE, "--no-provision")
            cls._verify_guest_identity()
            cls._run_vagrant(
                "ssh",
                cls.VAGRANT_MACHINE,
                "-c",
                f"test ! -e {cls.MARKER_PATH}",
            )
            cls._run_vagrant(
                "ssh",
                cls.VAGRANT_MACHINE,
                "-c",
                "printf 'InfraSecure recovery validation marker\\n' "
                f"> {cls.MARKER_PATH}",
            )
            marker_created = True
            cls._run_vagrant("halt", cls.VAGRANT_MACHINE)
            vm_start_attempted = False

            cls._run_vbox(
                "snapshot",
                cls.VM_NAME,
                "restore",
                cls.SNAPSHOT_NAME,
            )
            restoration_executed = True

            vm_start_attempted = True
            cls._run_vagrant("up", cls.VAGRANT_MACHINE, "--no-provision")
            cls._verify_guest_identity()
            cls._run_vagrant(
                "ssh",
                cls.VAGRANT_MACHINE,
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
            cls._run_vagrant("halt", cls.VAGRANT_MACHINE)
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
                            "ssh",
                            cls.VAGRANT_MACHINE,
                            "-c",
                            f"rm -f {cls.MARKER_PATH}",
                        )
                    cls._run_vagrant("halt", cls.VAGRANT_MACHINE)
                    cleanup_verified = True
                except (OSError, subprocess.SubprocessError, RecoveryExecutionError):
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
    def _verify_vm_and_snapshot(cls):
        vm_info = cls._run_vbox(
            "showvminfo",
            cls.VM_NAME,
            "--machinereadable",
        ).stdout
        state = re.search(r'^VMState="([^"]+)"$', vm_info, re.MULTILINE)
        if state is None or state.group(1) != "poweroff":
            raise RecoveryRequestError(
                "The recovery VM must be powered off before restoration"
            )

        vagrant_status = cls._run_vagrant(
            "status",
            cls.VAGRANT_MACHINE,
        ).stdout.lower()
        if not re.search(
            rf"\b{re.escape(cls.VAGRANT_MACHINE)}\s+poweroff\b",
            vagrant_status,
        ):
            raise RecoveryRequestError(
                "Vagrant must recognize the existing recovery VM as powered off"
            )

        snapshot_output = cls._run_vbox(
            "snapshot",
            cls.VM_NAME,
            "list",
            "--machinereadable",
        ).stdout
        snapshot_uuid = None
        current_snapshot_name = None
        for line in snapshot_output.splitlines():
            name_match = re.fullmatch(r'SnapshotName="([^"]+)"', line)
            if name_match:
                current_snapshot_name = name_match.group(1)
                continue
            uuid_match = re.fullmatch(r'SnapshotUUID="([^"]+)"', line)
            if (
                uuid_match
                and current_snapshot_name == cls.SNAPSHOT_NAME
            ):
                snapshot_uuid = uuid_match.group(1)
                break
        if snapshot_uuid is None:
            raise RecoveryRequestError(
                "The approved baseline snapshot is not present on the VM"
            )
        return snapshot_uuid

    @classmethod
    def _verify_guest_identity(cls):
        hostname = cls._run_vagrant(
            "ssh",
            cls.VAGRANT_MACHINE,
            "-c",
            "hostnamectl --static",
        ).stdout.strip()
        if hostname != cls.TARGET_HOSTNAME:
            raise RecoveryExecutionError(
                "The guest hostname did not match the dedicated recovery VM"
            )

        addresses = cls._run_vagrant(
            "ssh",
            cls.VAGRANT_MACHINE,
            "-c",
            "ip -4 -o addr show",
        ).stdout
        if re.search(
            rf"\b{re.escape(cls.TARGET_IP)}/\d+\b",
            addresses,
        ) is None:
            raise RecoveryExecutionError(
                "The guest did not report its expected private lab address"
            )

    @classmethod
    def _run_vbox(cls, *arguments):
        executable = (
            current_app.config.get("VBOXMANAGE_EXECUTABLE")
            or shutil.which("VBoxManage")
            or shutil.which("VBoxManage.exe")
        )
        if not executable and Path(
            r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
        ).is_file():
            executable = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
        if not executable:
            raise RecoveryExecutionError("VBoxManage was not found")

        return cls._run_command(
            [str(executable), *arguments],
            Path(__file__).resolve().parents[3],
            timeout=60,
        )

    @classmethod
    def _run_vagrant(cls, *arguments):
        executable = (
            current_app.config.get("VAGRANT_EXECUTABLE")
            or shutil.which("vagrant")
        )
        if not executable:
            raise RecoveryExecutionError("Vagrant was not found")

        lab_directory = (
            Path(__file__).resolve().parents[3]
            / "infrastructure"
            / "multi-machine"
        )
        return cls._run_command(
            [str(executable), *arguments],
            lab_directory,
            timeout=180,
        )

    @staticmethod
    def _run_command(command, working_directory, timeout):
        try:
            result = subprocess.run(
                command,
                cwd=str(working_directory),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise RecoveryExecutionError(
                "A required VirtualBox or Vagrant command could not be run"
            ) from error
        if result.returncode != 0:
            raise RecoveryExecutionError(
                "A required VirtualBox or Vagrant command failed"
            )
        return result
