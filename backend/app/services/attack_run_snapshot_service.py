import math
import os
import re
import shlex
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import AttackRun, RecoveryLog
from app.services.vm_control import VMControlError, VirtualBoxControl


class AttackSnapshotError(RuntimeError):
    def __init__(self, message, recovery_id=None):
        super().__init__(message)
        self.recovery_id = recovery_id


class AttackRunSnapshotService:
    @classmethod
    def begin_for_attack(cls, system, attack_run, target):
        if RecoveryLog.query.filter_by(
            system_id=system.id,
            recovery_status="running",
        ).first():
            raise AttackSnapshotError(
                "A snapshot or recovery operation is already running for this VM."
            )
        unresolved_recoveries = RecoveryLog.query.filter(
            RecoveryLog.system_id == system.id,
            RecoveryLog.recovery_status.in_(("interrupted", "failed")),
        ).order_by(RecoveryLog.id.desc()).all()
        if any(
            not (
                isinstance(recovery.recovery_details, dict)
                and recovery.recovery_details.get("post_restore_verified")
                is True
            )
            for recovery in unresolved_recoveries
        ):
            raise AttackSnapshotError(
                "A prior VM recovery is unverified; restore and verify the "
                "target before another simulation."
            )

        vm_state, vm_uuid = cls._inspect_vm(target)
        if vm_state not in {"running", "poweroff", "saved"}:
            raise AttackSnapshotError(
                "The target VM must be running, saved, or powered off "
                "before a simulation."
            )
        if (
            target.expected_vm_uuid
            and vm_uuid.lower() != target.expected_vm_uuid.lower()
        ):
            raise AttackSnapshotError(
                "The VirtualBox VM UUID does not match the managed system record."
            )
        vagrant_state = cls._vagrant_state(target)
        if vagrant_state != vm_state:
            raise AttackSnapshotError(
                "Vagrant and VirtualBox report different target VM states."
            )

        execution_id = attack_run.execution_id
        if (
            not isinstance(execution_id, str)
            or re.fullmatch(r"[0-9a-f]{32}", execution_id) is None
        ):
            raise AttackSnapshotError(
                "The attack run has no valid execution ID for snapshot naming."
            )
        snapshot_name = (
            f"InfraSecure-Attack-Run-{attack_run.id}-{execution_id[:8]}"
        )
        if any(
            snapshot["name"] == snapshot_name
            for snapshot in cls._list_snapshots(target)
        ):
            raise AttackSnapshotError(
                f"A snapshot named '{snapshot_name}' already exists; "
                "refusing to create another."
            )
        cls._check_snapshot_disk_space(target)

        snapshot_includes_memory = False
        marker_path = (
            f"/home/vagrant/.infrasecure-restore-check-{attack_run.id}"
        )
        recovery = RecoveryLog(
            system_id=system.id,
            attack_run_id=attack_run.id,
            recovery_type="ATTACK_SIMULATION_SNAPSHOT",
            snapshot_identifier=snapshot_name,
            recovery_method=(
                "Per-run VirtualBox snapshot restore with Vagrant guest checks"
            ),
            recovery_status="running",
            reason="Automatic rollback protection for a controlled lab simulation.",
            started_at=datetime.now(timezone.utc),
            recovery_details={
                "test_only": True,
                "execution_id": attack_run.execution_id,
                "vm_name": target.virtualbox_name,
                "vagrant_machine": target.machine_name,
                "original_vm_state": vm_state,
                "snapshot_includes_memory": snapshot_includes_memory,
                "snapshot_uuid": None,
                "restoration_executed": False,
                "post_restore_verified": False,
                "snapshot_retained": False,
                "splunk_delivery_status": "pending",
            },
        )
        current_run = (
            AttackRun.query.filter_by(id=attack_run.id)
            .with_for_update()
            .populate_existing()
            .first()
        )
        if (
            current_run is None
            or current_run.execution_status != "running"
        ):
            db.session.rollback()
            raise AttackSnapshotError(
                "The attack run is no longer active; refusing snapshot work."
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
                raise AttackSnapshotError(
                    "A snapshot or recovery operation is already running "
                    "for this VM."
                ) from error
            raise

        context = {
            "target": target,
            "recovery": recovery,
            "original_vm_state": vm_state,
            "snapshot_name": snapshot_name,
            "snapshot_uuid": None,
            "snapshot_created": False,
            "snapshot_creation_attempted": False,
            "snapshot_present": False,
            "snapshot_includes_memory": snapshot_includes_memory,
            "marker_path": marker_path,
            "marker_created": False,
            "restoration_executed": False,
        }

        try:
            snapshot_arguments = [
                "snapshot",
                target.virtualbox_name,
                "take",
                snapshot_name,
                "--description",
                f"Baseline before controlled attack run {attack_run.id}",
            ]
            if vm_state in {"running", "saved"}:
                if vm_state == "saved":
                    cls._run_vagrant(
                        target,
                        "up",
                        target.machine_name,
                        "--no-provision",
                    )
                    cls._require_vm_state(target, "running")
                cls._run_vagrant(
                    target,
                    "halt",
                    target.machine_name,
                )
            cls._require_vm_state(target, "poweroff")
            context["snapshot_creation_attempted"] = True
            cls._run_vbox(*snapshot_arguments)
            context["snapshot_created"] = True
            context["snapshot_present"] = True
            snapshot_uuid = cls._find_snapshot_uuid(target, snapshot_name)
            context["snapshot_uuid"] = snapshot_uuid
            recovery.recovery_details = {
                **(recovery.recovery_details or {}),
                "snapshot_uuid": snapshot_uuid,
                "snapshot_retained": True,
            }
            db.session.commit()

            cls._run_vagrant(
                target,
                "up",
                target.machine_name,
                "--no-provision",
            )
            cls._verify_guest(target)
            quoted_marker = shlex.quote(marker_path)
            cls._run_vagrant(
                target,
                "ssh",
                target.machine_name,
                "-c",
                f"test ! -e {quoted_marker} && touch {quoted_marker}",
            )
            context["marker_created"] = True
            recovery.recovery_details = {
                **(recovery.recovery_details or {}),
                "post_snapshot_marker_created": True,
            }
            db.session.commit()
            return context
        except (
            OSError,
            subprocess.SubprocessError,
            AttackSnapshotError,
        ) as error:
            cleanup_verified = False
            cleanup_state = None
            if (
                context["snapshot_creation_attempted"]
                and not context["snapshot_created"]
            ):
                try:
                    state, _ = cls._inspect_vm(target)
                    if state in {"running", "poweroff"}:
                        context["snapshot_uuid"] = cls._find_snapshot_uuid(
                            target,
                            snapshot_name,
                        )
                        context["snapshot_present"] = True
                except AttackSnapshotError:
                    current_app.logger.exception(
                        "Could not determine whether the failed snapshot attempt left a snapshot"
                    )

            if context["snapshot_created"]:
                try:
                    cls._restore_snapshot(context, verify_marker=False)
                    cls._restore_power_state(context)
                    cleanup_verified = True
                except (
                    OSError,
                    subprocess.SubprocessError,
                    AttackSnapshotError,
                ):
                    current_app.logger.exception(
                        "Could not recover VM after snapshot preparation failed"
                    )
            else:
                try:
                    cleanup_state, cleanup_uuid = cls._inspect_vm(target)
                    if (
                        target.expected_vm_uuid
                        and cleanup_uuid.lower()
                        != target.expected_vm_uuid.lower()
                    ):
                        raise AttackSnapshotError(
                            "The VirtualBox VM UUID changed during snapshot preparation."
                        )
                    if vm_state == "running":
                        if cleanup_state == "poweroff":
                            cls._run_vagrant(
                                target,
                                "up",
                                target.machine_name,
                                "--no-provision",
                            )
                        elif cleanup_state != "running":
                            raise AttackSnapshotError(
                                "The target VM did not return to a stable power state."
                            )
                        cls._verify_guest(target)
                        cls._require_vm_state(target, "running")
                        if cls._vagrant_state(target) != "running":
                            raise AttackSnapshotError(
                                "Vagrant did not verify the target VM is running."
                            )
                    elif vm_state == "saved":
                        if cleanup_state == "running":
                            cls._run_vagrant(
                                target,
                                "suspend",
                                target.machine_name,
                            )
                        elif cleanup_state != "saved":
                            raise AttackSnapshotError(
                                "The target VM did not return to a stable power state."
                            )
                        cls._require_vm_state(target, "saved")
                        if cls._vagrant_state(target) != "saved":
                            raise AttackSnapshotError(
                                "Vagrant did not verify the target VM is saved."
                            )
                    elif cleanup_state == "poweroff":
                        cls._require_vm_state(target, "poweroff")
                        if cls._vagrant_state(target) != "poweroff":
                            raise AttackSnapshotError(
                                "Vagrant did not verify the target VM is powered off."
                            )
                    else:
                        raise AttackSnapshotError(
                            "The target VM did not return to its original power state."
                        )
                    cleanup_verified = True
                except (
                    OSError,
                    subprocess.SubprocessError,
                    AttackSnapshotError,
                ):
                    current_app.logger.exception(
                        "Could not return target VM to its original state"
                    )

            recovery.recovery_status = "failed"
            recovery.completed_at = datetime.now(timezone.utc)
            snapshot_retained = bool(context["snapshot_present"])
            if (
                context["snapshot_creation_attempted"]
                and not context["snapshot_created"]
                and not context["snapshot_present"]
            ):
                snapshot_retained = None
            recovery.recovery_details = {
                **(recovery.recovery_details or {}),
                "restoration_executed": bool(
                    context["restoration_executed"]
                ),
                "snapshot_includes_memory": snapshot_includes_memory,
                "post_restore_verified": (
                    cleanup_verified and context["restoration_executed"]
                ),
                "cleanup_verified": cleanup_verified,
                "snapshot_retained": snapshot_retained,
                "snapshot_creation_attempted": bool(
                    context["snapshot_creation_attempted"]
                ),
                "snapshot_creation_uncertain": bool(
                    context["snapshot_creation_attempted"]
                    and not context["snapshot_created"]
                ),
                "snapshot_uuid": context["snapshot_uuid"],
                "vm_state_after_failure": cleanup_state,
                "failure_type": type(error).__name__,
            }
            db.session.commit()
            raise AttackSnapshotError(
                "The pre-simulation snapshot could not be verified; the simulation was not run.",
                recovery_id=recovery.id,
            ) from error

    @classmethod
    def restore_after_attack(cls, context, splunk_delivery):
        recovery = context["recovery"]
        evidence_verified = not (
            isinstance(splunk_delivery, dict)
            and splunk_delivery.get("evidence_verified") is False
        )
        acknowledged = (
            isinstance(splunk_delivery, dict)
            and splunk_delivery.get("status") == "acknowledged"
            and splunk_delivery.get("acknowledged")
            == splunk_delivery.get("total")
            and evidence_verified
        )
        try:
            cls._restore_snapshot(context, verify_marker=True)
            cls._restore_power_state(context)
            snapshot_retained = True
            snapshot_cleanup_error = None
            if acknowledged:
                try:
                    snapshot_uuid = cls._snapshot_uuid(context)
                    cls._run_vbox(
                        "snapshot",
                        context["target"].virtualbox_name,
                        "delete",
                        snapshot_uuid,
                    )
                    snapshot_retained = False
                except AttackSnapshotError as error:
                    snapshot_cleanup_error = str(error)

            recovery.recovery_status = "completed"
            recovery.completed_at = datetime.now(timezone.utc)
            recovery.recovery_details = {
                **(recovery.recovery_details or {}),
                "restoration_executed": True,
                "post_restore_verified": True,
                "returned_to_original_power_state": True,
                "snapshot_retained": snapshot_retained,
                "splunk_delivery_status": (
                    splunk_delivery.get("status", "not_attempted")
                    if isinstance(splunk_delivery, dict)
                    else "not_attempted"
                ),
                "evidence_verified": evidence_verified,
                "snapshot_retained_reason": (
                    "evidence_not_verified"
                    if not evidence_verified
                    else "splunk_delivery_not_acknowledged"
                    if not acknowledged
                    else "snapshot_cleanup_failed"
                    if snapshot_cleanup_error
                    else None
                ),
                "snapshot_cleanup_error": snapshot_cleanup_error,
            }
            db.session.commit()
            return recovery
        except (
            OSError,
            subprocess.SubprocessError,
            AttackSnapshotError,
        ) as error:
            emergency_poweroff_verified = False
            try:
                state, vm_uuid = cls._inspect_vm(context["target"])
                if (
                    context["target"].expected_vm_uuid
                    and vm_uuid.lower()
                    != context["target"].expected_vm_uuid.lower()
                ):
                    raise AttackSnapshotError(
                        "The VirtualBox VM UUID changed during recovery."
                    )
                if state == "running":
                    cls._run_vagrant(
                        context["target"],
                        "halt",
                        context["target"].machine_name,
                    )
                cls._require_vm_state(context["target"], "poweroff")
                emergency_poweroff_verified = True
            except (
                OSError,
                subprocess.SubprocessError,
                AttackSnapshotError,
            ):
                current_app.logger.exception(
                    "Could not power off the target after snapshot restore failed"
                )

            recovery.recovery_status = "failed"
            recovery.completed_at = datetime.now(timezone.utc)
            recovery.recovery_details = {
                **(recovery.recovery_details or {}),
                "restoration_executed": bool(
                    context["restoration_executed"]
                ),
                "post_restore_verified": False,
                "snapshot_retained": bool(context["snapshot_created"]),
                "emergency_poweroff_verified": emergency_poweroff_verified,
                "splunk_delivery_status": (
                    splunk_delivery.get("status", "not_attempted")
                    if isinstance(splunk_delivery, dict)
                    else "not_attempted"
                ),
                "failure_type": type(error).__name__,
            }
            db.session.commit()
            current_app.logger.exception(
                "Automatic snapshot restore failed for recovery %s",
                recovery.id,
            )
            raise AttackSnapshotError(
                "Automatic VM restoration failed; the recovery record and snapshot were retained.",
                recovery_id=recovery.id,
            ) from error

    @classmethod
    def _restore_snapshot(cls, context, verify_marker):
        target = context["target"]
        snapshot_uuid = cls._snapshot_uuid(context)
        state, vm_uuid = cls._inspect_vm(target)
        if (
            target.expected_vm_uuid
            and vm_uuid.lower() != target.expected_vm_uuid.lower()
        ):
            raise AttackSnapshotError(
                "The VirtualBox VM UUID changed during snapshot recovery."
            )
        if state == "running":
            cls._run_vagrant(target, "halt", target.machine_name)
        cls._require_vm_state(target, "poweroff")
        cls._run_vbox(
            "snapshot",
            target.virtualbox_name,
            "restore",
            snapshot_uuid,
        )
        context["restoration_executed"] = True
        restored_state, restored_vm_uuid = cls._inspect_vm(target)
        if (
            target.expected_vm_uuid
            and restored_vm_uuid.lower() != target.expected_vm_uuid.lower()
        ):
            raise AttackSnapshotError(
                "The VirtualBox VM UUID changed during snapshot recovery."
            )
        if restored_state == "saved" and context.get(
            "snapshot_includes_memory",
            False,
        ):
            cls._run_vagrant(
                target,
                "resume",
                target.machine_name,
                "--no-provision",
            )
        elif restored_state == "poweroff":
            cls._run_vagrant(
                target,
                "up",
                target.machine_name,
                "--no-provision",
            )
        elif restored_state != "running":
            raise AttackSnapshotError(
                "VirtualBox restored the VM to an unexpected power state."
            )
        cls._verify_guest(target)
        if verify_marker and context["marker_created"]:
            cls._run_vagrant(
                target,
                "ssh",
                target.machine_name,
                "-c",
                f"test ! -e {shlex.quote(context['marker_path'])}",
            )
        if context["original_vm_state"] == "poweroff":
            cls._run_vagrant(target, "halt", target.machine_name)
            cls._require_vm_state(target, "poweroff")
        elif context["original_vm_state"] == "saved":
            cls._run_vagrant(target, "suspend", target.machine_name)
            cls._require_vm_state(target, "saved")
        else:
            cls._require_vm_state(target, "running")

    @classmethod
    def _restore_power_state(cls, context):
        if context["original_vm_state"] == "running":
            cls._require_vm_state(context["target"], "running")
        elif context["original_vm_state"] == "saved":
            cls._require_vm_state(context["target"], "saved")
        else:
            cls._require_vm_state(context["target"], "poweroff")

    @classmethod
    def _snapshot_uuid(cls, context):
        snapshot_uuid = context.get("snapshot_uuid")
        if not snapshot_uuid:
            snapshot_uuid = cls._find_snapshot_uuid(
                context["target"],
                context["snapshot_name"],
            )
            context["snapshot_uuid"] = snapshot_uuid
        return snapshot_uuid

    @classmethod
    def _verify_guest(cls, target):
        output = cls._run_vagrant(
            target,
            "ssh",
            target.machine_name,
            "-c",
            "hostnamectl --static && ip -4 -o addr show",
        ).stdout
        hostname, _, addresses = output.partition("\n")
        hostname = hostname.strip()
        if hostname != target.hostname:
            raise AttackSnapshotError(
                "The target VM hostname does not match its registered identity."
            )

        if re.search(
            rf"\b{re.escape(target.ip_address)}/\d+\b",
            addresses,
        ) is None:
            raise AttackSnapshotError(
                "The target VM address does not match its registered identity."
            )

    @classmethod
    def _vagrant_state(cls, target):
        output = cls._run_vagrant(
            target,
            "status",
            target.machine_name,
            "--machine-readable",
        ).stdout
        state = VirtualBoxControl.parse_vagrant_status(
            output,
            target.machine_name,
        )
        if state not in {"running", "poweroff", "saved"}:
            raise AttackSnapshotError(
                "Vagrant could not verify the target VM power state."
            )
        return state

    @classmethod
    def _inspect_vm(cls, target):
        output = cls._run_vbox(
            "showvminfo",
            target.virtualbox_name,
            "--machinereadable",
        ).stdout
        state = re.search(r'^VMState="([^"]+)"$', output, re.MULTILINE)
        vm_uuid = re.search(r'^UUID="([^"]+)"$', output, re.MULTILINE)
        if state is None or vm_uuid is None:
            raise AttackSnapshotError(
                "VirtualBox did not return verifiable target VM metadata."
            )
        return state.group(1).lower(), vm_uuid.group(1)

    @classmethod
    def _require_vm_state(cls, target, expected_state):
        state, vm_uuid = cls._inspect_vm(target)
        if (
            target.expected_vm_uuid
            and vm_uuid.lower() != target.expected_vm_uuid.lower()
        ):
            raise AttackSnapshotError(
                "The VirtualBox VM UUID changed during snapshot recovery."
            )
        if state != expected_state:
            raise AttackSnapshotError(
                f"Expected the target VM to be {expected_state}, found {state}."
            )

    @classmethod
    def _find_snapshot_uuid(cls, target, snapshot_name):
        for snapshot in cls._list_snapshots(target):
            if snapshot["name"] == snapshot_name and snapshot["uuid"]:
                return snapshot["uuid"]
        raise AttackSnapshotError(
            "VirtualBox did not list the newly created baseline snapshot."
        )

    @classmethod
    def _list_snapshots(cls, target):
        output = cls._run_vbox(
            "snapshot",
            target.virtualbox_name,
            "list",
            "--machinereadable",
        ).stdout
        return VirtualBoxControl.parse_snapshot_list(output)

    @classmethod
    def _check_snapshot_disk_space(cls, target):
        vm_info = cls._run_vbox(
            "showvminfo",
            target.virtualbox_name,
            "--machinereadable",
        ).stdout
        config_file = re.search(
            r'^CfgFile="([^"]+)"$',
            vm_info,
            re.MULTILINE,
        )
        if config_file is None:
            raise AttackSnapshotError(
                "VirtualBox did not report the VM machine-folder path."
            )

        config_path = config_file.group(1).replace(r'\"', '"')
        config_path = config_path.replace("\\\\", "\\")
        machine_folder = Path(config_path).parent
        if not machine_folder.is_dir():
            raise AttackSnapshotError(
                "The VirtualBox VM machine folder is unavailable."
            )

        minimum_free_gb = current_app.config.get(
            "SNAPSHOT_MIN_FREE_GB",
            10,
        )
        if (
            isinstance(minimum_free_gb, bool)
            or not isinstance(minimum_free_gb, (int, float))
            or not math.isfinite(minimum_free_gb)
            or minimum_free_gb < 0
        ):
            raise AttackSnapshotError(
                "The configured minimum snapshot free space is invalid."
            )
        try:
            free_gb = shutil.disk_usage(machine_folder).free / (1024 ** 3)
        except OSError as error:
            raise AttackSnapshotError(
                "Could not check free space in the VirtualBox VM machine folder."
            ) from error
        if free_gb < minimum_free_gb:
            raise AttackSnapshotError(
                "Insufficient free disk space in the VirtualBox machine "
                f"folder ({free_gb:.2f} GB available; "
                f"{minimum_free_gb:.2f} GB required)."
            )

    @classmethod
    def _run_vbox(cls, *arguments):
        try:
            return VirtualBoxControl.run_vbox(arguments)
        except VMControlError as error:
            raise AttackSnapshotError(
                "A required VirtualBox command could not be completed."
            ) from error

    @classmethod
    def _run_vagrant(cls, target, *arguments):
        environment = dict(os.environ)
        if target.additional_targets is not None:
            environment["INFRASURE_ADDITIONAL_TARGETS"] = str(
                target.additional_targets
            )
        try:
            return VirtualBoxControl.run_vagrant(
                arguments,
                working_directory=target.lab_directory,
                environment=environment,
            )
        except VMControlError as error:
            raise AttackSnapshotError(
                "A required VirtualBox or Vagrant command could not be completed."
            ) from error
