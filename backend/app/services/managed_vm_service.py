import hashlib
import hmac
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

from flask import current_app

from app.models import AttackRun, RecoveryLog
from app.services.vm_control import VMControlError, VirtualBoxControl


REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
PROVISIONER_SCRIPT_PATH = (
    REPOSITORY_ROOT
    / "infrastructure"
    / "multi-machine"
    / "Invoke-InfraSecureProvision.ps1"
)
PROVISIONER_HELPERS_PATH = (
    REPOSITORY_ROOT
    / "infrastructure"
    / "multi-machine"
    / "ProvisioningHelpers.psm1"
)
PROVISIONER_SHA256_PATH = (
    REPOSITORY_ROOT
    / "infrastructure"
    / "multi-machine"
    / "provisioner.sha256"
)


class ManagedVMError(RuntimeError):
    pass


class ManagedVMConflict(ManagedVMError):
    def __init__(self, message, plan):
        super().__init__(message)
        self.plan = plan


def _provisioner_sha256(script_bytes, helpers_bytes):
    normalized_script = script_bytes.replace(b"\r\n", b"\n")
    normalized_helpers = helpers_bytes.replace(b"\r\n", b"\n")
    contents = (
        b"Invoke-InfraSecureProvision.ps1\0"
        + normalized_script
        + b"\0ProvisioningHelpers.psm1\0"
        + normalized_helpers
    )
    return hashlib.sha256(contents).hexdigest()


def _verify_provisioner_integrity():
    if (
        not PROVISIONER_SCRIPT_PATH.is_file()
        or not PROVISIONER_HELPERS_PATH.is_file()
    ):
        raise ManagedVMError(
            "The InfraSecure VM provisioner or helper module was not found"
        )

    try:
        expected_digest = PROVISIONER_SHA256_PATH.read_text(
            encoding="ascii"
        ).strip()
        if re.fullmatch(r"[a-fA-F0-9]{64}", expected_digest) is None:
            raise ManagedVMError(
                "The InfraSecure VM provisioner checksum is invalid"
            )
        actual_digest = _provisioner_sha256(
            PROVISIONER_SCRIPT_PATH.read_bytes(),
            PROVISIONER_HELPERS_PATH.read_bytes(),
        )
    except OSError as error:
        raise ManagedVMError(
            "The InfraSecure VM provisioner integrity check could not be completed"
        ) from error

    if not hmac.compare_digest(actual_digest, expected_digest.lower()):
        raise ManagedVMError(
            "The InfraSecure VM provisioner failed its integrity check"
        )


def start_managed_vm_provisioner():
    if platform.system() != "Windows":
        raise ManagedVMError(
            "The dashboard provisioner must run on the Windows VirtualBox host"
        )

    _verify_provisioner_integrity()
    script_path = PROVISIONER_SCRIPT_PATH

    executable = shutil.which("powershell.exe") or shutil.which("powershell")
    if not executable:
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        candidate = (
            Path(system_root)
            / "System32"
            / "WindowsPowerShell"
            / "v1.0"
            / "powershell.exe"
        )
        if candidate.is_file():
            executable = str(candidate)
    if not executable:
        raise ManagedVMError("Windows PowerShell was not found on this host")

    api_key = current_app.config.get("INFRASECURE_API_KEY")
    if not isinstance(api_key, str) or not api_key.strip():
        raise ManagedVMError("The provisioner API key is not configured")

    environment = dict(os.environ)
    environment["INFRASECURE_API_KEY"] = api_key
    command = [
        executable,
        "-NoLogo",
        "-NoProfile",
        "-NoExit",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script_path),
        "-RequestedTargetCount",
        "1",
        "-Provision",
    ]

    try:
        subprocess.Popen(
            command,
            cwd=str(script_path.parent),
            env=environment,
            creationflags=subprocess.CREATE_NEW_CONSOLE,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ManagedVMError(
            "Windows PowerShell could not open the VM provisioner"
        ) from error


def inspect_managed_vm_destruction(system, force_discard_evidence=False):
    if not isinstance(force_discard_evidence, bool):
        raise ManagedVMError("force_discard_evidence must be a boolean")

    configuration = system.configuration_state
    if not isinstance(configuration, dict):
        configuration = {}
    machine_name = configuration.get("vagrant_machine")
    if (
        not isinstance(machine_name, str)
        or re.fullmatch(r"target(?:0[2-9]|[1-6][0-9]|70)", machine_name)
        is None
    ):
        raise ManagedVMError("The Vagrant machine name is outside the lab allowlist")

    vm_name = f"InfraSecure-{machine_name}"
    expected_uuid = configuration.get("vm_uuid")
    checks = []

    def add_check(name, passed, message, status=None):
        if status is None:
            status = "succeeded" if passed else "failed"
        checks.append({
            "name": name,
            "status": status,
            "passed": bool(passed),
            "message": message,
        })

    observed_uuid = None
    vm_state = None
    identity_verified = False
    if (
        isinstance(expected_uuid, str)
        and re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            expected_uuid,
        )
    ):
        try:
            vm_info = VirtualBoxControl.run_vbox((
                "showvminfo",
                vm_name,
                "--machinereadable",
            )).stdout
        except VMControlError:
            add_check(
                "virtualbox-identity",
                False,
                "VBoxManage could not verify the registered VM.",
            )
        else:
            uuid_match = re.search(r'^UUID="([^"]+)"$', vm_info, re.MULTILINE)
            state_match = re.search(
                r'^VMState="([^"]+)"$',
                vm_info,
                re.MULTILINE,
            )
            observed_uuid = (
                uuid_match.group(1)
                if uuid_match is not None
                else None
            )
            vm_state = (
                state_match.group(1)
                if state_match is not None
                else None
            )
            identity_verified = (
                observed_uuid is not None
                and observed_uuid.lower() == expected_uuid.lower()
            )
            add_check(
                "virtualbox-identity",
                identity_verified,
                (
                    "VirtualBox VM UUID matches the registered UUID."
                    if identity_verified
                    else "VirtualBox VM is missing or its UUID does not match the registered UUID."
                ),
            )
    else:
        add_check(
            "virtualbox-identity",
            False,
            "The registered VM UUID is missing or invalid.",
        )

    running_recoveries = RecoveryLog.query.filter_by(
        system_id=system.id,
        recovery_status="running",
    ).all()
    add_check(
        "running-recovery",
        not running_recoveries,
        (
            "No recovery operation is running."
            if not running_recoveries
            else "Running recovery record(s): "
            + ", ".join(str(item.id) for item in running_recoveries)
        ),
    )

    running_attack_runs = AttackRun.query.filter_by(
        system_id=system.id,
        execution_status="running",
    ).all()
    add_check(
        "running-attack",
        not running_attack_runs,
        (
            "No attack run is running."
            if not running_attack_runs
            else "Running attack run(s): "
            + ", ".join(str(item.id) for item in running_attack_runs)
        ),
    )

    retained_snapshots = []
    snapshot_inventory_available = False
    if identity_verified:
        try:
            snapshot_output = VirtualBoxControl.run_vbox((
                "snapshot",
                vm_name,
                "list",
                "--machinereadable",
            )).stdout
        except VMControlError:
            add_check(
                "snapshot-inventory",
                False,
                "VirtualBox could not inspect the VM snapshot inventory.",
            )
        else:
            snapshot_inventory_available = True
            retained_snapshots = sorted({
                snapshot["name"]
                for snapshot in VirtualBoxControl.parse_snapshot_list(
                    snapshot_output
                )
                if snapshot["name"].startswith("InfraSecure-Attack-Run-")
            })
            add_check(
                "snapshot-inventory",
                True,
                "VirtualBox snapshot inventory was read successfully.",
            )
    else:
        add_check(
            "snapshot-inventory",
            False,
            "Snapshot inspection was skipped because VM identity was not verified.",
            status="skipped",
        )

    if not snapshot_inventory_available:
        add_check(
            "retained-evidence-snapshots",
            False,
            "Retained evidence snapshots could not be verified.",
            status="skipped",
        )
    elif retained_snapshots and not force_discard_evidence:
        add_check(
            "retained-evidence-snapshots",
            False,
            "Retained evidence snapshots require explicit discard: "
            + ", ".join(retained_snapshots),
        )
    elif retained_snapshots:
        add_check(
            "retained-evidence-snapshots",
            True,
            "Explicitly approved for discard: "
            + ", ".join(retained_snapshots),
        )
    else:
        add_check(
            "retained-evidence-snapshots",
            True,
            "No retained evidence snapshots were found.",
        )

    can_destroy = all(check["passed"] for check in checks)
    return {
        "machine_name": machine_name,
        "vm_name": vm_name,
        "expected_vm_uuid": expected_uuid,
        "observed_vm_uuid": observed_uuid,
        "vm_state": vm_state,
        "retained_evidence_snapshots": retained_snapshots,
        "running_recovery_ids": [item.id for item in running_recoveries],
        "running_attack_run_ids": [item.id for item in running_attack_runs],
        "force_discard_evidence": force_discard_evidence,
        "can_destroy": can_destroy,
        "checks": checks,
        "would_destroy": {
            "machine_name": machine_name,
            "virtualbox_name": vm_name,
            "vm_uuid": observed_uuid,
            "virtual_disk": True,
            "retained_evidence_snapshots": retained_snapshots,
        },
    }


def destroy_managed_vm(
    system,
    force_discard_evidence=False,
    checks_callback=None,
):
    plan = inspect_managed_vm_destruction(
        system,
        force_discard_evidence=force_discard_evidence,
    )
    if checks_callback is not None:
        checks_callback(plan)
    if not plan["can_destroy"]:
        raise ManagedVMConflict(
            "VM destruction preflight checks did not pass.",
            plan,
        )

    machine_name = plan["machine_name"]
    lab_directory = (
        Path(current_app.config.get("VAGRANT_LAB_DIR"))
        if current_app.config.get("VAGRANT_LAB_DIR")
        else REPOSITORY_ROOT / "infrastructure" / "multi-machine"
    )
    machine_number = int(machine_name.removeprefix("target"))
    environment = dict(os.environ)
    environment["INFRASURE_ADDITIONAL_TARGETS"] = str(machine_number - 1)

    try:
        VirtualBoxControl.run_vagrant(
            ("destroy", machine_name, "-f"),
            working_directory=lab_directory,
            environment=environment,
        )
    except VMControlError as error:
        raise ManagedVMError("Vagrant could not destroy the selected VM") from error
    return plan
