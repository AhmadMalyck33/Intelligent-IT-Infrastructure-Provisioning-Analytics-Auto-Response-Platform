import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

from flask import current_app


class ManagedVMError(RuntimeError):
    pass


def start_managed_vm_provisioner():
    if platform.system() != "Windows":
        raise ManagedVMError(
            "The dashboard provisioner must run on the Windows VirtualBox host"
        )

    script_path = (
        Path(__file__).resolve().parents[3]
        / "infrastructure"
        / "multi-machine"
        / "Invoke-InfraSecureProvision.ps1"
    )
    if not script_path.is_file():
        raise ManagedVMError("The InfraSecure VM provisioner was not found")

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


def destroy_managed_vm(machine_name):
    if re.fullmatch(r"target(?:0[2-9]|[1-6][0-9]|70)", machine_name) is None:
        raise ManagedVMError("The Vagrant machine name is outside the lab allowlist")

    executable = (
        current_app.config.get("VAGRANT_EXECUTABLE")
        or shutil.which("vagrant")
    )
    if not executable and Path(
        r"C:\Program Files\Vagrant\bin\vagrant.exe"
    ).is_file():
        executable = r"C:\Program Files\Vagrant\bin\vagrant.exe"
    if not executable:
        raise ManagedVMError("Vagrant was not found on this host")

    lab_directory = (
        Path(current_app.config.get("VAGRANT_LAB_DIR"))
        if current_app.config.get("VAGRANT_LAB_DIR")
        else Path(__file__).resolve().parents[3]
        / "infrastructure"
        / "multi-machine"
    )
    machine_number = int(machine_name.removeprefix("target"))
    environment = dict(os.environ)
    environment["INFRASURE_ADDITIONAL_TARGETS"] = str(machine_number - 1)

    try:
        result = subprocess.run(
            [str(executable), "destroy", machine_name, "-f"],
            cwd=str(lab_directory),
            env=environment,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ManagedVMError("Vagrant could not destroy the selected VM") from error

    if result.returncode != 0:
        raise ManagedVMError(
            "Vagrant destroy failed for the selected project VM"
        )
