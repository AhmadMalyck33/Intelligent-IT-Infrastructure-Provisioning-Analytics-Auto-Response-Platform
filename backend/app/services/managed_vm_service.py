import os
import re
import shutil
import subprocess
from pathlib import Path

from flask import current_app


class ManagedVMError(RuntimeError):
    pass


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
