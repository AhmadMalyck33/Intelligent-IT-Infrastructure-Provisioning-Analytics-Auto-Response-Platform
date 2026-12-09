import subprocess
from pathlib import Path

import pytest

from app.services import managed_vm_service
from app.services.managed_vm_service import ManagedVMError


def test_destroy_managed_vm_invokes_only_named_target_in_lab_directory(
    app,
    monkeypatch,
    tmp_path,
):
    commands = []

    def fake_run(command, **kwargs):
        commands.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    app.config.update({
        "VAGRANT_EXECUTABLE": "vagrant-test",
        "VAGRANT_LAB_DIR": str(tmp_path),
    })
    monkeypatch.setattr(managed_vm_service.subprocess, "run", fake_run)

    with app.app_context():
        managed_vm_service.destroy_managed_vm("target03")

    command, options = commands[0]
    assert command == ["vagrant-test", "destroy", "target03", "-f"]
    assert options["cwd"] == str(tmp_path)
    assert options["env"]["INFRASURE_ADDITIONAL_TARGETS"] == "2"


@pytest.mark.parametrize("machine_name", ["target01", "target71", "../target02"])
def test_destroy_managed_vm_rejects_machine_outside_allowlist(app, machine_name):
    with app.app_context(), pytest.raises(ManagedVMError):
        managed_vm_service.destroy_managed_vm(machine_name)


def test_start_managed_vm_provisioner_opens_fixed_script_in_new_console(
    app,
    monkeypatch,
):
    launches = []

    def fake_popen(command, **kwargs):
        launches.append((command, kwargs))

    app.config["INFRASECURE_API_KEY"] = "test-api-key"
    monkeypatch.setattr(managed_vm_service.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        managed_vm_service.shutil,
        "which",
        lambda executable: "powershell.exe",
    )
    monkeypatch.setattr(
        managed_vm_service.Path,
        "is_file",
        lambda _path: True,
    )
    monkeypatch.setattr(
        managed_vm_service.subprocess,
        "CREATE_NEW_CONSOLE",
        0x10,
        raising=False,
    )
    monkeypatch.setattr(managed_vm_service.subprocess, "Popen", fake_popen)

    with app.app_context():
        managed_vm_service.start_managed_vm_provisioner()

    command, options = launches[0]
    assert command[:7] == [
        "powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NoExit",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ]
    assert command[-3:] == ["-RequestedTargetCount", "1", "-Provision"]
    provisioner_path = Path(command[7])
    assert provisioner_path.name == "Invoke-InfraSecureProvision.ps1"
    assert provisioner_path.parent.name == "multi-machine"
    assert provisioner_path.parent.parent.name == "infrastructure"
    assert options["cwd"].endswith(
        str(Path("infrastructure") / "multi-machine")
    )
    assert options["env"]["INFRASECURE_API_KEY"] == "test-api-key"
    assert options["creationflags"] == 0x10


def test_start_managed_vm_provisioner_rejects_non_windows_host(
    app,
    monkeypatch,
):
    monkeypatch.setattr(managed_vm_service.platform, "system", lambda: "Linux")

    with app.app_context(), pytest.raises(ManagedVMError, match="Windows"):
        managed_vm_service.start_managed_vm_provisioner()
