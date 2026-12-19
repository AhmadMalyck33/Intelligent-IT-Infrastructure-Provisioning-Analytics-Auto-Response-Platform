import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.extensions import db
from app.models import System
from app.services import managed_vm_service
from app.services.managed_vm_service import ManagedVMError
from app.services.vm_control import VirtualBoxControl


def test_provisioner_checksum_normalizes_windows_line_endings():
    lf_script = b"first line\nsecond line\n"
    crlf_script = lf_script.replace(b"\n", b"\r\n")
    lf_helpers = b"helper line\n"
    crlf_helpers = lf_helpers.replace(b"\n", b"\r\n")

    assert (
        managed_vm_service._provisioner_sha256(lf_script, lf_helpers)
        == managed_vm_service._provisioner_sha256(crlf_script, crlf_helpers)
    )


def test_provisioner_integrity_covers_helper_module(monkeypatch, tmp_path):
    script_path = tmp_path / "Invoke-InfraSecureProvision.ps1"
    helpers_path = tmp_path / "ProvisioningHelpers.psm1"
    checksum_path = tmp_path / "provisioner.sha256"
    script_bytes = b"Start-Provisioning\n"
    helpers_bytes = b"function Invoke-Helper {}\n"
    script_path.write_bytes(script_bytes)
    helpers_path.write_bytes(helpers_bytes)
    checksum_path.write_text(
        managed_vm_service._provisioner_sha256(
            script_bytes,
            helpers_bytes,
        ),
        encoding="ascii",
    )
    monkeypatch.setattr(
        managed_vm_service,
        "PROVISIONER_SCRIPT_PATH",
        script_path,
    )
    monkeypatch.setattr(
        managed_vm_service,
        "PROVISIONER_HELPERS_PATH",
        helpers_path,
    )
    monkeypatch.setattr(
        managed_vm_service,
        "PROVISIONER_SHA256_PATH",
        checksum_path,
    )

    managed_vm_service._verify_provisioner_integrity()

    helpers_path.write_bytes(b"function Invoke-Helper { Start-Process }\n")
    with pytest.raises(ManagedVMError, match="integrity check"):
        managed_vm_service._verify_provisioner_integrity()


def test_destroy_managed_vm_invokes_only_named_target_in_lab_directory(
    app,
    monkeypatch,
    tmp_path,
):
    commands = []

    vm_uuid = "ab013b6b-8465-4c3b-a1f2-2b9f30fcf803"
    system = System(
        name="managed-target03",
        configuration_state={
            "vagrant_machine": "target03",
            "vm_uuid": vm_uuid,
        },
    )

    def fake_run_vbox(arguments, **kwargs):
        if arguments[0] == "showvminfo":
            output = f'UUID="{vm_uuid}"\nVMState="running"\n'
        else:
            output = ""
        return subprocess.CompletedProcess(arguments, 0, stdout=output, stderr="")

    def fake_run_vagrant(arguments, **kwargs):
        commands.append((arguments, kwargs))

    app.config.update({
        "VAGRANT_EXECUTABLE": "vagrant-test",
        "VAGRANT_LAB_DIR": str(tmp_path),
    })
    monkeypatch.setattr(VirtualBoxControl, "run_vbox", fake_run_vbox)
    monkeypatch.setattr(VirtualBoxControl, "run_vagrant", fake_run_vagrant)

    with app.app_context():
        db.session.add(system)
        db.session.flush()
        managed_vm_service.destroy_managed_vm(system)

    arguments, options = commands[0]
    assert arguments == ("destroy", "target03", "-f")
    assert options["working_directory"] == tmp_path
    assert options["environment"]["INFRASURE_ADDITIONAL_TARGETS"] == "2"
    assert len(commands) == 1


@pytest.mark.parametrize("machine_name", ["target01", "target71", "../target02"])
def test_destroy_managed_vm_rejects_machine_outside_allowlist(app, machine_name):
    system = SimpleNamespace(
        id=1,
        configuration_state={"vagrant_machine": machine_name},
    )
    with app.app_context(), pytest.raises(ManagedVMError):
        managed_vm_service.destroy_managed_vm(system)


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
    assert "test-api-key" not in command
    assert options["creationflags"] == 0x10


def test_start_managed_vm_provisioner_surfaces_process_launch_failure(
    app,
    monkeypatch,
):
    def fail_to_launch(*_args, **_kwargs):
        raise OSError("private executable path")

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
    monkeypatch.setattr(
        managed_vm_service.subprocess,
        "Popen",
        fail_to_launch,
    )

    with app.app_context(), pytest.raises(
        ManagedVMError,
        match="could not open",
    ):
        managed_vm_service.start_managed_vm_provisioner()


def test_start_managed_vm_provisioner_rejects_non_windows_host(
    app,
    monkeypatch,
):
    monkeypatch.setattr(managed_vm_service.platform, "system", lambda: "Linux")

    with app.app_context(), pytest.raises(ManagedVMError, match="Windows"):
        managed_vm_service.start_managed_vm_provisioner()


def test_start_managed_vm_provisioner_refuses_checksum_mismatch(
    app,
    monkeypatch,
    tmp_path,
):
    launches = []
    checksum_path = tmp_path / "provisioner.sha256"
    checksum_path.write_text("0" * 64, encoding="ascii")

    monkeypatch.setattr(managed_vm_service.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        managed_vm_service,
        "PROVISIONER_SHA256_PATH",
        checksum_path,
    )
    monkeypatch.setattr(
        managed_vm_service.subprocess,
        "Popen",
        lambda *args, **kwargs: launches.append((args, kwargs)),
    )

    with app.app_context(), pytest.raises(ManagedVMError, match="integrity check"):
        managed_vm_service.start_managed_vm_provisioner()

    assert launches == []
