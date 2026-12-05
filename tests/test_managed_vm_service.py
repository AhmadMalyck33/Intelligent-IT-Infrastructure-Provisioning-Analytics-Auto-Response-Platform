import subprocess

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
