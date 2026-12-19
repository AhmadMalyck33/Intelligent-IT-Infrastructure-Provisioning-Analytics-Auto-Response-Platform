import subprocess
from types import SimpleNamespace

import pytest

from app.services.vm_control import VMControlError, VirtualBoxControl


def test_snapshot_parser_pairs_nested_names_and_uuids():
    output = (
        'SnapshotName="root"\n'
        'SnapshotUUID="uuid-root"\n'
        'SnapshotName-1="child"\n'
        'SnapshotUUID-1="uuid-child"\n'
        'SnapshotName-1-1="nested child"\n'
        'SnapshotUUID-1-1="uuid-nested-child"\n'
        'SnapshotName-2="unpaired"\n'
    )

    assert VirtualBoxControl.parse_snapshot_list(output) == [
        {"name": "root", "uuid": "uuid-root", "index": ""},
        {"name": "child", "uuid": "uuid-child", "index": "1"},
        {
            "name": "nested child",
            "uuid": "uuid-nested-child",
            "index": "1-1",
        },
        {"name": "unpaired", "uuid": None, "index": "2"},
    ]


def test_vagrant_status_parser_reads_the_machine_readable_state():
    output = (
        "123,target02,provider-name,virtualbox\n"
        "123,target02,state,poweroff\n"
        "123,target03,state,running\n"
    )

    assert VirtualBoxControl.parse_vagrant_status(output, "target02") == (
        "poweroff"
    )
    assert VirtualBoxControl.parse_vagrant_status(output, "target04") is None


def test_virtualbox_command_uses_operation_specific_timeout(
    app,
    monkeypatch,
    tmp_path,
):
    captured = {}
    app.config.update({
        "VBOXMANAGE_EXECUTABLE": "VBoxManage-test",
        "VBOX_SNAPSHOT_TAKE_TIMEOUT_SECONDS": 321,
    })

    def fake_run(command, **kwargs):
        captured.update(command=command, **kwargs)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("app.services.vm_control.subprocess.run", fake_run)

    with app.app_context():
        VirtualBoxControl.run_vbox(
            ("snapshot", "vm", "take", "snapshot-name"),
            working_directory=tmp_path,
        )

    assert captured["timeout"] == 321
    assert captured["cwd"] == str(tmp_path)


def test_snapshot_list_treats_no_snapshots_as_an_empty_list(
    app,
    monkeypatch,
    tmp_path,
):
    app.config["VBOXMANAGE_EXECUTABLE"] = "VBoxManage-test"

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(
            command,
            1,
            stdout="",
            stderr="This machine does not have any snapshots",
        )

    monkeypatch.setattr("app.services.vm_control.subprocess.run", fake_run)

    with app.app_context():
        result = VirtualBoxControl.run_vbox(
            ("snapshot", "vm", "list", "--machinereadable"),
            working_directory=tmp_path,
        )

    assert result.returncode == 0
    assert VirtualBoxControl.parse_snapshot_list(result.stdout) == []


def test_snapshot_list_accepts_no_snapshots_on_stdout(
    app,
    monkeypatch,
    tmp_path,
):
    app.config["VBOXMANAGE_EXECUTABLE"] = "VBoxManage-test"

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(
            command,
            1,
            stdout="This machine does not have any snapshots\n",
            stderr="",
        )

    monkeypatch.setattr("app.services.vm_control.subprocess.run", fake_run)

    with app.app_context():
        result = VirtualBoxControl.run_vbox(
            ("snapshot", "vm", "list", "--machinereadable"),
            working_directory=tmp_path,
        )

    assert result.returncode == 0
    assert VirtualBoxControl.parse_snapshot_list(result.stdout) == []


def test_snapshot_list_still_raises_for_other_errors(
    app,
    monkeypatch,
    tmp_path,
):
    app.config["VBOXMANAGE_EXECUTABLE"] = "VBoxManage-test"

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(
            command,
            1,
            stdout="",
            stderr="Could not read the snapshot tree",
        )

    monkeypatch.setattr("app.services.vm_control.subprocess.run", fake_run)

    with app.app_context(), pytest.raises(VMControlError):
        VirtualBoxControl.run_vbox(
            ("snapshot", "vm", "list", "--machinereadable"),
            working_directory=tmp_path,
        )


def test_vm_control_logs_only_stderr_tail_and_keeps_error_generic(
    app,
    monkeypatch,
    caplog,
):
    stderr = "prefix-" + ("x" * 1200)
    app.config["VAGRANT_EXECUTABLE"] = "vagrant-test"

    def fake_run(command, **kwargs):
        return SimpleNamespace(returncode=1, stderr=stderr)

    monkeypatch.setattr("app.services.vm_control.subprocess.run", fake_run)

    with app.app_context(), pytest.raises(VMControlError) as error:
        VirtualBoxControl.run_vagrant(
            ("up", "target02", "--no-provision"),
        )

    assert stderr[-1000:] in caplog.text
    assert "prefix-" not in caplog.text
    assert stderr not in str(error.value)
