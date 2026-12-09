import subprocess

import pytest

from app.extensions import db
from app.models import RecoveryLog, System
from app.services.snapshot_recovery_service import (
    RecoveryApprovalRequired,
    RecoveryRequestError,
    SnapshotRecoveryService,
)


VM_UUID = "4f5b27ab-2ec4-4fdc-b41b-7f42812fbc23"
BASELINE_UUID = "c9373a4f-6141-4803-aa53-1ee18c2dc40a"
RUN_SNAPSHOT_UUID = "b5a2a3f4-d06f-47cd-9630-dd38df8bda32"


def create_recovery_system(machine_name="target03"):
    machine_number = int(machine_name.removeprefix("target"))
    hostname = f"infrasecure-{machine_name}"
    ip_address = f"192.168.56.{29 + machine_number}"
    vm_name = f"InfraSecure-{machine_name}"
    system = System(
        name=vm_name,
        hostname=hostname,
        ip_address=ip_address,
        os_type="Ubuntu 24.04 LTS",
        environment="lab",
        status="active",
        configuration_state={
            "managed_by": "infrasecure-provisioner",
            "provider": "virtualbox",
            "vm_name": vm_name,
            "vm_uuid": VM_UUID,
            "vagrant_machine": machine_name,
            "virtual_machine_state": "running",
            "guest_verified": True,
            "guest_hostname": hostname,
            "guest_ip_address": ip_address,
            "recovery_baseline_snapshot_name": (
                "InfraSecure-Recovery-Baseline"
            ),
            "recovery_baseline_snapshot_uuid": BASELINE_UUID,
        },
    )
    db.session.add(system)
    db.session.commit()
    return system


def patch_vm_commands(monkeypatch, machine_name="target03", include_run=True):
    machine_number = int(machine_name.removeprefix("target"))
    hostname = f"infrasecure-{machine_name}"
    ip_address = f"192.168.56.{29 + machine_number}"
    vm_name = f"InfraSecure-{machine_name}"
    calls = []
    marker_exists = False

    def run_vbox(*arguments):
        nonlocal marker_exists
        calls.append(("vbox", *arguments))
        if arguments[:1] == ("showvminfo",):
            output = f'VMState="poweroff"\nUUID="{VM_UUID}"\n'
        elif arguments[:2] == ("snapshot", vm_name):
            if "list" in arguments:
                output = (
                    'SnapshotName="InfraSecure-Recovery-Baseline"\n'
                    f'SnapshotUUID="{BASELINE_UUID}"\n'
                    'SnapshotName-1="A nested unrelated snapshot"\n'
                    'SnapshotUUID-1="f6beec4a-53b5-48c6-bc75-aee06601e1cf"\n'
                )
                if include_run:
                    output += (
                        'SnapshotName-1-1="InfraSecure-Attack-Run-91-01234567"\n'
                        f'SnapshotUUID-1-1="{RUN_SNAPSHOT_UUID}"\n'
                    )
            else:
                marker_exists = False
                output = "Snapshot restored\n"
        else:
            raise AssertionError(f"Unexpected VBoxManage arguments: {arguments}")
        return subprocess.CompletedProcess(arguments, 0, output, "")

    def run_vagrant(*arguments):
        nonlocal marker_exists
        calls.append(("vagrant", *arguments))
        if arguments[:2] == ("status", machine_name):
            output = f"123,{machine_name},state,poweroff\n"
        elif arguments[:2] == ("ssh", machine_name):
            command = arguments[3]
            if command == "hostnamectl --static":
                output = f"{hostname}\n"
            elif command == "ip -4 -o addr show":
                output = f"2: enp0s8 inet {ip_address}/24 scope global\n"
            elif command.startswith("test ! -e"):
                if marker_exists:
                    return subprocess.CompletedProcess(arguments, 1, "", "")
                output = ""
            elif command.startswith("printf "):
                marker_exists = True
                output = ""
            elif command.startswith("rm -f"):
                marker_exists = False
                output = ""
            else:
                raise AssertionError(f"Unexpected guest command: {command}")
        else:
            output = ""
        return subprocess.CompletedProcess(arguments, 0, output, "")

    monkeypatch.setattr(
        SnapshotRecoveryService,
        "_run_vbox",
        classmethod(lambda cls, *args: run_vbox(*args)),
    )
    monkeypatch.setattr(
        SnapshotRecoveryService,
        "_run_vagrant",
        classmethod(lambda cls, target, *args: run_vagrant(*args)),
    )
    return calls


def test_approved_restore_uses_target_registration_and_nested_snapshot_parser(
    app,
    monkeypatch,
):
    with app.app_context():
        system = create_recovery_system("target03")
        calls = patch_vm_commands(monkeypatch, "target03", include_run=True)

        phrase = "RESTORE InfraSecure-target03 FROM InfraSecure-Recovery-Baseline"
        recovery = SnapshotRecoveryService.execute_approved_restore(
            system.id,
            "InfraSecure-Recovery-Baseline",
            phrase,
            restore_to_baseline=True,
        )

        assert recovery.recovery_status == "completed"
        assert recovery.recovery_details["vm_name"] == "InfraSecure-target03"
        assert recovery.recovery_details["vagrant_machine"] == "target03"
        assert recovery.recovery_details["restore_to_baseline_explicit"] is True
        assert recovery.recovery_details["retained_attack_run_snapshots"] == [
            "InfraSecure-Attack-Run-91-01234567"
        ]
        assert recovery.recovery_details["restoration_executed"] is True
        assert recovery.recovery_details["post_restore_verified"] is True
        assert recovery.recovery_details["verification"] == {
            "vm_boot_verified": True,
            "expected_hostname_verified": True,
            "expected_private_ip_verified": True,
            "vagrant_ssh_reachable": True,
            "post_snapshot_marker_absent": True,
        }
        assert recovery.recovery_details["returned_to_powered_off_state"] is True
        assert (
            "vbox",
            "snapshot",
            "InfraSecure-target03",
            "restore",
            BASELINE_UUID,
        ) in calls
        assert (
            "vagrant",
            "status",
            "target03",
            "--machine-readable",
        ) in calls
        assert RecoveryLog.query.count() == 1


def test_retained_run_snapshot_blocks_restore_without_explicit_baseline_request(
    app,
    monkeypatch,
):
    with app.app_context():
        system = create_recovery_system("target03")
        calls = patch_vm_commands(monkeypatch, "target03", include_run=True)

        with pytest.raises(
            RecoveryRequestError,
            match="set restore_to_baseline=true",
        ):
            SnapshotRecoveryService.execute_approved_restore(
                system.id,
                "InfraSecure-Recovery-Baseline",
                "RESTORE InfraSecure-target03 FROM InfraSecure-Recovery-Baseline",
            )

        assert not any(
            call[:4] == ("vbox", "snapshot", "InfraSecure-target03", "restore")
            for call in calls
        )
        assert RecoveryLog.query.count() == 0


def test_baseline_restore_needs_no_override_when_no_run_snapshot_exists(
    app,
    monkeypatch,
):
    with app.app_context():
        system = create_recovery_system("target04")
        patch_vm_commands(monkeypatch, "target04", include_run=False)
        recovery = SnapshotRecoveryService.execute_approved_restore(
            system.id,
            "InfraSecure-Recovery-Baseline",
            "RESTORE InfraSecure-target04 FROM InfraSecure-Recovery-Baseline",
        )
        assert recovery.recovery_status == "completed"
        assert recovery.recovery_details["retained_attack_run_snapshots"] == []


def test_wrong_confirmation_is_rejected_before_vm_commands(app, monkeypatch):
    with app.app_context():
        system = create_recovery_system()
        monkeypatch.setattr(
            SnapshotRecoveryService,
            "_run_vbox",
            lambda *args: pytest.fail("VM inspection ran without approval"),
        )

        with pytest.raises(RecoveryApprovalRequired, match="target03"):
            SnapshotRecoveryService.execute_approved_restore(
                system.id,
                "InfraSecure-Recovery-Baseline",
                "yes",
            )

        assert RecoveryLog.query.count() == 0


def test_unapproved_snapshot_identifier_is_rejected(app, monkeypatch):
    with app.app_context():
        system = create_recovery_system()
        monkeypatch.setattr(
            SnapshotRecoveryService,
            "_run_vbox",
            lambda *args: pytest.fail("Unexpected snapshot was inspected"),
        )

        with pytest.raises(RecoveryRequestError, match="verified recovery baseline"):
            SnapshotRecoveryService.execute_approved_restore(
                system.id,
                "another-snapshot",
                "RESTORE InfraSecure-target03 FROM InfraSecure-Recovery-Baseline",
            )

        assert RecoveryLog.query.count() == 0


def test_unmanaged_system_is_rejected(app, monkeypatch):
    with app.app_context():
        system = create_recovery_system()
        system.configuration_state = {"vagrant_machine": "target03"}
        db.session.commit()
        monkeypatch.setattr(
            SnapshotRecoveryService,
            "_run_vbox",
            lambda *args: pytest.fail("VM inspection ran for an unmanaged system"),
        )

        with pytest.raises(RecoveryRequestError, match="managed lab VM"):
            SnapshotRecoveryService.execute_approved_restore(
                system.id,
                "InfraSecure-Recovery-Baseline",
                "RESTORE InfraSecure-target03 FROM InfraSecure-Recovery-Baseline",
            )


def test_registered_baseline_uuid_must_match_nested_snapshot_uuid(
    app,
    monkeypatch,
):
    with app.app_context():
        system = create_recovery_system()
        configuration = dict(system.configuration_state)
        configuration["recovery_baseline_snapshot_uuid"] = RUN_SNAPSHOT_UUID
        system.configuration_state = configuration
        db.session.commit()
        patch_vm_commands(monkeypatch, include_run=False)

        with pytest.raises(RecoveryRequestError, match="does not match"):
            SnapshotRecoveryService.execute_approved_restore(
                system.id,
                "InfraSecure-Recovery-Baseline",
                "RESTORE InfraSecure-target03 FROM InfraSecure-Recovery-Baseline",
            )


def test_restore_route_requires_loopback_and_exact_approval(client, app):
    with app.app_context():
        system = create_recovery_system()
        system_id = system.id

    payload = {
        "system_id": system_id,
        "snapshot_identifier": "InfraSecure-Recovery-Baseline",
        "approval_confirmation": "yes",
    }

    remote = client.post(
        "/api/recovery/restore-approved",
        json=payload,
        environ_base={"REMOTE_ADDR": "192.168.56.10"},
    )
    assert remote.status_code == 403

    missing_approval = client.post(
        "/api/recovery/restore-approved",
        json=payload,
    )
    assert missing_approval.status_code == 403
    assert RecoveryLog.query.count() == 0


def test_restore_route_validates_explicit_baseline_flag(client, app):
    with app.app_context():
        system = create_recovery_system()
        system_id = system.id

    response = client.post(
        "/api/recovery/restore-approved",
        json={
            "system_id": system_id,
            "snapshot_identifier": "InfraSecure-Recovery-Baseline",
            "approval_confirmation": (
                "RESTORE InfraSecure-target03 "
                "FROM InfraSecure-Recovery-Baseline"
            ),
            "restore_to_baseline": "true",
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "restore_to_baseline must be a boolean"
    assert RecoveryLog.query.count() == 0


def test_restore_route_explains_required_baseline_selection(
    client,
    app,
    monkeypatch,
):
    with app.app_context():
        system = create_recovery_system()
        system_id = system.id
        patch_vm_commands(monkeypatch, include_run=True)

    response = client.post(
        "/api/recovery/restore-approved",
        json={
            "system_id": system_id,
            "snapshot_identifier": "InfraSecure-Recovery-Baseline",
            "approval_confirmation": (
                "RESTORE InfraSecure-target03 "
                "FROM InfraSecure-Recovery-Baseline"
            ),
        },
    )
    assert response.status_code == 409
    assert response.get_json()["error"] == (
        "baseline_restore_confirmation_required"
    )
    assert "restore_to_baseline=true" in response.get_json()["message"]
    assert RecoveryLog.query.count() == 0
