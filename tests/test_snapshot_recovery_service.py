import subprocess

import pytest

from app.extensions import db
from app.models import RecoveryLog, System
from app.services.snapshot_recovery_service import (
    RecoveryApprovalRequired,
    RecoveryRequestError,
    SnapshotRecoveryService,
)


def create_recovery_system():
    system = System(
        name="InfraSecure-Recovery-Target02",
        hostname="infrasecure-target02",
        ip_address="192.168.56.31",
        os_type="Ubuntu 24.04 LTS",
        environment="lab",
        status="unknown",
        configuration_state={
            "provider": "VirtualBox",
            "vm_name": "InfraSecure-target02",
            "vagrant_machine": "target02",
            "role": "recovery_test_vm",
        },
    )
    db.session.add(system)
    db.session.commit()
    return system


def test_approved_restore_runs_snapshot_restore_and_verifies_guest(
    app,
    monkeypatch,
):
    with app.app_context():
        system = create_recovery_system()
        calls = []
        marker_exists = False

        def run_vbox(*arguments):
            nonlocal marker_exists
            calls.append(("vbox", *arguments))
            if arguments[:1] == ("showvminfo",):
                output = 'VMState="poweroff"\n'
            elif arguments[:2] == ("snapshot", "InfraSecure-target02"):
                if "list" in arguments:
                    output = (
                        'SnapshotName="InfraSecure-Recovery-Baseline"\n'
                        'SnapshotUUID="c9373a4f-6141-4803-aa53-1ee18c2dc40a"\n'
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
            if arguments[:2] == ("status", "target02"):
                output = "target02 poweroff (virtualbox)\n"
            elif arguments[:2] == ("ssh", "target02"):
                command = arguments[3]
                if command == "hostnamectl --static":
                    output = "infrasecure-target02\n"
                elif command == "ip -4 -o addr show":
                    output = "2: enp0s8 inet 192.168.56.31/24 scope global\n"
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
            classmethod(lambda cls, *args: run_vagrant(*args)),
        )

        recovery = SnapshotRecoveryService.execute_approved_restore(
            system.id,
            "InfraSecure-Recovery-Baseline",
            SnapshotRecoveryService.APPROVAL_PHRASE,
        )

        assert recovery.recovery_status == "completed"
        assert recovery.recovery_details["test_only"] is True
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
        assert marker_exists is False
        assert (
            "vbox",
            "snapshot",
            "InfraSecure-target02",
            "restore",
            "InfraSecure-Recovery-Baseline",
        ) in calls
        assert RecoveryLog.query.count() == 1


def test_wrong_confirmation_is_rejected_before_vm_commands(app, monkeypatch):
    with app.app_context():
        system = create_recovery_system()
        monkeypatch.setattr(
            SnapshotRecoveryService,
            "_run_vbox",
            lambda *args: pytest.fail("VM inspection ran without approval"),
        )

        with pytest.raises(RecoveryApprovalRequired):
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
                SnapshotRecoveryService.APPROVAL_PHRASE,
            )

        assert RecoveryLog.query.count() == 0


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
