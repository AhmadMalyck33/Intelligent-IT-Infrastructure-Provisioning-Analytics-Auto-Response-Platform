from types import SimpleNamespace

import pytest

from app.extensions import db
from app.models import AttackRun, RecoveryLog, System
from app.services.attack_run_snapshot_service import (
    AttackRunSnapshotService,
    AttackSnapshotError,
)


def create_recovery_context():
    system = System(
        name="Snapshot-Test-Target",
        hostname="infrasecure-target03",
        ip_address="192.168.56.32",
        environment="lab",
        status="active",
    )
    db.session.add(system)
    db.session.commit()

    attack_run = AttackRun(
        system_id=system.id,
        technique_id="T1059.004",
        technique_name="Unix Shell",
        attack_name="Snapshot test",
        test_name="snapshot_test",
        execution_status="running",
    )
    db.session.add(attack_run)
    db.session.commit()

    recovery = RecoveryLog(
        system_id=system.id,
        attack_run_id=attack_run.id,
        recovery_type="ATTACK_SIMULATION_SNAPSHOT",
        snapshot_identifier=f"InfraSecure-Attack-Run-{attack_run.id}",
        recovery_method="Per-run VirtualBox snapshot restore",
        recovery_status="running",
        recovery_details={"snapshot_retained": True},
    )
    db.session.add(recovery)
    db.session.commit()

    target = SimpleNamespace(
        machine_name="target03",
        virtualbox_name="InfraSecure-target03",
        expected_vm_uuid=None,
    )
    context = {
        "target": target,
        "recovery": recovery,
        "snapshot_name": recovery.snapshot_identifier,
        "snapshot_uuid": "snapshot-test-uuid",
        "snapshot_created": True,
        "restoration_executed": False,
    }
    return context


def test_saved_target_is_resumed_then_halted_for_snapshot(
    app,
    monkeypatch,
):
    with app.app_context():
        system = System(
            name="Saved-Snapshot-Test-Target",
            hostname="infrasecure-target05",
            ip_address="192.168.56.34",
            environment="lab",
            status="active",
        )
        db.session.add(system)
        db.session.commit()
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="T1548.003",
            technique_name="Sudo and Sudo Caching",
            attack_name="Saved snapshot test",
            test_name="test_sudo_timestamp_cleanup",
            execution_status="running",
            execution_id="abcdef0123456789abcdef0123456789",
        )
        db.session.add(attack_run)
        db.session.commit()

        target = SimpleNamespace(
            machine_name="target05",
            virtualbox_name="InfraSecure-target05",
            expected_vm_uuid="test-uuid",
            hostname="infrasecure-target05",
            ip_address="192.168.56.34",
        )
        operations = []

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(lambda cls, target: ("saved", "test-uuid")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_vagrant_state",
            classmethod(lambda cls, target: "saved"),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_require_vm_state",
            classmethod(lambda cls, target, expected: None),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_list_snapshots",
            classmethod(lambda cls, target: []),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_check_snapshot_disk_space",
            classmethod(lambda cls, target: None),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_find_snapshot_uuid",
            classmethod(lambda cls, target, name: "snapshot-uuid"),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_verify_guest",
            classmethod(lambda cls, target: None),
        )

        def fake_run_vagrant(cls, target, *arguments):
            operations.append(("vagrant", arguments))
            return SimpleNamespace(stdout="")

        def fake_run_vbox(cls, *arguments):
            operations.append(("vbox", arguments))
            return SimpleNamespace(stdout="")

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vagrant",
            classmethod(fake_run_vagrant),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            classmethod(fake_run_vbox),
        )

        context = AttackRunSnapshotService.begin_for_attack(
            system,
            attack_run,
            target,
        )

        assert operations[:3] == [
            ("vagrant", ("up", "target05", "--no-provision")),
            ("vagrant", ("halt", "target05")),
            (
                "vbox",
                (
                    "snapshot",
                    "InfraSecure-target05",
                    "take",
                    context["snapshot_name"],
                    "--description",
                    f"Baseline before controlled attack run {attack_run.id}",
                ),
            ),
        ]
        assert context["original_vm_state"] == "saved"


def test_running_target_is_halted_for_a_cold_snapshot(
    app,
    monkeypatch,
):
    with app.app_context():
        system = System(
            name="Snapshot-Test-Target",
            hostname="infrasecure-target03",
            ip_address="192.168.56.32",
            environment="lab",
            status="active",
        )
        db.session.add(system)
        db.session.commit()
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="T1059.004",
            technique_name="Unix Shell",
            attack_name="Cold snapshot test",
            test_name="cold_snapshot_test",
            execution_status="running",
            execution_id="0123456789abcdef0123456789abcdef",
        )
        db.session.add(attack_run)
        db.session.commit()

        target = SimpleNamespace(
            machine_name="target03",
            virtualbox_name="InfraSecure-target03",
            expected_vm_uuid="test-uuid",
            hostname="infrasecure-target03",
            ip_address="192.168.56.32",
        )
        operations = []
        preflight_steps = []

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(lambda cls, target: ("running", "test-uuid")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_vagrant_state",
            classmethod(lambda cls, target: "running"),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_require_vm_state",
            classmethod(lambda cls, target, expected: None),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_list_snapshots",
            classmethod(
                lambda cls, target: (
                    preflight_steps.append("snapshot-list") or []
                )
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_check_snapshot_disk_space",
            classmethod(
                lambda cls, target: preflight_steps.append("disk-space")
            ),
        )
        def fake_run_vbox(cls, *arguments):
            operations.append(("vbox", arguments))
            return SimpleNamespace(stdout="")

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            classmethod(fake_run_vbox),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_find_snapshot_uuid",
            classmethod(lambda cls, target, name: "snapshot-uuid"),
        )

        def fake_run_vagrant(cls, target, *arguments):
            operations.append(("vagrant", arguments))
            return SimpleNamespace(stdout="")

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vagrant",
            classmethod(fake_run_vagrant),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_verify_guest",
            classmethod(lambda cls, target: None),
        )

        context = AttackRunSnapshotService.begin_for_attack(
            system,
            attack_run,
            target,
        )

        assert context["snapshot_includes_memory"] is False
        assert operations[0] == ("vagrant", ("halt", "target03"))
        assert operations[1][0] == "vbox"
        assert operations[1][1][:4] == (
            "snapshot",
            "InfraSecure-target03",
            "take",
            context["snapshot_name"],
        )
        assert context["snapshot_name"] == (
            f"InfraSecure-Attack-Run-{attack_run.id}-01234567"
        )
        assert preflight_steps == ["snapshot-list", "disk-space"]
        assert "--live" not in operations[1][1]
        assert operations[2] == (
            "vagrant",
            ("up", "target03", "--no-provision"),
        )
        assert operations[3][0:1] == ("vagrant",)
        assert operations[3][1][0:3] == ("ssh", "target03", "-c")
        assert "test ! -e " in operations[3][1][-1]
        assert "&& touch " in operations[3][1][-1]
        assert (
            context["recovery"].recovery_details["snapshot_includes_memory"]
            is False
        )


def test_intermediate_vm_state_is_not_reported_as_verified_cleanup(
    app,
    monkeypatch,
):
    with app.app_context():
        system = System(
            name="Snapshot-Test-Target",
            hostname="infrasecure-target03",
            ip_address="192.168.56.32",
            environment="lab",
            status="active",
        )
        db.session.add(system)
        db.session.commit()
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="T1059.004",
            technique_name="Unix Shell",
            attack_name="Snapshot setup failure",
            test_name="snapshot_setup_failure",
            execution_status="running",
            execution_id="abcdef0123456789abcdef0123456789",
        )
        db.session.add(attack_run)
        db.session.commit()

        target = SimpleNamespace(
            machine_name="target03",
            virtualbox_name="InfraSecure-target03",
            expected_vm_uuid="test-uuid",
        )
        inspected_states = iter(
            [
                ("running", "test-uuid"),
                ("livesnapshotting", "test-uuid"),
                ("livesnapshotting", "test-uuid"),
            ]
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(
                lambda cls, target: next(inspected_states)
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_vagrant_state",
            classmethod(lambda cls, target: "running"),
        )

        def fake_run_vagrant(cls, target, *arguments):
            return SimpleNamespace(stdout="")

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vagrant",
            classmethod(fake_run_vagrant),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_require_vm_state",
            classmethod(lambda cls, target, expected: None),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_list_snapshots",
            classmethod(lambda cls, target: []),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_check_snapshot_disk_space",
            classmethod(lambda cls, target: None),
        )
        def fail_snapshot(cls, *arguments):
            raise AttackSnapshotError("Snapshot operation timed out.")

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            classmethod(fail_snapshot),
        )

        with pytest.raises(
            AttackSnapshotError,
            match="pre-simulation snapshot could not be verified",
        ) as error:
            AttackRunSnapshotService.begin_for_attack(
                system,
                attack_run,
                target,
            )

        recovery = db.session.get(RecoveryLog, error.value.recovery_id)
        assert recovery.recovery_status == "failed"
        assert recovery.recovery_details["cleanup_verified"] is False
        assert recovery.recovery_details["post_restore_verified"] is False
        assert recovery.recovery_details["restoration_executed"] is False
        assert recovery.recovery_details["snapshot_retained"] is None
        assert recovery.recovery_details["snapshot_creation_uncertain"] is True
        assert recovery.recovery_details["vm_state_after_failure"] == (
            "livesnapshotting"
        )


def test_snapshot_name_collision_stops_before_creating_recovery_record(
    app,
    monkeypatch,
):
    with app.app_context():
        system = System(
            name="Snapshot-Test-Target",
            hostname="infrasecure-target03",
            ip_address="192.168.56.32",
            environment="lab",
            status="active",
        )
        db.session.add(system)
        db.session.commit()
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="T1059.004",
            technique_name="Unix Shell",
            attack_name="Snapshot collision test",
            test_name="snapshot_collision_test",
            execution_status="running",
            execution_id="0123456789abcdef0123456789abcdef",
        )
        db.session.add(attack_run)
        db.session.commit()
        target = SimpleNamespace(
            machine_name="target03",
            virtualbox_name="InfraSecure-target03",
            expected_vm_uuid="test-uuid",
        )
        snapshot_name = (
            f"InfraSecure-Attack-Run-{attack_run.id}-01234567"
        )
        commands = []

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(lambda cls, target: ("poweroff", "test-uuid")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_vagrant_state",
            classmethod(lambda cls, target: "poweroff"),
        )

        def fake_run_vbox(cls, *arguments):
            commands.append(arguments)
            return SimpleNamespace(
                stdout=(
                    f'SnapshotName-1-1="{snapshot_name}"\n'
                    'SnapshotUUID-1-1="existing-snapshot-uuid"\n'
                )
            )

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            classmethod(fake_run_vbox),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_check_snapshot_disk_space",
            classmethod(
                lambda cls, target: pytest.fail(
                    "Disk checks must not run after a name collision"
                )
            ),
        )

        with pytest.raises(AttackSnapshotError, match="already exists"):
            AttackRunSnapshotService.begin_for_attack(
                system,
                attack_run,
                target,
            )

        assert commands == [
            (
                "snapshot",
                "InfraSecure-target03",
                "list",
                "--machinereadable",
            )
        ]
        assert RecoveryLog.query.count() == 0


def test_insufficient_machine_folder_space_is_a_snapshot_error(
    app,
    monkeypatch,
    tmp_path,
):
    from app.services.attack_simulation_service import AttackSimulationService

    target = SimpleNamespace(virtualbox_name="InfraSecure-target03")
    config_file = tmp_path / "target03.vbox"
    checked_paths = []
    monkeypatch.setattr(
        AttackRunSnapshotService,
        "_run_vbox",
        classmethod(
            lambda cls, *arguments: SimpleNamespace(
                stdout=f'CfgFile="{config_file}"\n'
            )
        ),
    )
    monkeypatch.setattr(
        "app.services.attack_run_snapshot_service.shutil.disk_usage",
        lambda path: (
            checked_paths.append(path)
            or SimpleNamespace(free=9 * (1024 ** 3))
        ),
    )
    app.config["SNAPSHOT_MIN_FREE_GB"] = 10

    with app.app_context():
        with pytest.raises(
            AttackSnapshotError,
            match="Insufficient free disk space",
        ) as error:
            AttackRunSnapshotService._check_snapshot_disk_space(target)

    assert AttackSimulationService._failure_reason(error.value, "snapshot") == (
        "snapshot_error"
    )
    assert checked_paths == [tmp_path]


def test_snapshot_uuid_is_found_in_nested_snapshot_tree(app, monkeypatch):
    target = SimpleNamespace(virtualbox_name="InfraSecure-target03")
    snapshot_list = (
        'SnapshotName="InfraSecure-Attack-Run-17"\n'
        'SnapshotUUID="snapshot-17"\n'
        'SnapshotName-1="InfraSecure-Attack-Run-21"\n'
        'SnapshotUUID-1="snapshot-21"\n'
        'SnapshotName-1-1="InfraSecure-Attack-Run-22"\n'
        'SnapshotUUID-1-1="snapshot-22"\n'
    )
    monkeypatch.setattr(
        AttackRunSnapshotService,
        "_run_vbox",
        classmethod(
            lambda cls, *arguments: SimpleNamespace(stdout=snapshot_list)
        ),
    )

    with app.app_context():
        snapshot_uuid = AttackRunSnapshotService._find_snapshot_uuid(
            target,
            "InfraSecure-Attack-Run-22",
        )

    assert snapshot_uuid == "snapshot-22"


def test_restore_retains_snapshot_when_hec_does_not_acknowledge(
    app,
    monkeypatch,
):
    operations = []
    with app.app_context():
        context = create_recovery_context()
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_snapshot",
            staticmethod(
                lambda context, verify_marker: operations.append("restore")
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_power_state",
            staticmethod(lambda context: operations.append("power_state")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            staticmethod(lambda *args: operations.append("delete_snapshot")),
        )

        recovery = AttackRunSnapshotService.restore_after_attack(
            context,
            {
                "status": "failed",
                "acknowledged": 0,
                "total": 1,
            },
        )

        assert operations == ["restore", "power_state"]
        assert recovery.recovery_status == "completed"
        assert recovery.recovery_details["snapshot_retained"] is True
        assert recovery.recovery_details["post_restore_verified"] is True
        assert recovery.recovery_details["splunk_delivery_status"] == "failed"


def test_restore_retains_snapshot_when_delivery_ack_lacks_action_evidence(
    app,
    monkeypatch,
):
    operations = []
    with app.app_context():
        context = create_recovery_context()
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_snapshot",
            staticmethod(
                lambda context, verify_marker: operations.append("restore")
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_power_state",
            staticmethod(lambda context: operations.append("power_state")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            staticmethod(lambda *args: operations.append("delete_snapshot")),
        )

        recovery = AttackRunSnapshotService.restore_after_attack(
            context,
            {
                "status": "acknowledged",
                "acknowledged": 1,
                "total": 1,
                "evidence_verified": False,
            },
        )

        assert operations == ["restore", "power_state"]
        assert recovery.recovery_status == "completed"
        assert recovery.recovery_details["snapshot_retained"] is True
        assert recovery.recovery_details["evidence_verified"] is False
        assert recovery.recovery_details["snapshot_retained_reason"] == (
            "evidence_not_verified"
        )


def test_acknowledged_hec_deletes_snapshot_only_after_power_state_restore(
    app,
    monkeypatch,
):
    operations = []
    snapshot_commands = []
    with app.app_context():
        context = create_recovery_context()

        def record_snapshot_delete(*arguments):
            operations.append("delete_snapshot")
            snapshot_commands.append(arguments)

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_snapshot",
            staticmethod(
                lambda context, verify_marker: operations.append("restore")
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_power_state",
            staticmethod(lambda context: operations.append("power_state")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            staticmethod(record_snapshot_delete),
        )

        recovery = AttackRunSnapshotService.restore_after_attack(
            context,
            {
                "status": "acknowledged",
                "acknowledged": 1,
                "total": 1,
            },
        )

        assert operations == ["restore", "power_state", "delete_snapshot"]
        assert snapshot_commands == [
            (
                "snapshot",
                "InfraSecure-target03",
                "delete",
                "snapshot-test-uuid",
            )
        ]
        assert recovery.recovery_status == "completed"
        assert recovery.recovery_details["snapshot_retained"] is False


def test_snapshot_cleanup_failure_retains_snapshot_after_verified_restore(
    app,
    monkeypatch,
):
    operations = []
    with app.app_context():
        context = create_recovery_context()
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_snapshot",
            staticmethod(
                lambda context, verify_marker: operations.append("restore")
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_power_state",
            staticmethod(lambda context: operations.append("power_state")),
        )

        def fail_snapshot_delete(*arguments):
            operations.append("delete_snapshot")
            raise AttackSnapshotError("Snapshot cleanup failed.")

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            staticmethod(fail_snapshot_delete),
        )

        recovery = AttackRunSnapshotService.restore_after_attack(
            context,
            {
                "status": "acknowledged",
                "acknowledged": 1,
                "total": 1,
            },
        )

        assert operations == ["restore", "power_state", "delete_snapshot"]
        assert recovery.recovery_status == "completed"
        assert recovery.recovery_details["post_restore_verified"] is True
        assert recovery.recovery_details["snapshot_retained"] is True
        assert recovery.recovery_details["snapshot_cleanup_error"] == (
            "Snapshot cleanup failed."
        )


def test_snapshot_is_not_deleted_when_original_state_restore_fails(
    app,
    monkeypatch,
):
    operations = []
    with app.app_context():
        context = create_recovery_context()
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_snapshot",
            staticmethod(
                lambda context, verify_marker: operations.append("restore")
            ),
        )

        def fail_power_restore(context):
            operations.append("power_state")
            raise AttackSnapshotError("Could not restore initial power state.")

        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_restore_power_state",
            staticmethod(fail_power_restore),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            staticmethod(lambda *args: operations.append("delete_snapshot")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(lambda cls, target: ("poweroff", "test-uuid")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_require_vm_state",
            classmethod(lambda cls, target, expected: None),
        )

        with pytest.raises(AttackSnapshotError, match="Automatic VM restoration failed"):
            AttackRunSnapshotService.restore_after_attack(
                context,
                {
                    "status": "acknowledged",
                    "acknowledged": 1,
                    "total": 1,
                },
            )

        recovery = context["recovery"]
        assert operations == ["restore", "power_state"]
        assert recovery.recovery_status == "failed"
        assert recovery.recovery_details["snapshot_retained"] is True


@pytest.mark.parametrize(
    ("original_state", "expected_vagrant_commands"),
    [
        ("running", ["up"]),
        ("poweroff", ["up", "halt"]),
    ],
)
def test_snapshot_restore_returns_to_original_power_state(
    app,
    monkeypatch,
    original_state,
    expected_vagrant_commands,
):
    vagrant_commands = []
    state_checks = []
    target = SimpleNamespace(
        machine_name="target03",
        virtualbox_name="InfraSecure-target03",
        expected_vm_uuid=None,
    )
    context = {
        "target": target,
        "original_vm_state": original_state,
        "snapshot_name": "InfraSecure-Attack-Run-test",
        "snapshot_uuid": "snapshot-test-uuid",
        "marker_created": False,
        "restoration_executed": False,
    }

    def fake_run_vagrant(cls, target, *arguments):
        vagrant_commands.append(arguments[0])
        return SimpleNamespace(stdout="")

    with app.app_context():
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(lambda cls, target: ("poweroff", "test-uuid")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_require_vm_state",
            classmethod(
                lambda cls, target, state: state_checks.append(state)
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            classmethod(lambda cls, *arguments: SimpleNamespace(stdout="")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vagrant",
            classmethod(fake_run_vagrant),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_verify_guest",
            classmethod(lambda cls, target: None),
        )

        AttackRunSnapshotService._restore_snapshot(
            context,
            verify_marker=False,
        )
        AttackRunSnapshotService._restore_power_state(context)

    assert vagrant_commands == expected_vagrant_commands
    assert state_checks[-1] == original_state


def test_live_snapshot_restore_resumes_saved_guest_state(
    app,
    monkeypatch,
):
    inspected_states = iter(["running", "saved"])
    vagrant_commands = []
    target = SimpleNamespace(
        machine_name="target03",
        virtualbox_name="InfraSecure-target03",
        expected_vm_uuid="test-uuid",
    )
    context = {
        "target": target,
        "original_vm_state": "running",
        "snapshot_name": "InfraSecure-Attack-Run-test",
        "snapshot_uuid": "snapshot-test-uuid",
        "snapshot_includes_memory": True,
        "marker_created": True,
        "marker_path": "/home/vagrant/.infrasecure-restore-check-test",
        "restoration_executed": False,
    }

    def fake_run_vagrant(cls, target, *arguments):
        vagrant_commands.append(arguments)
        return SimpleNamespace(stdout="")

    with app.app_context():
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(
                lambda cls, target: (next(inspected_states), "test-uuid")
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_require_vm_state",
            classmethod(lambda cls, target, expected: None),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            classmethod(lambda cls, *arguments: SimpleNamespace(stdout="")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vagrant",
            classmethod(fake_run_vagrant),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_verify_guest",
            classmethod(lambda cls, target: None),
        )

        AttackRunSnapshotService._restore_snapshot(
            context,
            verify_marker=True,
        )

    assert vagrant_commands == [
        ("halt", "target03"),
        ("resume", "target03", "--no-provision"),
        (
            "ssh",
            "target03",
            "-c",
            "test ! -e /home/vagrant/.infrasecure-restore-check-test",
        ),
    ]


def test_snapshot_restore_uses_the_snapshot_uuid(
    app,
    monkeypatch,
):
    vbox_commands = []
    inspected_states = iter(["poweroff", "running"])
    target = SimpleNamespace(
        machine_name="target03",
        virtualbox_name="InfraSecure-target03",
        expected_vm_uuid="test-vm-uuid",
    )
    context = {
        "target": target,
        "original_vm_state": "running",
        "snapshot_name": "InfraSecure-Attack-Run-test",
        "snapshot_uuid": "test-snapshot-uuid",
        "marker_created": False,
        "restoration_executed": False,
    }

    with app.app_context():
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(
                lambda cls, target: (
                    next(inspected_states),
                    "test-vm-uuid",
                )
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_require_vm_state",
            classmethod(lambda cls, target, expected: None),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vbox",
            classmethod(
                lambda cls, *arguments: vbox_commands.append(arguments)
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vagrant",
            classmethod(
                lambda cls, target, *arguments: SimpleNamespace(stdout="")
            ),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_verify_guest",
            classmethod(lambda cls, target: None),
        )

        AttackRunSnapshotService._restore_snapshot(
            context,
            verify_marker=False,
        )

    assert vbox_commands == [
        (
            "snapshot",
            "InfraSecure-target03",
            "restore",
            "test-snapshot-uuid",
        )
    ]


def test_guest_identity_verification_uses_one_ssh_connection(
    app,
    monkeypatch,
):
    calls = []
    target = SimpleNamespace(
        machine_name="target03",
        hostname="infrasecure-target03",
        ip_address="192.168.56.32",
    )

    def fake_run_vagrant(cls, target, *arguments):
        calls.append(arguments)
        return SimpleNamespace(
            stdout=(
                "infrasecure-target03\n"
                "2: eth0 inet 192.168.56.32/24 brd 192.168.56.255 scope global eth0\n"
            )
        )

    with app.app_context():
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_run_vagrant",
            classmethod(fake_run_vagrant),
        )

        AttackRunSnapshotService._verify_guest(target)

    assert calls == [
        (
            "ssh",
            "target03",
            "-c",
            "hostnamectl --static && ip -4 -o addr show",
        )
    ]
