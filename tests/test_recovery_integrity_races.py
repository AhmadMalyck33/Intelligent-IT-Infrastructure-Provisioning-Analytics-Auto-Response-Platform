from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import AttackRun, RecoveryLog, System
from app.services.attack_run_snapshot_service import (
    AttackRunSnapshotService,
    AttackSnapshotError,
)
from app.services.snapshot_recovery_service import (
    RecoveryRequestError,
    SnapshotRecoveryService,
)


def create_system():
    system = System(
        name="Recovery Race Target",
        hostname="infrasecure-target03",
        ip_address="192.168.56.32",
        environment="lab",
    )
    db.session.add(system)
    db.session.commit()
    return system


def create_existing_running_recovery(system_id):
    db.session.add(RecoveryLog(
        system_id=system_id,
        recovery_type="ATTACK_SIMULATION_SNAPSHOT",
        recovery_method="VirtualBox snapshot restore",
        recovery_status="running",
        started_at=datetime.now(timezone.utc),
    ))
    db.session.commit()


def simulate_unique_index_race(monkeypatch, system_id):
    original_commit = db.session.commit
    completed = False

    def commit_after_other_worker_wins():
        nonlocal completed
        if not completed:
            completed = True
            db.session.rollback()
            create_existing_running_recovery(system_id)
            raise IntegrityError(
                "INSERT recovery_log",
                {},
                Exception("unique partial index"),
            )
        return original_commit()

    monkeypatch.setattr(db.session, "commit", commit_after_other_worker_wins)


def test_attack_snapshot_integrity_race_returns_already_running_error(
    app,
    monkeypatch,
):
    with app.app_context():
        system = create_system()
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            attack_name="Race test",
            execution_status="running",
            execution_id="0123456789abcdef0123456789abcdef",
        )
        db.session.add(attack_run)
        db.session.commit()
        target = SimpleNamespace(
            machine_name="target03",
            virtualbox_name="InfraSecure-target03",
            expected_vm_uuid=None,
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(lambda cls, _target: ("poweroff", "vm-uuid")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_vagrant_state",
            classmethod(lambda cls, _target: "poweroff"),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_list_snapshots",
            classmethod(lambda cls, _target: []),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_check_snapshot_disk_space",
            classmethod(lambda cls, _target: None),
        )
        simulate_unique_index_race(monkeypatch, system.id)

        with pytest.raises(AttackSnapshotError, match="already running"):
            AttackRunSnapshotService.begin_for_attack(
                system,
                attack_run,
                target,
            )

        assert RecoveryLog.query.filter_by(
            system_id=system.id,
            recovery_status="running",
        ).count() == 1


def test_snapshot_start_refuses_attack_run_terminalized_by_reconciliation(
    app,
    monkeypatch,
):
    with app.app_context():
        system = create_system()
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            execution_status="failed",
            execution_id="0123456789abcdef0123456789abcdef",
        )
        db.session.add(attack_run)
        db.session.commit()
        target = SimpleNamespace(
            machine_name="target03",
            virtualbox_name="InfraSecure-target03",
            expected_vm_uuid=None,
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_inspect_vm",
            classmethod(lambda cls, _target: ("poweroff", "vm-uuid")),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_vagrant_state",
            classmethod(lambda cls, _target: "poweroff"),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_list_snapshots",
            classmethod(lambda cls, _target: []),
        )
        monkeypatch.setattr(
            AttackRunSnapshotService,
            "_check_snapshot_disk_space",
            classmethod(lambda cls, _target: None),
        )

        with pytest.raises(AttackSnapshotError, match="no longer active"):
            AttackRunSnapshotService.begin_for_attack(
                system,
                attack_run,
                target,
            )

        assert RecoveryLog.query.filter_by(system_id=system.id).count() == 0


def test_approved_restore_integrity_race_returns_already_running_error(
    app,
    monkeypatch,
):
    with app.app_context():
        system = System(
            name="InfraSecure-target03",
            hostname="infrasecure-target03",
            ip_address="192.168.56.32",
            environment="lab",
            configuration_state={
                "managed_by": "infrasecure-provisioner",
                "provider": "virtualbox",
                "vm_name": "InfraSecure-target03",
                "vm_uuid": "4f5b27ab-2ec4-4fdc-b41b-7f42812fbc23",
                "vagrant_machine": "target03",
                "virtual_machine_state": "running",
                "guest_verified": True,
                "guest_hostname": "infrasecure-target03",
                "guest_ip_address": "192.168.56.32",
                "recovery_baseline_snapshot_name": (
                    "InfraSecure-Recovery-Baseline"
                ),
                "recovery_baseline_snapshot_uuid": (
                    "c9373a4f-6141-4803-aa53-1ee18c2dc40a"
                ),
            },
        )
        db.session.add(system)
        db.session.commit()
        monkeypatch.setattr(
            SnapshotRecoveryService,
            "_verify_vm_and_snapshot",
            classmethod(
                lambda cls, _system, _target, restore_to_baseline=False: {
                    "baseline_uuid": "c9373a4f-6141-4803-aa53-1ee18c2dc40a",
                    "retained_attack_run_snapshots": [],
                }
            ),
        )
        simulate_unique_index_race(monkeypatch, system.id)

        with pytest.raises(RecoveryRequestError, match="already running"):
            SnapshotRecoveryService.execute_approved_restore(
                system.id,
                SnapshotRecoveryService.SNAPSHOT_NAME,
                "RESTORE InfraSecure-target03 "
                "FROM InfraSecure-Recovery-Baseline",
            )

        assert RecoveryLog.query.filter_by(
            system_id=system.id,
            recovery_status="running",
        ).count() == 1
