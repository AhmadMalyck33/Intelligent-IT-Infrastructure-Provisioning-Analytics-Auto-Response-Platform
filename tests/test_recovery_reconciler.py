import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app import create_app
from app.extensions import db
from app.models import AttackRun, RecoveryLog, System
from app.services.recovery_reconciler import (
    reconcile_stale_attack_runs,
    reconcile_stale_recoveries,
)
from app.services.vm_control import VirtualBoxControl


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "backend"
    / "migrations"
    / "versions"
    / "4b8c2f6d1a90_add_recovery_running_unique_index.py"
)
SPEC = importlib.util.spec_from_file_location(
    "infrasecure_recovery_unique_index_migration",
    MIGRATION_PATH,
)
MIGRATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MIGRATION)


def create_running_recovery(system_id, started_at, attack_run_id=None):
    recovery = RecoveryLog(
        system_id=system_id,
        attack_run_id=attack_run_id,
        recovery_type="ATTACK_SIMULATION_SNAPSHOT",
        snapshot_identifier="InfraSecure-Attack-Run-14-deadbeef",
        recovery_method="VirtualBox snapshot restore",
        recovery_status="running",
        started_at=started_at,
        recovery_details={"vm_name": "InfraSecure-target03"},
    )
    db.session.add(recovery)
    db.session.commit()
    return recovery


def test_stale_running_recovery_is_interrupted_without_restore(
    app,
    monkeypatch,
):
    with app.app_context():
        system = System(
            name="Reconciler Test Target",
            hostname="infrasecure-target03",
            ip_address="192.168.56.32",
        )
        db.session.add(system)
        db.session.commit()
        recovery = create_running_recovery(
            system.id,
            datetime.now(timezone.utc) - timedelta(hours=2),
        )
        commands = []

        def fake_run_vbox(cls, arguments, **_kwargs):
            commands.append(tuple(arguments))
            if arguments[0] == "showvminfo":
                output = 'VMState="poweroff"\nUUID="vm-uuid"\n'
            elif arguments[0] == "snapshot":
                output = (
                    'SnapshotName="other-snapshot"\n'
                    'SnapshotUUID="other-uuid"\n'
                    'SnapshotName-1="InfraSecure-Attack-Run-8-11223344"\n'
                    'SnapshotUUID-1="snapshot-uuid"\n'
                    'SnapshotName-1-1="InfraSecure-Attack-Run-14-deadbeef"\n'
                    'SnapshotUUID-1-1="nested-snapshot-uuid"\n'
                )
            else:
                raise AssertionError(
                    f"Unexpected VBoxManage command: {arguments}"
                )
            return SimpleNamespace(stdout=output)

        monkeypatch.setattr(
            VirtualBoxControl,
            "run_vbox",
            classmethod(fake_run_vbox),
        )

        result = reconcile_stale_recoveries(max_age_minutes=60)

        db.session.refresh(recovery)
        assert result["reconciled_count"] == 1
        assert recovery.recovery_status == "interrupted"
        assert recovery.completed_at is not None
        evidence = recovery.recovery_details["reconciliation"]
        assert evidence["automatic_restore_performed"] is False
        assert evidence["virtualbox_inspection"]["vm_state"] == "poweroff"
        assert evidence["virtualbox_inspection"]["vm_uuid"] == "vm-uuid"
        assert evidence["virtualbox_inspection"]["leftover_attack_snapshots"] == [
            {
                "name": "InfraSecure-Attack-Run-8-11223344",
                "uuid": "snapshot-uuid",
            },
            {
                "name": "InfraSecure-Attack-Run-14-deadbeef",
                "uuid": "nested-snapshot-uuid",
            },
        ]
        assert commands == [
            ("showvminfo", "InfraSecure-target03", "--machinereadable"),
            (
                "snapshot",
                "InfraSecure-target03",
                "list",
                "--machinereadable",
            ),
        ]


def test_reconciler_skips_fresh_rows(app, monkeypatch):
    with app.app_context():
        system = System(name="Fresh Recovery Target")
        db.session.add(system)
        db.session.commit()
        recovery = create_running_recovery(
            system.id,
            datetime.now(timezone.utc),
        )

        def fail_vbox(cls, _arguments, **_kwargs):
            raise RuntimeError("Unexpected live command")

        monkeypatch.setattr(
            VirtualBoxControl,
            "run_vbox",
            classmethod(fail_vbox),
        )
        result = reconcile_stale_recoveries(max_age_minutes=60)

        assert result == {"reconciled_count": 0, "recoveries": []}
        assert recovery.recovery_status == "running"


def test_reconciler_records_inspection_failure_without_restoring(
    app,
    monkeypatch,
):
    from app.services.vm_control import VMControlError

    with app.app_context():
        system = System(name="Inspection Failure Target")
        db.session.add(system)
        db.session.commit()
        recovery = create_running_recovery(
            system.id,
            datetime.now(timezone.utc) - timedelta(hours=2),
        )

        def fail_vbox(cls, _arguments, **_kwargs):
            raise VMControlError("The VM control operation failed")

        monkeypatch.setattr(
            VirtualBoxControl,
            "run_vbox",
            classmethod(fail_vbox),
        )
        result = reconcile_stale_recoveries(max_age_minutes=60)

        db.session.refresh(recovery)
        inspection = recovery.recovery_details["reconciliation"][
            "virtualbox_inspection"
        ]
        assert result["reconciled_count"] == 1
        assert recovery.recovery_status == "interrupted"
        assert inspection["status"] == "partial"
        assert "vm_state_error" in inspection
        assert "snapshot_list_error" in inspection
        assert (
            recovery.recovery_details["reconciliation"][
                "automatic_restore_performed"
            ]
            is False
        )


def test_recovery_reconciliation_rolls_back_database_failures(
    app,
    monkeypatch,
):
    with app.app_context():
        system = System(name="Recovery Database Failure Target")
        db.session.add(system)
        db.session.commit()
        recovery = create_running_recovery(
            system.id,
            datetime.now(timezone.utc) - timedelta(hours=2),
        )
        def fake_run_vbox(cls, arguments, **_kwargs):
            output = (
                'VMState="poweroff"\nUUID="vm-uuid"\n'
                if arguments[0] == "showvminfo"
                else ""
            )
            return SimpleNamespace(stdout=output)

        monkeypatch.setattr(
            VirtualBoxControl,
            "run_vbox",
            classmethod(fake_run_vbox),
        )
        original_commit = db.session.commit

        def fail_commit():
            raise SQLAlchemyError("simulated recovery commit failure")

        monkeypatch.setattr(db.session, "commit", fail_commit)
        with pytest.raises(SQLAlchemyError, match="recovery commit failure"):
            reconcile_stale_recoveries(max_age_minutes=60)
        monkeypatch.setattr(db.session, "commit", original_commit)

        db.session.refresh(recovery)
        assert recovery.recovery_status == "running"


def test_stale_attack_run_is_failed_as_unverified_after_restart(app):
    with app.app_context():
        system = System(name="Stale Attack Target")
        db.session.add(system)
        db.session.commit()
        stale_at = datetime.now(timezone.utc) - timedelta(hours=2)
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            execution_status="running",
            started_at=stale_at,
            created_at=stale_at,
            evidence_details={"worker_status": "running"},
        )
        db.session.add(attack_run)
        db.session.commit()
        recovery = RecoveryLog(
            system_id=system.id,
            attack_run_id=attack_run.id,
            recovery_type="ATTACK_SIMULATION_SNAPSHOT",
            recovery_method="VirtualBox snapshot restore",
            recovery_status="interrupted",
            recovery_details={
                "post_restore_verified": False,
                "reconciliation": {
                    "automatic_restore_performed": False,
                },
            },
        )
        db.session.add(recovery)
        db.session.commit()

        result = reconcile_stale_attack_runs(max_age_minutes=60)

        db.session.refresh(attack_run)
        assert result["reconciled_count"] == 1
        assert attack_run.execution_status == "failed"
        assert attack_run.failure_reason == "worker_interrupted"
        assert attack_run.evidence_status == "execution_unverified"
        assert attack_run.evidence_details["worker_status"] == "interrupted"
        assert (
            attack_run.evidence_details["reconciliation"][
                "restoration_verified"
            ]
            is False
        )
        assert attack_run.completed_at is not None


def test_stale_attack_run_is_deferred_while_recovery_is_active(app):
    with app.app_context():
        system = System(name="Active Recovery Stale Attack Target")
        db.session.add(system)
        db.session.commit()
        stale_at = datetime.now(timezone.utc) - timedelta(hours=2)
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            execution_status="running",
            started_at=stale_at,
            created_at=stale_at,
        )
        db.session.add(attack_run)
        db.session.commit()
        create_running_recovery(
            system.id,
            datetime.now(timezone.utc),
            attack_run.id,
        )

        result = reconcile_stale_attack_runs(max_age_minutes=60)

        db.session.refresh(attack_run)
        assert result["reconciled_count"] == 0
        assert result["deferred_count"] == 1
        assert attack_run.execution_status == "running"


def test_stale_attack_reconciliation_rolls_back_database_failures(
    app,
    monkeypatch,
):
    with app.app_context():
        system = System(name="Stale Attack Database Failure Target")
        db.session.add(system)
        db.session.commit()
        stale_at = datetime.now(timezone.utc) - timedelta(hours=2)
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            execution_status="pending",
            created_at=stale_at,
        )
        db.session.add(attack_run)
        db.session.commit()
        run_id = attack_run.id
        original_commit = db.session.commit

        def fail_commit():
            raise SQLAlchemyError("simulated database commit failure")

        monkeypatch.setattr(db.session, "commit", fail_commit)
        with pytest.raises(SQLAlchemyError, match="commit failure"):
            reconcile_stale_attack_runs(max_age_minutes=60)
        monkeypatch.setattr(db.session, "commit", original_commit)

        refreshed = db.session.get(AttackRun, run_id)
        assert refreshed.execution_status == "pending"


def test_recovery_startup_reconciliation_can_be_configured_separately(
    monkeypatch,
):
    calls = []
    monkeypatch.setattr(
        "app.services.recovery_reconciler.reconcile_stale_recoveries",
        lambda age: (
            calls.append(age)
            or {"reconciled_count": 0, "recoveries": []}
        ),
    )

    create_app({
        "SECRET_KEY": "test-secret-key-with-at-least-32-characters",
        "INFRASECURE_API_KEY": "test-api-key-with-at-least-32-characters",
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "RECOVERY_RECONCILER_ON_STARTUP": True,
        "ATTACK_RUN_RECONCILER_ON_STARTUP": False,
        "RECOVERY_STALE_MAX_AGE_MINUTES": 45,
    })

    assert calls == [45]


def test_stale_attack_runs_are_reconciled_on_startup(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "app.services.recovery_reconciler.reconcile_stale_attack_runs",
        lambda age, statuses=("pending", "running"): (
            calls.append((age, statuses))
            or {
                "reconciled_count": 1,
                "deferred_count": 0,
                "attack_runs": [],
            }
        ),
    )
    monkeypatch.setattr(
        "app.services.attack_run_worker.resume_pending_attack_runs",
        lambda _app: {"submitted_count": 0, "failed_count": 0},
    )
    create_app({
        "SECRET_KEY": "test-secret-key-with-at-least-32-characters",
        "INFRASECURE_API_KEY": "test-api-key-with-at-least-32-characters",
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "RECOVERY_RECONCILER_ON_STARTUP": False,
        "ATTACK_RUN_RECONCILER_ON_STARTUP": True,
        "RECOVERY_STALE_MAX_AGE_MINUTES": 45,
    })

    assert calls == [(45, ("pending", "running"))]


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "60"])
def test_reconciler_rejects_invalid_max_age(value):
    with pytest.raises(ValueError, match="positive integer"):
        reconcile_stale_recoveries(value)


def test_sqlite_partial_index_prevents_two_running_recoveries(app):
    with app.app_context():
        system = System(name="Unique Recovery Target")
        db.session.add(system)
        db.session.commit()
        create_running_recovery(
            system.id,
            datetime.now(timezone.utc),
        )
        duplicate = RecoveryLog(
            system_id=system.id,
            recovery_type="MANUAL",
            recovery_method="test",
            recovery_status="running",
        )
        db.session.add(duplicate)

        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        completed = RecoveryLog(
            system_id=system.id,
            recovery_type="MANUAL",
            recovery_method="test",
            recovery_status="interrupted",
        )
        db.session.add(completed)
        db.session.commit()


def test_migration_creates_and_drops_partial_index(monkeypatch):
    calls = []

    def create_index(name, table, columns, **kwargs):
        calls.append(("create", name, table, columns, kwargs))

    def drop_index(name, table_name=None):
        calls.append(("drop", name, table_name))

    monkeypatch.setattr(
        MIGRATION,
        "op",
        SimpleNamespace(
            create_index=create_index,
            drop_index=drop_index,
        ),
    )

    MIGRATION.upgrade()
    MIGRATION.downgrade()

    assert calls[0][:4] == (
        "create",
        "uq_recovery_log_running_system_id",
        "recovery_log",
        ["system_id"],
    )
    assert calls[0][4]["unique"] is True
    assert "postgresql_where" in calls[0][4]
    assert "sqlite_where" in calls[0][4]
    assert calls[1] == (
        "drop",
        "uq_recovery_log_running_system_id",
        "recovery_log",
    )
