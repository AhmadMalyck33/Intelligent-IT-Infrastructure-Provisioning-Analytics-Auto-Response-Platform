import importlib.util
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.extensions import db
from app.models import RecoveryLog, System


SCRIPT_PATH = (
    Path(__file__).resolve().parents[1]
    / "backend"
    / "scripts"
    / "cleanup_retained_snapshots.py"
)
SCRIPT_SPEC = importlib.util.spec_from_file_location(
    "cleanup_retained_snapshots",
    SCRIPT_PATH,
)
cleanup_retained_snapshots = importlib.util.module_from_spec(SCRIPT_SPEC)
SCRIPT_SPEC.loader.exec_module(cleanup_retained_snapshots)


def create_retained_snapshot(app, *, days_old=40, retained=True):
    with app.app_context():
        system = System(
            name=f"Cleanup-Test-Target-{days_old}-{retained}",
            hostname="infrasecure-target03",
            ip_address="192.168.56.32",
            environment="lab",
            status="active",
        )
        db.session.add(system)
        db.session.commit()
        completed_at = datetime.now(timezone.utc) - timedelta(days=days_old)
        snapshot_name = "InfraSecure-Attack-Run-12-12345678"
        recovery = RecoveryLog(
            system_id=system.id,
            recovery_type="ATTACK_SIMULATION_SNAPSHOT",
            snapshot_identifier=snapshot_name,
            recovery_method="Per-run VirtualBox snapshot restore",
            recovery_status="completed",
            completed_at=completed_at,
            recovery_details={
                "vm_name": "InfraSecure-target03",
                "snapshot_uuid": "c9373a4f-6141-4803-aa53-1ee18c2dc40a",
                "snapshot_retained": retained,
            },
        )
        db.session.add(recovery)
        db.session.commit()
        return recovery.id, snapshot_name


def test_cleanup_defaults_to_dry_run_and_lists_nested_vbox_snapshot(
    app,
    monkeypatch,
    capsys,
):
    recovery_id, snapshot_name = create_retained_snapshot(app)
    calls = []
    output = (
        f'SnapshotName-1-1="{snapshot_name}"\n'
        'SnapshotUUID-1-1="c9373a4f-6141-4803-aa53-1ee18c2dc40a"\n'
    )
    monkeypatch.setattr(
        cleanup_retained_snapshots,
        "create_app",
        lambda _config=None: app,
    )
    monkeypatch.setattr(
        cleanup_retained_snapshots.VirtualBoxControl,
        "run_vbox",
        classmethod(
            lambda cls, arguments, **kwargs: (
                calls.append(arguments)
                or subprocess.CompletedProcess(arguments, 0, output, "")
            )
        ),
    )

    assert cleanup_retained_snapshots.main([]) == 0

    assert calls == [
        ("snapshot", "InfraSecure-target03", "list", "--machinereadable")
    ]
    assert snapshot_name in capsys.readouterr().out
    with app.app_context():
        recovery = db.session.get(RecoveryLog, recovery_id)
        assert recovery.recovery_details["snapshot_retained"] is True


def test_cleanup_apply_deletes_only_after_per_vm_confirmation(
    app,
    monkeypatch,
    capsys,
):
    recovery_id, snapshot_name = create_retained_snapshot(app)
    calls = []
    output = (
        f'SnapshotName-1-1="{snapshot_name}"\n'
        'SnapshotUUID-1-1="c9373a4f-6141-4803-aa53-1ee18c2dc40a"\n'
    )
    monkeypatch.setattr(
        cleanup_retained_snapshots,
        "create_app",
        lambda _config=None: app,
    )
    monkeypatch.setattr(
        cleanup_retained_snapshots.VirtualBoxControl,
        "run_vbox",
        classmethod(
            lambda cls, arguments, **kwargs: (
                calls.append(arguments)
                or subprocess.CompletedProcess(arguments, 0, output, "")
            )
        ),
    )
    monkeypatch.setattr(
        "builtins.input",
        lambda prompt: "InfraSecure-target03",
    )

    assert cleanup_retained_snapshots.main(["--apply"]) == 0

    assert calls == [
        ("snapshot", "InfraSecure-target03", "list", "--machinereadable"),
        ("snapshot", "InfraSecure-target03", "list", "--machinereadable"),
        (
            "snapshot",
            "InfraSecure-target03",
            "delete",
            "c9373a4f-6141-4803-aa53-1ee18c2dc40a",
        ),
    ]
    assert "Deleted 1 retained snapshot(s)." in capsys.readouterr().out
    with app.app_context():
        recovery = db.session.get(RecoveryLog, recovery_id)
        assert recovery.recovery_details["snapshot_retained"] is False


def test_cleanup_rejects_apply_without_exact_vm_confirmation(
    app,
    monkeypatch,
    capsys,
):
    recovery_id, _ = create_retained_snapshot(app)
    calls = []
    output = (
        'SnapshotName-1="InfraSecure-Attack-Run-12-12345678"\n'
        'SnapshotUUID-1="c9373a4f-6141-4803-aa53-1ee18c2dc40a"\n'
    )
    monkeypatch.setattr(
        cleanup_retained_snapshots,
        "create_app",
        lambda _config=None: app,
    )
    monkeypatch.setattr(
        cleanup_retained_snapshots.VirtualBoxControl,
        "run_vbox",
        classmethod(
            lambda cls, arguments, **kwargs: (
                calls.append(arguments)
                or subprocess.CompletedProcess(arguments, 0, output, "")
            )
        ),
    )
    monkeypatch.setattr("builtins.input", lambda prompt: "target03")

    assert cleanup_retained_snapshots.main(["--apply"]) == 0

    assert len(calls) == 1
    assert all("delete" not in arguments for arguments in calls)
    assert "confirmation did not match" in capsys.readouterr().out
    with app.app_context():
        recovery = db.session.get(RecoveryLog, recovery_id)
        assert recovery.recovery_details["snapshot_retained"] is True


def test_cleanup_excludes_recent_or_not_retained_recovery_records(
    app,
    monkeypatch,
):
    create_retained_snapshot(app, days_old=2)
    create_retained_snapshot(app, retained=False)
    monkeypatch.setattr(
        cleanup_retained_snapshots,
        "create_app",
        lambda _config=None: app,
    )

    with app.app_context():
        candidates = cleanup_retained_snapshots.find_retained_snapshots(30)

    assert candidates == []
