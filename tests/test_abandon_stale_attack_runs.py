import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.extensions import db
from app.models import AttackRun, RecoveryLog, System


SCRIPT_PATH = (
    Path(__file__).resolve().parents[1]
    / "backend"
    / "scripts"
    / "abandon_stale_attack_runs.py"
)
SPEC = importlib.util.spec_from_file_location(
    "infrasecure_abandon_stale_runs",
    SCRIPT_PATH,
)
ABANDON = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ABANDON)


def make_run(
    run_id,
    status,
    technique_id="T1059",
    system_id=3,
    started_at=None,
    completed_at=None,
):
    return SimpleNamespace(
        id=run_id,
        execution_status=status,
        technique_id=technique_id,
        system_id=system_id,
        started_at=started_at,
        completed_at=completed_at,
        description="",
    )


def test_stale_run_rules_allow_test_only_logs_or_no_logs():
    pending = make_run(2, "pending", "T1059", 3)
    test_sample = SimpleNamespace(parsed_data={"test_only": True})
    running_baseline = make_run(40, "running", "BASELINE", 8)

    pending_reason = ABANDON.validate_stale_run(pending, [test_sample])
    baseline_reason = ABANDON.validate_stale_run(running_baseline, [])

    assert "test-only" in pending_reason
    assert "no stored log samples" in baseline_reason
    assert pending.execution_status == "pending"
    assert running_baseline.execution_status == "running"


@pytest.mark.parametrize(
    "run,logs",
    [
        (make_run(5, "completed"), []),
        (make_run(6, "pending", started_at="2026-01-01T00:00:00Z"), []),
        (
            make_run(7, "running"),
            [SimpleNamespace(parsed_data={"test_only": False})],
        ),
        (make_run(8, "running"), [SimpleNamespace(parsed_data=None)]),
    ],
)
def test_stale_run_validation_refuses_ineligible_records(run, logs):
    with pytest.raises(ValueError, match="no rows were changed"):
        ABANDON.validate_stale_run(run, logs)


def test_abandonment_command_requires_repeatable_run_ids_and_defaults_dry():
    with pytest.raises(SystemExit):
        ABANDON.build_parser().parse_args([])
    args = ABANDON.build_parser().parse_args([
        "--run-id",
        "2",
        "--run-id",
        "40",
    ])

    assert args.apply is False
    assert args.run_id == [2, 40]
    assert args.max_age_minutes == 60


def test_run_id_parser_rejects_nonpositive_ids():
    with pytest.raises(SystemExit):
        ABANDON.build_parser().parse_args(["--run-id", "0"])


def test_max_age_parser_rejects_nonpositive_values():
    with pytest.raises(SystemExit):
        ABANDON.build_parser().parse_args([
            "--run-id",
            "2",
            "--max-age-minutes",
            "0",
        ])


def test_apply_reconciles_only_selected_run_recoveries(app, monkeypatch):
    with app.app_context():
        system = System(name="Abandonment CLI Target")
        db.session.add(system)
        db.session.commit()
        run = AttackRun(
            system_id=system.id,
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            attack_name="Stale CLI test",
            execution_status="running",
        )
        db.session.add(run)
        db.session.commit()
        run_id = run.id

    calls = []
    monkeypatch.setattr(ABANDON, "create_app", lambda _config=None: app)
    monkeypatch.setattr(
        ABANDON,
        "reconcile_stale_recoveries",
        lambda age, attack_run_ids: (
            calls.append((age, attack_run_ids))
            or {"reconciled_count": 0, "recoveries": []}
        ),
    )

    assert ABANDON.main(["--run-id", str(run_id), "--apply"]) == 0
    assert calls == [(60, [run_id])]

    with app.app_context():
        abandoned = db.session.get(AttackRun, run_id)
        assert abandoned.execution_status == "abandoned"
        assert abandoned.failure_reason == "abandoned_before_execution"
        assert abandoned.completed_at is not None
        assert abandoned.evidence_status == "execution_unverified"


def test_abandonment_refuses_system_with_active_recovery(app, monkeypatch):
    with app.app_context():
        system = System(name="Active Recovery Abandonment Target")
        db.session.add(system)
        db.session.commit()
        run = AttackRun(
            system_id=system.id,
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            execution_status="pending",
        )
        db.session.add(run)
        db.session.commit()
        recovery = RecoveryLog(
            system_id=system.id,
            recovery_type="ATTACK_SIMULATION_SNAPSHOT",
            recovery_method="VirtualBox snapshot restore",
            recovery_status="running",
        )
        db.session.add(recovery)
        db.session.commit()
        run_id = run.id

    monkeypatch.setattr(ABANDON, "create_app", lambda _config=None: app)
    monkeypatch.setattr(
        ABANDON,
        "reconcile_stale_recoveries",
        lambda age, attack_run_ids: {
            "reconciled_count": 0,
            "recoveries": [],
        },
    )

    assert ABANDON.main(["--run-id", str(run_id), "--apply"]) == 1
    with app.app_context():
        assert db.session.get(
            AttackRun,
            run_id,
        ).execution_status == "pending"
