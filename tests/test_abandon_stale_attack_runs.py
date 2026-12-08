import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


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


def make_run(run_id, status, technique_id, system_id):
    return SimpleNamespace(
        id=run_id,
        execution_status=status,
        technique_id=technique_id,
        system_id=system_id,
        started_at=None,
        completed_at=None,
    )


def test_stale_run_proposals_require_the_audited_state():
    pending = make_run(2, "pending", "T1059", 3)
    test_sample = SimpleNamespace(parsed_data={"test_only": True})
    running_baseline = make_run(4, "running", "BASELINE", 4)

    ABANDON.validate_stale_run(
        pending,
        ABANDON.STALE_RUNS[2],
        [test_sample],
    )
    ABANDON.validate_stale_run(
        running_baseline,
        ABANDON.STALE_RUNS[4],
        [],
    )

    assert pending.execution_status == "pending"
    assert running_baseline.execution_status == "running"


def test_stale_run_validation_refuses_changed_status():
    changed = make_run(2, "completed", "T1059", 3)

    with pytest.raises(ValueError, match="no rows were changed"):
        ABANDON.validate_stale_run(
            changed,
            ABANDON.STALE_RUNS[2],
            [SimpleNamespace(parsed_data={"test_only": True})],
        )


def test_abandonment_command_defaults_to_dry_run():
    args = ABANDON.build_parser().parse_args([])

    assert args.apply is False
