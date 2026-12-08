#!/usr/bin/env python3
"""Dry-run or explicitly abandon the two audited stale run records."""

import argparse
import sys
from pathlib import Path


BACKEND_PATH = Path(__file__).resolve().parents[1]
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))

from app import create_app
from app.extensions import db
from app.models import AttackRun, LogSample


STALE_RUNS = {
    2: {
        "expected_status": "pending",
        "expected_technique_id": "T1059",
        "expected_system_id": 3,
        "expected_logs": 1,
        "expected_all_logs_test_only": True,
        "reason": (
            "Stale pending legacy test record with no start or completion "
            "timestamp. Its only stored log sample is test-only; retain the "
            "record but exclude it from grouped cross-validation."
        ),
    },
    4: {
        "expected_status": "running",
        "expected_technique_id": "BASELINE",
        "expected_system_id": 4,
        "expected_logs": 0,
        "expected_all_logs_test_only": False,
        "reason": (
            "Stale baseline record with no start or completion timestamp "
            "and no stored log samples; retain the record but exclude it "
            "from grouped cross-validation."
        ),
    },
}


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Review or explicitly abandon run IDs 2 and 4. The default is "
            "a dry run; no rows are deleted."
        )
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Persist the reviewed status and reason changes.",
    )
    return parser


def validate_stale_run(run, expected, log_samples):
    if run is None:
        raise ValueError("An audited stale run is missing; no rows were changed.")
    if (
        run.execution_status != expected["expected_status"]
        or run.technique_id != expected["expected_technique_id"]
        or run.system_id != expected["expected_system_id"]
        or run.started_at is not None
        or run.completed_at is not None
        or len(log_samples) != expected["expected_logs"]
        or (
            expected["expected_all_logs_test_only"]
            and any(
                not isinstance(sample.parsed_data, dict)
                or sample.parsed_data.get("test_only") is not True
                for sample in log_samples
            )
        )
        or (
            not expected["expected_all_logs_test_only"]
            and any(
                isinstance(sample.parsed_data, dict)
                and sample.parsed_data.get("test_only") is True
                for sample in log_samples
            )
        )
    ):
        raise ValueError(
            f"Run {run.id} no longer matches the audited stale-record "
            "snapshot; no rows were changed."
        )


def main(argv=None):
    args = build_parser().parse_args(argv)
    app = create_app()
    with app.app_context():
        planned = []
        for run_id, expected in STALE_RUNS.items():
            run = db.session.get(AttackRun, run_id)
            log_samples = LogSample.query.filter_by(
                attack_run_id=run_id
            ).all()
            validate_stale_run(run, expected, log_samples)
            planned.append((run, expected))

        for run, expected in planned:
            print(
                f"Run {run.id}: {run.execution_status} -> abandoned; "
                f"reason: {expected['reason']}"
            )

        if not args.apply:
            print("Dry run only. No database rows were changed.")
            return 0

        for run, expected in planned:
            reason_line = f"[Abandoned disposition] {expected['reason']}"
            existing_description = (run.description or "").rstrip()
            if reason_line not in existing_description:
                run.description = (
                    f"{existing_description}\n\n{reason_line}"
                    if existing_description else reason_line
                )
            run.execution_status = "abandoned"

        db.session.commit()
        print("Updated the two reviewed run statuses; no rows were deleted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
