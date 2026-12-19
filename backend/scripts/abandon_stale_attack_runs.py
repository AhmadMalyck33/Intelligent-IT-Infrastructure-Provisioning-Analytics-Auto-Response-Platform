#!/usr/bin/env python3
"""Dry-run or explicitly abandon selected stale attack-run records."""

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError


BACKEND_PATH = Path(__file__).resolve().parents[1]
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))

from app import create_app
from app.extensions import db
from app.models import AttackRun, LogSample, RecoveryLog
from app.services.recovery_reconciler import reconcile_stale_recoveries


STALE_STATUSES = frozenset({"pending", "running"})


def parse_run_id(value):
    return parse_positive_integer(value, "run ID")


def parse_positive_integer(value, label):
    try:
        run_id = int(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(
            f"{label} must be a positive integer"
        ) from error
    if run_id < 1:
        raise argparse.ArgumentTypeError(
            f"{label} must be a positive integer"
        )
    return run_id


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Review selected stale run IDs. The default is a dry run; "
            "no rows are deleted."
        )
    )
    parser.add_argument(
        "--run-id",
        action="append",
        type=parse_run_id,
        required=True,
        help="Run ID to review; repeat to select multiple runs.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Persist the reviewed status and reason changes.",
    )
    parser.add_argument(
        "--max-age-minutes",
        type=lambda value: parse_positive_integer(
            value,
            "maximum age",
        ),
        default=60,
        help=(
            "Minimum age for related running recoveries to reconcile when "
            "--apply is used (default: 60)."
        ),
    )
    return parser


def validate_stale_run(run, log_samples):
    if run is None:
        raise ValueError("Selected run is missing; no rows were changed.")

    logs_are_test_only = all(
        isinstance(sample.parsed_data, dict)
        and sample.parsed_data.get("test_only") is True
        for sample in log_samples
    )
    if (
        run.execution_status not in STALE_STATUSES
        or run.started_at is not None
        or run.completed_at is not None
        or not logs_are_test_only
    ):
        raise ValueError(
            f"Run {run.id} does not match stale-record rules; "
            "no rows were changed."
        )

    if log_samples:
        return (
            f"Stale {run.execution_status} run with no start or completion "
            "timestamp and only test-only log samples; retain the record "
            "but exclude it from grouped cross-validation."
        )
    return (
        f"Stale {run.execution_status} run with no start or completion "
        "timestamp and no stored log samples; retain the record but "
        "exclude it from grouped cross-validation."
    )


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if len(args.run_id) != len(set(args.run_id)):
        parser.error("--run-id values must be unique")

    app = create_app({
        "RECOVERY_RECONCILER_ON_STARTUP": False,
        "ATTACK_RUN_RECONCILER_ON_STARTUP": False,
    })
    with app.app_context():
        planned = []
        for run_id in args.run_id:
            run = db.session.get(AttackRun, run_id)
            log_samples = LogSample.query.filter_by(
                attack_run_id=run_id
            ).all()
            reason = validate_stale_run(run, log_samples)
            planned.append((run, reason))

        for run, reason in planned:
            print(
                f"Run {run.id}: {run.execution_status} -> abandoned; "
                f"reason: {reason}"
            )

        if not args.apply:
            print("Dry run only. No database rows were changed.")
            return 0

        reconciliation = reconcile_stale_recoveries(
            args.max_age_minutes,
            attack_run_ids=args.run_id,
        )
        print(
            "Reconciled "
            f"{reconciliation['reconciled_count']} related stale recovery "
            "record(s); no VM restore or snapshot deletion was performed."
        )
        selected_system_ids = {run.system_id for run, _reason in planned}
        active_recoveries = RecoveryLog.query.filter(
            RecoveryLog.system_id.in_(selected_system_ids),
            RecoveryLog.recovery_status == "running",
        ).all()
        if active_recoveries:
            print(
                "error: at least one selected system still has a running "
                "recovery; no attack-run status was changed.",
                file=sys.stderr,
            )
            db.session.rollback()
            return 1

        for run, reason in planned:
            reason_line = f"[Abandoned disposition] {reason}"
            existing_description = (run.description or "").rstrip()
            if reason_line not in existing_description:
                run.description = (
                    f"{existing_description}\n\n{reason_line}"
                    if existing_description else reason_line
                )
            run.execution_status = "abandoned"
            run.failure_reason = "abandoned_before_execution"
            run.evidence_status = "execution_unverified"
            run.completed_at = datetime.now(timezone.utc)
            details = dict(run.evidence_details or {})
            details.update({
                "verification_status": "execution_unverified",
                "worker_status": "abandoned",
                "missing_evidence_reasons": [
                    "operation_abandoned_before_execution",
                ],
                "reconciliation": {
                    "reconciled_at": datetime.now(timezone.utc).isoformat(),
                    "reason": "explicit_stale_run_abandonment",
                },
            })
            run.evidence_details = details

        try:
            db.session.commit()
        except SQLAlchemyError as error:
            db.session.rollback()
            print(
                f"error: could not record stale-run abandonment: {error}",
                file=sys.stderr,
            )
            return 1
        print(
            f"Updated {len(planned)} reviewed run statuses; "
            "no rows were deleted."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
