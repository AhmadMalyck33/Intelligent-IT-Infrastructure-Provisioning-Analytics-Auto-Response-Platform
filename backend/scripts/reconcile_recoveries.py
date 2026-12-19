#!/usr/bin/env python3
"""Mark stale recovery records interrupted and inspect, but never restore, VMs."""

import argparse
import sys
from pathlib import Path


BACKEND_PATH = Path(__file__).resolve().parents[1]
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))

from app import create_app
from app.services.recovery_reconciler import (
    reconcile_stale_attack_runs,
    reconcile_stale_recoveries,
)


def positive_integer(value):
    try:
        parsed = int(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(
            "value must be a positive integer"
        ) from error
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be a positive integer")
    return parsed


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Mark stale running recovery records interrupted and inspect "
            "VirtualBox state without restoring or deleting snapshots."
        )
    )
    parser.add_argument(
        "--max-age-minutes",
        type=positive_integer,
        help="Override RECOVERY_STALE_MAX_AGE_MINUTES.",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    app = create_app({
        "RECOVERY_RECONCILER_ON_STARTUP": False,
        "ATTACK_RUN_RECONCILER_ON_STARTUP": False,
    })
    with app.app_context():
        max_age_minutes = (
            args.max_age_minutes
            if args.max_age_minutes is not None
            else app.config["RECOVERY_STALE_MAX_AGE_MINUTES"]
        )
        result = reconcile_stale_recoveries(max_age_minutes)
        attack_result = reconcile_stale_attack_runs(max_age_minutes)
        print(
            f"Interrupted {result['reconciled_count']} stale recovery "
            "record(s), failed "
            f"{attack_result['reconciled_count']} stale attack run(s), and "
            f"deferred {attack_result['deferred_count']} run(s) with active "
            "recovery locks; no VM restore or snapshot deletion was performed."
        )
        for item in result["recoveries"]:
            print(
                f"Recovery {item['recovery_id']} (system "
                f"{item['system_id']}): {item['recovery_status']}; "
                f"VM: {item['vm_name'] or 'unknown'}"
            )
        for item in attack_result["attack_runs"]:
            print(
                f"Attack run {item['attack_run_id']} (system "
                f"{item['system_id']}): {item['execution_status']}; "
                f"reason: {item['failure_reason']}; "
                f"recovery: {item['recovery_status']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
