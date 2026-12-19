#!/usr/bin/env python3
"""Review or explicitly delete old, retained InfraSecure attack snapshots."""

import argparse
import re
import sys
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


BACKEND_PATH = Path(__file__).resolve().parents[1]
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))

from app import create_app
from app.extensions import db
from app.models import RecoveryLog
from app.services.vm_control import VMControlError, VirtualBoxControl


SNAPSHOT_PREFIX = "InfraSecure-Attack-Run-"
VM_NAME_PATTERN = re.compile(
    r"(?:InfraSecure-target(?:0[2-9]|[1-6][0-9]|70)|FYP-Linux-Target)"
)


def parse_days(value):
    try:
        days = int(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(
            "days must be a positive integer"
        ) from error
    if days < 1:
        raise argparse.ArgumentTypeError("days must be a positive integer")
    return days


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Review completed, retained InfraSecure attack snapshots. "
            "This is a dry run unless --apply is supplied."
        )
    )
    parser.add_argument(
        "--older-than-days",
        type=parse_days,
        default=30,
        metavar="N",
        help="select snapshots completed more than N days ago (default: 30)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="delete selected snapshots after exact per-VM confirmation",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="list candidates without deleting snapshots (the default)",
    )
    return parser


def find_retained_snapshots(older_than_days, now=None):
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=older_than_days)
    records = (
        RecoveryLog.query.filter_by(
            recovery_type="ATTACK_SIMULATION_SNAPSHOT",
            recovery_status="completed",
        )
        .filter(
            RecoveryLog.snapshot_identifier.like(f"{SNAPSHOT_PREFIX}%"),
            RecoveryLog.completed_at.isnot(None),
            RecoveryLog.completed_at <= cutoff,
        )
        .order_by(RecoveryLog.completed_at, RecoveryLog.id)
        .all()
    )

    candidates = []
    for record in records:
        details = record.recovery_details
        if (
            not isinstance(details, dict)
            or details.get("snapshot_retained") is not True
        ):
            continue
        candidates.append({
            "record": record,
            "recovery_id": record.id,
            "snapshot_name": record.snapshot_identifier,
            "snapshot_uuid": details.get("snapshot_uuid"),
            "vm_name": details.get("vm_name"),
            "completed_at": record.completed_at,
        })
    return candidates


def inspect_snapshots(candidates):
    by_vm = defaultdict(list)
    for candidate in candidates:
        by_vm[candidate["vm_name"]].append(candidate)

    for vm_name, vm_candidates in by_vm.items():
        if (
            not isinstance(vm_name, str)
            or VM_NAME_PATTERN.fullmatch(vm_name) is None
        ):
            for candidate in vm_candidates:
                candidate["present"] = False
                candidate["status"] = "unapproved VM name; not inspected"
            continue

        output = VirtualBoxControl.run_vbox(
            ("snapshot", vm_name, "list", "--machinereadable")
        ).stdout
        snapshots = VirtualBoxControl.parse_snapshot_list(output)
        snapshots_by_uuid = {
            snapshot["uuid"].casefold(): snapshot["name"]
            for snapshot in snapshots
            if isinstance(snapshot["uuid"], str)
        }

        for candidate in vm_candidates:
            snapshot_uuid = candidate["snapshot_uuid"]
            try:
                normalized_uuid = str(uuid.UUID(snapshot_uuid))
            except (AttributeError, TypeError, ValueError):
                candidate["present"] = False
                candidate["status"] = "missing or invalid snapshot UUID"
                continue
            is_present = (
                snapshots_by_uuid.get(normalized_uuid.casefold())
                == candidate["snapshot_name"]
            )
            candidate["present"] = is_present
            candidate["status"] = (
                "present"
                if is_present
                else "not found by matching name and UUID"
            )
    return candidates


def apply_cleanup(candidates, confirm=None):
    if confirm is None:
        confirm = input

    by_vm = defaultdict(list)
    for candidate in candidates:
        if candidate["present"]:
            by_vm[candidate["vm_name"]].append(candidate)

    deleted = 0
    for vm_name, vm_candidates in by_vm.items():
        confirmation = confirm(
            f"Type '{vm_name}' to confirm deletion of "
            f"{len(vm_candidates)} retained snapshot(s) for this VM: "
        )
        if confirmation.strip() != vm_name:
            print(f"Skipped {vm_name}: per-VM confirmation did not match.")
            continue

        output = VirtualBoxControl.run_vbox(
            ("snapshot", vm_name, "list", "--machinereadable")
        ).stdout
        snapshots = VirtualBoxControl.parse_snapshot_list(output)
        current_snapshots = {
            snapshot["uuid"].casefold(): snapshot["name"]
            for snapshot in snapshots
            if isinstance(snapshot["uuid"], str)
        }

        for candidate in vm_candidates:
            snapshot_uuid = str(uuid.UUID(candidate["snapshot_uuid"]))
            if (
                current_snapshots.get(snapshot_uuid.casefold())
                != candidate["snapshot_name"]
            ):
                print(
                    f"Skipped recovery {candidate['recovery_id']}: "
                    "the snapshot changed after inspection."
                )
                continue

            VirtualBoxControl.run_vbox(
                ("snapshot", vm_name, "delete", snapshot_uuid)
            )
            details = dict(candidate["record"].recovery_details or {})
            details["snapshot_retained"] = False
            details["snapshot_retained_reason"] = "retention_cleanup"
            candidate["record"].recovery_details = details
            db.session.commit()
            print(
                f"Deleted {candidate['snapshot_name']} "
                f"(recovery {candidate['recovery_id']}) from {vm_name}."
            )
            deleted += 1
    return deleted


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.apply and args.dry_run:
        parser.error("--apply and --dry-run cannot be combined")

    app = create_app({
        "RECOVERY_RECONCILER_ON_STARTUP": False,
        "ATTACK_RUN_RECONCILER_ON_STARTUP": False,
    })
    with app.app_context():
        try:
            candidates = find_retained_snapshots(args.older_than_days)
            inspect_snapshots(candidates)
            for candidate in candidates:
                print(
                    f"Recovery {candidate['recovery_id']}: "
                    f"{candidate['snapshot_name']} on {candidate['vm_name']} "
                    f"({candidate['snapshot_uuid']}); "
                    f"completed {candidate['completed_at'].isoformat()}; "
                    f"{candidate['status']}."
                )

            if not args.apply:
                print("Dry run only. No snapshots or database records were changed.")
                return 0

            deleted = apply_cleanup(candidates)
            print(f"Deleted {deleted} retained snapshot(s).")
            return 0
        except VMControlError as error:
            db.session.rollback()
            print(f"VM snapshot inspection or cleanup failed: {error}", file=sys.stderr)
            return 1


if __name__ == "__main__":
    raise SystemExit(main())
