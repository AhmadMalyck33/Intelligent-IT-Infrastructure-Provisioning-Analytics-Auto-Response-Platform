import re
from datetime import datetime, timedelta, timezone

from flask import current_app
from sqlalchemy import func

from app.extensions import db
from app.models import RecoveryLog
from app.services.vm_control import VMControlError, VirtualBoxControl


ATTACK_SNAPSHOT_PREFIX = "InfraSecure-Attack-Run-"
ALLOWED_VM_NAME = re.compile(
    r"(?:InfraSecure-target(?:0[2-9]|[1-6][0-9]|70)|FYP-Linux-Target)\Z"
)
VM_STATE = re.compile(r'^VMState="([^"]+)"$', re.MULTILINE)
VM_UUID = re.compile(r'^UUID="([^"]+)"$', re.MULTILINE)


def reconcile_stale_recoveries(max_age_minutes, attack_run_ids=None):
    if (
        isinstance(max_age_minutes, bool)
        or not isinstance(max_age_minutes, int)
        or max_age_minutes <= 0
    ):
        raise ValueError("max_age_minutes must be a positive integer")

    if attack_run_ids is not None:
        attack_run_ids = tuple(attack_run_ids)
        if any(
            isinstance(run_id, bool)
            or not isinstance(run_id, int)
            or run_id <= 0
            for run_id in attack_run_ids
        ):
            raise ValueError("attack_run_ids must contain positive integers")
        if not attack_run_ids:
            return {"reconciled_count": 0, "recoveries": []}

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=max_age_minutes)
    age_column = func.coalesce(
        RecoveryLog.started_at,
        RecoveryLog.created_at,
    )
    query = RecoveryLog.query.filter(
        RecoveryLog.recovery_status == "running",
        age_column <= cutoff,
    )
    if attack_run_ids is not None:
        query = query.filter(RecoveryLog.attack_run_id.in_(attack_run_ids))

    stale_rows = query.order_by(RecoveryLog.id.asc()).all()
    inspection_cache = {}
    reconciled = []

    for stale_row in stale_rows:
        details = stale_row.recovery_details
        vm_name = details.get("vm_name") if isinstance(details, dict) else None
        if vm_name not in inspection_cache:
            inspection_cache[vm_name] = _inspect_vm(vm_name)

        locked_row = (
            RecoveryLog.query.filter_by(
                id=stale_row.id,
                recovery_status="running",
            )
            .with_for_update()
            .populate_existing()
            .first()
        )
        if locked_row is None or not _is_stale(locked_row, cutoff):
            db.session.rollback()
            continue

        current_details = locked_row.recovery_details
        if not isinstance(current_details, dict):
            current_details = {}
        else:
            current_details = dict(current_details)
        current_details["reconciliation"] = {
            "reconciled_at": now.isoformat(),
            "status": "interrupted",
            "automatic_restore_performed": False,
            "virtualbox_inspection": inspection_cache[vm_name],
        }
        locked_row.recovery_details = current_details
        locked_row.recovery_status = "interrupted"
        locked_row.completed_at = now
        db.session.commit()
        reconciled.append({
            "recovery_id": locked_row.id,
            "system_id": locked_row.system_id,
            "attack_run_id": locked_row.attack_run_id,
            "vm_name": vm_name,
            "recovery_status": "interrupted",
        })

    return {
        "reconciled_count": len(reconciled),
        "recoveries": reconciled,
    }


def _is_stale(recovery, cutoff):
    started_at = recovery.started_at or recovery.created_at
    if started_at is None:
        return False
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)
    else:
        started_at = started_at.astimezone(timezone.utc)
    return started_at <= cutoff


def _inspect_vm(vm_name):
    if not isinstance(vm_name, str) or ALLOWED_VM_NAME.fullmatch(vm_name) is None:
        return {
            "status": "skipped",
            "reason": "VM name is missing or is not an allowed lab VM",
            "vm_name": vm_name if isinstance(vm_name, str) else None,
            "vm_state": None,
            "vm_uuid": None,
            "leftover_attack_snapshots": [],
        }

    state = None
    uuid = None
    state_error = None
    snapshots = []
    snapshots_error = None

    try:
        output = VirtualBoxControl.run_vbox(
            ("showvminfo", vm_name, "--machinereadable")
        ).stdout
        state_match = VM_STATE.search(output)
        uuid_match = VM_UUID.search(output)
        state = state_match.group(1) if state_match else None
        uuid = uuid_match.group(1) if uuid_match else None
        if state is None:
            state_error = "VirtualBox did not report the VM state"
    except VMControlError as error:
        state_error = str(error)

    try:
        output = VirtualBoxControl.run_vbox(
            ("snapshot", vm_name, "list", "--machinereadable")
        ).stdout
        snapshots = [
            {"name": snapshot["name"], "uuid": snapshot["uuid"]}
            for snapshot in VirtualBoxControl.parse_snapshot_list(output)
            if snapshot["name"].startswith(ATTACK_SNAPSHOT_PREFIX)
        ]
    except VMControlError as error:
        snapshots_error = str(error)

    inspection = {
        "status": (
            "inspected"
            if state_error is None and snapshots_error is None
            else "partial"
        ),
        "vm_name": vm_name,
        "vm_state": state,
        "vm_uuid": uuid,
        "leftover_attack_snapshots": snapshots,
    }
    if state_error is not None:
        inspection["vm_state_error"] = state_error
    if snapshots_error is not None:
        inspection["snapshot_list_error"] = snapshots_error
    if state_error is not None or snapshots_error is not None:
        current_app.logger.warning(
            "Recovery reconciliation inspection was incomplete for VM %s",
            vm_name,
        )
    return inspection
