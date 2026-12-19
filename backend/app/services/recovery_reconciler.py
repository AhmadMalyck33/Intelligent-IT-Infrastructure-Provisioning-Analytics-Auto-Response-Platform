import re
from datetime import datetime, timedelta, timezone

from flask import current_app
from sqlalchemy import func

from app.extensions import db
from app.models import AttackRun, RecoveryLog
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
    reconciled = []

    for stale_row in stale_rows:
        try:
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

            details = locked_row.recovery_details
            vm_name = details.get("vm_name") if isinstance(details, dict) else None
            inspection = _inspect_vm(vm_name)
            current_details = (
                dict(details) if isinstance(details, dict) else {}
            )
            current_details["reconciliation"] = {
                "reconciled_at": now.isoformat(),
                "status": "interrupted",
                "automatic_restore_performed": False,
                "virtualbox_inspection": inspection,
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
        except Exception:
            db.session.rollback()
            raise

    return {
        "reconciled_count": len(reconciled),
        "recoveries": reconciled,
    }


def reconcile_stale_attack_runs(
    max_age_minutes,
    attack_run_ids=None,
    statuses=("pending", "running"),
):
    if (
        isinstance(max_age_minutes, bool)
        or not isinstance(max_age_minutes, int)
        or max_age_minutes <= 0
    ):
        raise ValueError("max_age_minutes must be a positive integer")
    statuses = tuple(statuses)
    if not statuses or any(
        status not in {"pending", "running"} for status in statuses
    ):
        raise ValueError("statuses must contain pending or running states")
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
            return {
                "reconciled_count": 0,
                "deferred_count": 0,
                "attack_runs": [],
            }

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=max_age_minutes)
    age_column = func.coalesce(AttackRun.started_at, AttackRun.created_at)
    query = AttackRun.query.filter(
        AttackRun.execution_status.in_(statuses),
        age_column <= cutoff,
    )
    if attack_run_ids is not None:
        query = query.filter(AttackRun.id.in_(attack_run_ids))

    stale_ids = [
        run_id
        for (run_id,) in query.with_entities(AttackRun.id)
        .order_by(AttackRun.id.asc())
        .all()
    ]
    reconciled = []
    deferred_count = 0
    for run_id in stale_ids:
        try:
            run = (
                AttackRun.query.filter(
                    AttackRun.id == run_id,
                    AttackRun.execution_status.in_(statuses),
                )
                .with_for_update()
                .populate_existing()
                .first()
            )
            if run is None or not _is_stale(run, cutoff):
                db.session.rollback()
                continue

            if (
                run.execution_status == "pending"
                and isinstance(run.evidence_details, dict)
                and run.evidence_details.get("worker_status") == "queued"
            ):
                db.session.rollback()
                continue

            active_recovery = RecoveryLog.query.filter_by(
                system_id=run.system_id,
                recovery_status="running",
            ).first()
            if active_recovery is not None:
                deferred_count += 1
                db.session.rollback()
                continue

            recovery = RecoveryLog.query.filter_by(
                attack_run_id=run.id,
            ).order_by(RecoveryLog.id.desc()).first()
            details = dict(run.evidence_details or {})
            reasons = details.get("missing_evidence_reasons")
            missing_reasons = list(reasons) if isinstance(reasons, list) else []
            if "worker_interrupted" not in missing_reasons:
                missing_reasons.append("worker_interrupted")
            details.update({
                "verification_status": "execution_unverified",
                "worker_status": "interrupted",
                "missing_evidence_reasons": missing_reasons,
                "reconciliation": {
                    "reconciled_at": now.isoformat(),
                    "reason": "stale_worker_after_restart_or_loss",
                    "previous_execution_status": run.execution_status,
                    "recovery_status": (
                        recovery.recovery_status if recovery else "not_created"
                    ),
                    "restoration_verified": (
                        isinstance(recovery.recovery_details, dict)
                        and recovery.recovery_details.get(
                            "post_restore_verified"
                        ) is True
                        if recovery
                        else False
                    ),
                },
            })
            run.execution_status = "failed"
            run.failure_reason = run.failure_reason or "worker_interrupted"
            run.evidence_status = "execution_unverified"
            run.evidence_details = details
            run.completed_at = now
            db.session.commit()
            reconciled.append({
                "attack_run_id": run.id,
                "system_id": run.system_id,
                "execution_status": "failed",
                "failure_reason": run.failure_reason,
                "recovery_status": (
                    recovery.recovery_status if recovery else "not_created"
                ),
            })
        except Exception:
            db.session.rollback()
            raise

    return {
        "reconciled_count": len(reconciled),
        "deferred_count": deferred_count,
        "attack_runs": reconciled,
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
