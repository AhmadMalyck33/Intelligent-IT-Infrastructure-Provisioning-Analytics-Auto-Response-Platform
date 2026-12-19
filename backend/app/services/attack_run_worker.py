import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from sqlalchemy import update

from app.extensions import db
from app.models import AttackRun, RecoveryLog, System
from app.services.attack_simulation_service import (
    TECHNIQUE_SCENARIOS,
    AttackSimulationService,
)
from app.services.simulation_target_service import (
    UnsupportedSimulationTarget,
    resolve_simulation_target,
)


_executor = ThreadPoolExecutor(
    max_workers=1,
    thread_name_prefix="infrasecure-attack-run",
)
_vm_locks = {}
_vm_locks_guard = threading.Lock()


class AttackRunAlreadyClaimed(RuntimeError):
    pass


def _lock_for_vm(vm_key):
    with _vm_locks_guard:
        return _vm_locks.setdefault(vm_key, threading.Lock())


def _claim_attack_run(attack_run_id):
    try:
        attack_run = db.session.get(AttackRun, attack_run_id)
        if attack_run is None or attack_run.execution_status != "pending":
            db.session.rollback()
            return False

        started_at = datetime.now(timezone.utc)
        evidence_details = dict(attack_run.evidence_details or {})
        evidence_details["worker_status"] = "running"
        evidence_details["worker_started_at"] = started_at.isoformat()
        result = db.session.execute(
            update(AttackRun)
            .where(
                AttackRun.id == attack_run_id,
                AttackRun.execution_status == "pending",
            )
            .values(
                execution_status="running",
                started_at=started_at,
                evidence_details=evidence_details,
            )
        )
        if result.rowcount != 1:
            db.session.rollback()
            return False
        db.session.commit()
        return True
    except Exception:
        db.session.rollback()
        raise


def _record_worker_completion(attack_run_id):
    attack_run = db.session.get(AttackRun, attack_run_id)
    if (
        attack_run is None
        or attack_run.execution_status != "completed"
    ):
        return
    details = dict(attack_run.evidence_details or {})
    details["worker_status"] = "completed"
    attack_run.evidence_details = details
    db.session.commit()


def run_attack_inline(system, attack_run, scenario, vm_key):
    with _lock_for_vm(vm_key):
        if not _claim_attack_run(attack_run.id):
            raise AttackRunAlreadyClaimed(
                "The attack run is no longer pending."
            )
        result = AttackSimulationService.run_prepared_attack_run(
            system,
            scenario,
            attack_run,
        )
        _record_worker_completion(attack_run.id)
        return result


def submit_attack_run(app, attack_run_id, system_id, scenario, vm_key):
    return _executor.submit(
        _run_background,
        app,
        attack_run_id,
        system_id,
        scenario,
        vm_key,
    )


def resume_pending_attack_runs(app):
    submitted = 0
    failed = 0
    with app.app_context():
        pending_ids = [
            run_id
            for (run_id,) in AttackRun.query.filter_by(
                execution_status="pending",
            )
            .order_by(AttackRun.id.asc())
            .with_entities(AttackRun.id)
            .all()
        ]
        scenario_by_test_name = {
            definition["test_name"]: scenario
            for scenario, definition in TECHNIQUE_SCENARIOS.items()
        }
        scenario_by_test_name[
            AttackSimulationService.SSH_AUTH_SCENARIO
        ] = AttackSimulationService.SSH_AUTH_SCENARIO
        for attack_run_id in pending_ids:
            attack_run = db.session.get(AttackRun, attack_run_id)
            if (
                attack_run is None
                or attack_run.execution_status != "pending"
                or not isinstance(attack_run.evidence_details, dict)
                or attack_run.evidence_details.get("worker_status") != "queued"
            ):
                continue
            scenario = scenario_by_test_name.get(attack_run.test_name)
            if (
                scenario is None
                or not isinstance(attack_run.execution_id, str)
                or re.fullmatch(r"[0-9a-f]{32}", attack_run.execution_id)
                is None
            ):
                _mark_worker_failure(
                    app,
                    attack_run_id,
                    RuntimeError("The pending record has no resumable scenario."),
                    worker_status="failed",
                    failure_reason="worker_not_resumable",
                )
                failed += 1
                continue

            system = db.session.get(System, attack_run.system_id)
            if system is None:
                _mark_worker_failure(
                    app,
                    attack_run_id,
                    RuntimeError("The queued target system no longer exists."),
                    worker_status="failed",
                    failure_reason="worker_target_missing",
                )
                failed += 1
                continue
            try:
                target = resolve_simulation_target(system)
            except UnsupportedSimulationTarget as error:
                _mark_worker_failure(
                    app,
                    attack_run_id,
                    error,
                    worker_status="failed",
                    failure_reason="unsupported_simulation_target",
                )
                failed += 1
                continue

            unresolved_recovery = RecoveryLog.query.filter(
                RecoveryLog.system_id == system.id,
                RecoveryLog.recovery_status.in_(
                    ("running", "interrupted", "failed")
                ),
            ).order_by(RecoveryLog.id.desc()).all()
            unresolved_recovery = next(
                (
                    recovery
                    for recovery in unresolved_recovery
                    if recovery.recovery_status == "running"
                    or not (
                        isinstance(recovery.recovery_details, dict)
                        and recovery.recovery_details.get(
                            "post_restore_verified"
                        ) is True
                    )
                ),
                None,
            )
            if unresolved_recovery is not None:
                reason = (
                    "recovery_lock"
                    if unresolved_recovery.recovery_status == "running"
                    else "recovery_unverified"
                )
                _mark_worker_failure(
                    app,
                    attack_run_id,
                    RuntimeError(
                        "A prior VM recovery must be verified before retry."
                    ),
                    worker_status="failed",
                    failure_reason=reason,
                )
                failed += 1
                continue

            try:
                submit_attack_run(
                    app,
                    attack_run_id,
                    system.id,
                    scenario,
                    target.virtualbox_name,
                )
                submitted += 1
            except RuntimeError as error:
                _mark_worker_failure(
                    app,
                    attack_run_id,
                    error,
                    worker_status="unavailable",
                    failure_reason="worker_unavailable",
                )
                failed += 1
    return {"submitted_count": submitted, "failed_count": failed}


def _run_background(app, attack_run_id, system_id, scenario, vm_key):
    with _lock_for_vm(vm_key):
        try:
            with app.app_context():
                attack_run = db.session.get(AttackRun, attack_run_id)
                system = db.session.get(System, system_id)
                if attack_run is None or system is None:
                    raise RuntimeError(
                        "The queued attack run or target no longer exists."
                    )
                if not _claim_attack_run(attack_run_id):
                    return
                AttackSimulationService.run_prepared_attack_run(
                    system,
                    scenario,
                    attack_run,
                )
                _record_worker_completion(attack_run_id)
        except BaseException as error:
            _mark_worker_failure(app, attack_run_id, error)
            app.logger.exception(
                "Background simulation worker failed for attack run %s",
                attack_run_id,
            )
            raise


def _mark_worker_failure(
    app,
    attack_run_id,
    error=None,
    worker_status="crashed",
    failure_reason=None,
):
    with app.app_context():
        try:
            db.session.rollback()
            attack_run = db.session.get(AttackRun, attack_run_id)
            if (
                attack_run is not None
                and attack_run.execution_status in {"pending", "running"}
            ):
                attack_run.execution_status = "failed"
                attack_run.failure_reason = (
                    attack_run.failure_reason
                    or failure_reason
                    or (
                        "worker_interrupted"
                        if isinstance(error, (KeyboardInterrupt, SystemExit))
                        else "worker_error"
                    )
                )
                attack_run.evidence_status = "execution_unverified"
                attack_run.completed_at = datetime.now(timezone.utc)
                details = dict(attack_run.evidence_details or {})
                details["worker_status"] = (
                    "interrupted"
                    if isinstance(error, (KeyboardInterrupt, SystemExit))
                    else worker_status
                )
                if error is not None:
                    details["worker_failure"] = {
                        "error_type": type(error).__name__,
                    }
                if failure_reason:
                    details["missing_evidence_reasons"] = [
                        failure_reason,
                    ]
                attack_run.evidence_details = {
                    **details,
                    "verification_status": "execution_unverified",
                }
                db.session.commit()
        except Exception:
            db.session.rollback()
            app.logger.exception(
                "Could not persist background worker failure for attack run %s",
                attack_run_id,
            )
