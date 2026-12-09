import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from app.extensions import db
from app.models import AttackRun, System
from app.services.attack_simulation_service import AttackSimulationService


_executor = ThreadPoolExecutor(
    max_workers=1,
    thread_name_prefix="infrasecure-attack-run",
)
_vm_locks = {}
_vm_locks_guard = threading.Lock()


def _lock_for_vm(vm_key):
    with _vm_locks_guard:
        return _vm_locks.setdefault(vm_key, threading.Lock())


def run_attack_inline(system, attack_run, scenario, vm_key):
    with _lock_for_vm(vm_key):
        return AttackSimulationService.run_prepared_attack_run(
            system,
            scenario,
            attack_run,
        )


def submit_attack_run(app, attack_run_id, system_id, scenario, vm_key):
    return _executor.submit(
        _run_background,
        app,
        attack_run_id,
        system_id,
        scenario,
        vm_key,
    )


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
                if attack_run.execution_status != "pending":
                    return
                AttackSimulationService.run_prepared_attack_run(
                    system,
                    scenario,
                    attack_run,
                )
        except BaseException:
            _mark_worker_failure(app, attack_run_id)
            app.logger.exception(
                "Background simulation worker failed for attack run %s",
                attack_run_id,
            )
            raise


def _mark_worker_failure(app, attack_run_id):
    with app.app_context():
        try:
            db.session.rollback()
            attack_run = db.session.get(AttackRun, attack_run_id)
            if (
                attack_run is not None
                and attack_run.execution_status in {"pending", "running"}
            ):
                attack_run.execution_status = "failed"
                attack_run.failure_reason = "worker_error"
                attack_run.evidence_status = "execution_unverified"
                attack_run.completed_at = datetime.now(timezone.utc)
                attack_run.evidence_details = {
                    **(attack_run.evidence_details or {}),
                    "verification_status": "execution_unverified",
                    "worker_status": "crashed",
                }
                db.session.commit()
        except Exception:
            db.session.rollback()
            app.logger.exception(
                "Could not persist background worker failure for attack run %s",
                attack_run_id,
            )
