import time
from datetime import datetime, timezone
from threading import Event

import pytest
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import AttackRun, System
from app.services.attack_simulation_service import AttackSimulationService
from app.services.attack_run_worker import (
    _claim_attack_run,
    resume_pending_attack_runs,
    submit_attack_run,
)


def create_simulation_target(client):
    response = client.post("/api/systems/", json={
        "name": "Async-Simulation-Target",
        "hostname": "fyp-linux-target",
        "ip_address": "192.168.56.30",
        "os_type": "Ubuntu Linux",
        "environment": "lab",
        "status": "active",
    })
    assert response.status_code == 201
    return response.get_json()["system"]["id"]


def wait_for_status(client, attack_run_id, expected_status):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        response = client.get(
            f"/api/attack-runs/{attack_run_id}/status"
        )
        assert response.status_code == 200
        data = response.get_json()
        if data["status"] == expected_status:
            return data
        time.sleep(0.02)
    raise AssertionError(f"Attack run did not reach {expected_status}")


def test_simulation_returns_accepted_and_status_poll_tracks_lifecycle(
    client,
    monkeypatch,
):
    system_id = create_simulation_target(client)
    worker_started = Event()
    release_worker = Event()
    execution_count = 0

    def controlled_run(_system, _scenario, attack_run):
        nonlocal execution_count
        execution_count += 1
        attack_run.execution_status = "running"
        attack_run.started_at = datetime.now(timezone.utc)
        db.session.commit()
        worker_started.set()
        assert release_worker.wait(5)
        attack_run.execution_status = "completed"
        attack_run.completed_at = datetime.now(timezone.utc)
        db.session.commit()
        return {"attack_run": attack_run}

    monkeypatch.setattr(
        AttackSimulationService,
        "run_prepared_attack_run",
        controlled_run,
    )
    try:
        response = client.post("/api/attack-runs/simulate", json={
            "system_id": system_id,
            "scenario": "safe_shell_telemetry",
        })

        assert response.status_code == 202
        accepted = response.get_json()
        attack_run_id = accepted["attack_run"]["id"]
        assert accepted["attack_run"]["execution_status"] == "pending"
        assert accepted["attack_run"]["evidence_details"]["worker_status"] == (
            "queued"
        )
        assert worker_started.wait(2)
        submit_attack_run(
            client.application,
            attack_run_id,
            system_id,
            "safe_shell_telemetry",
            "FYP-Linux-Target",
        )

        running = client.get(
            f"/api/attack-runs/{attack_run_id}/status"
        ).get_json()
        assert running["status"] == "running"
        assert running["attack_run"]["evidence_details"]["worker_status"] == (
            "running"
        )

        release_worker.set()
        completed = wait_for_status(client, attack_run_id, "completed")
        assert completed["attack_run"]["failure_reason"] is None
        assert completed["attack_run"]["evidence_details"]["worker_status"] == (
            "completed"
        )
        assert db.session.get(AttackRun, attack_run_id).execution_status == (
            "completed"
        )
        assert execution_count == 1
    finally:
        release_worker.set()


def test_background_worker_crash_marks_run_failed(client, monkeypatch):
    system_id = create_simulation_target(client)
    worker_started = Event()

    def crash_worker(_system, _scenario, attack_run):
        attack_run.execution_status = "running"
        attack_run.started_at = datetime.now(timezone.utc)
        db.session.commit()
        worker_started.set()
        raise RuntimeError("simulated worker crash")

    monkeypatch.setattr(
        AttackSimulationService,
        "run_prepared_attack_run",
        crash_worker,
    )

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 202
    attack_run_id = response.get_json()["attack_run"]["id"]
    assert worker_started.wait(2)
    failed = wait_for_status(client, attack_run_id, "failed")

    assert failed["failure_reason"] == "worker_error"
    assert failed["attack_run"]["evidence_details"]["worker_status"] == "crashed"
    assert failed["attack_run"]["evidence_details"]["worker_failure"] == {
        "error_type": "RuntimeError",
    }


def test_failed_worker_claim_rolls_back_before_safe_retry(client, monkeypatch):
    system_id = create_simulation_target(client)
    with client.application.app_context():
        attack_run = AttackRun(
            system_id=system_id,
            technique_id="T1059.004",
            technique_name="Command and Scripting Interpreter: Unix Shell",
            execution_status="pending",
        )
        db.session.add(attack_run)
        db.session.commit()
        attack_run_id = attack_run.id
        original_commit = db.session.commit

        def fail_commit():
            raise SQLAlchemyError("simulated claim persistence failure")

        monkeypatch.setattr(db.session, "commit", fail_commit)
        with pytest.raises(SQLAlchemyError, match="claim persistence"):
            _claim_attack_run(attack_run_id)
        monkeypatch.setattr(db.session, "commit", original_commit)

        assert _claim_attack_run(attack_run_id) is True
        assert _claim_attack_run(attack_run_id) is False
        assert db.session.get(
            AttackRun,
            attack_run_id,
        ).execution_status == "running"


def test_restart_resubmits_only_unclaimed_pending_scenarios(client, monkeypatch):
    system_id = create_simulation_target(client)
    with client.application.app_context():
        system = db.session.get(System, system_id)
        attack_run = AttackSimulationService.prepare_attack_run(
            system,
            "safe_shell_telemetry",
        )
        attack_run_id = attack_run.id
    execution_count = 0

    def complete_resumed_run(_system, _scenario, run):
        nonlocal execution_count
        execution_count += 1
        run.execution_status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        db.session.commit()
        return {"attack_run": run}

    monkeypatch.setattr(
        AttackSimulationService,
        "run_prepared_attack_run",
        complete_resumed_run,
    )

    result = resume_pending_attack_runs(client.application)

    assert result == {"submitted_count": 1, "failed_count": 0}
    completed = wait_for_status(client, attack_run_id, "completed")
    assert completed["attack_run"]["evidence_details"]["worker_status"] == (
        "completed"
    )
    assert execution_count == 1


def test_background_worker_interruption_is_recorded_as_unverified(
    client,
    monkeypatch,
):
    system_id = create_simulation_target(client)

    def interrupt_worker(_system, _scenario, _attack_run):
        raise KeyboardInterrupt()

    monkeypatch.setattr(
        AttackSimulationService,
        "run_prepared_attack_run",
        interrupt_worker,
    )
    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 202
    attack_run_id = response.get_json()["attack_run"]["id"]
    failed = wait_for_status(client, attack_run_id, "failed")

    assert failed["failure_reason"] == "worker_interrupted"
    assert failed["attack_run"]["evidence_status"] == "execution_unverified"
    assert failed["attack_run"]["evidence_details"]["worker_status"] == (
        "interrupted"
    )


def test_simulation_status_remains_loopback_only(client):
    created = client.post("/api/systems/", json={
        "name": "Remote-Status-Target",
        "ip_address": "192.168.56.30",
    })
    assert created.status_code == 201

    response = client.get(
        "/api/attack-runs/1/status",
        environ_base={"REMOTE_ADDR": "192.168.56.10"},
    )

    assert response.status_code == 403


def test_simulation_status_requires_api_key(client):
    response = client.get(
        "/api/attack-runs/1/status",
        headers={"X-API-Key": "wrong-key"},
    )

    assert response.status_code == 401
