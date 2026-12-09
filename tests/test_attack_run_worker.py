import time
from datetime import datetime, timezone
from threading import Event

from app.extensions import db
from app.models import AttackRun
from app.services.attack_simulation_service import AttackSimulationService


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

    def controlled_run(_system, _scenario, attack_run):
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
        assert worker_started.wait(2)

        running = client.get(
            f"/api/attack-runs/{attack_run_id}/status"
        ).get_json()
        assert running["status"] == "running"

        release_worker.set()
        completed = wait_for_status(client, attack_run_id, "completed")
        assert completed["attack_run"]["failure_reason"] is None
        assert db.session.get(AttackRun, attack_run_id).execution_status == (
            "completed"
        )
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
