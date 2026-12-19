
from types import SimpleNamespace

from app.extensions import db
from app.models import AttackRun, RecoveryLog


def create_test_system(client):
    response = client.post("/api/systems/", json={
        "name": "Attack-Test-System",
        "hostname": "attack-test-01",
        "os_type": "Ubuntu Linux",
        "environment": "testing",
        "status": "active"
    })

    assert response.status_code == 201

    return response.get_json()["system"]["id"]


def create_test_attack_run(client, system_id):
    return client.post("/api/attack-runs/", json={
        "system_id": system_id,
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "attack_name": "Automated Test Attack",
        "execution_status": "pending",
        "description": "Automated API test only. No attack executed."
    })


def test_create_attack_run(client):
    system_id = create_test_system(client)

    response = create_test_attack_run(client, system_id)

    assert response.status_code == 201

    data = response.get_json()["attack_run"]

    assert data["system_id"] == system_id
    assert data["technique_id"] == "T1059"
    assert data["technique_name"] == "Command and Scripting Interpreter"


def test_attack_run_persists_and_updates_test_name(client):
    system_id = create_test_system(client)
    response = client.post("/api/attack-runs/", json={
        "system_id": system_id,
        "technique_id": "T1053.003",
        "technique_name": "Cron",
        "test_name": "test_cron_comment_file_cleanup",
    })

    assert response.status_code == 201
    run_id = response.get_json()["attack_run"]["id"]
    assert response.get_json()["attack_run"]["test_name"] == (
        "test_cron_comment_file_cleanup"
    )

    update = client.put(
        f"/api/attack-runs/{run_id}",
        json={"test_name": "test_cron_canary_cleanup"},
    )

    assert update.status_code == 200
    assert update.get_json()["attack_run"]["test_name"] == (
        "test_cron_canary_cleanup"
    )


def test_create_attack_run_rejects_invalid_test_name(client):
    system_id = create_test_system(client)

    response = client.post("/api/attack-runs/", json={
        "system_id": system_id,
        "technique_id": "T1053.003",
        "technique_name": "Cron",
        "test_name": "x" * 121,
    })

    assert response.status_code == 400
    assert "test_name" in response.get_json()["error"]


def test_get_all_attack_runs(client):
    system_id = create_test_system(client)

    create_test_attack_run(client, system_id)

    response = client.get("/api/attack-runs/")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["attack_runs"][0]["technique_id"] == "T1059"


def test_simulation_is_rejected_without_counting_a_run_during_recovery(
    app,
    client,
    monkeypatch,
):
    system_id = client.post("/api/systems/", json={
        "name": "Ubuntu Lab Target",
        "hostname": "fyp-linux-target",
        "os_type": "Ubuntu Linux",
        "ip_address": "192.168.56.30",
        "environment": "lab",
        "status": "active",
    }).get_json()["system"]["id"]
    monkeypatch.setattr(
        "app.api.attack_run_routes.resolve_simulation_target",
        lambda system: None,
    )

    with app.app_context():
        db.session.add(RecoveryLog(
            system_id=system_id,
            recovery_type="ATTACK_SIMULATION_SNAPSHOT",
            recovery_method="Per-run snapshot restore",
            recovery_status="running",
            recovery_details={
                "error": (
                    "C:\\private\\restore.sh --force\n"
                    "Traceback (most recent call last):"
                ),
            },
        ))
        db.session.commit()

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 409
    data = response.get_json()
    assert "still restoring" in data["error"]
    assert data["recovery"]["recovery_status"] == "running"
    assert data["recovery_id"] is not None
    response_text = response.get_data(as_text=True)
    assert "C:\\private" not in response_text
    assert "restore.sh" not in response_text
    assert "Traceback" not in response_text
    with app.app_context():
        assert AttackRun.query.filter_by(system_id=system_id).count() == 0


def test_simulation_requires_verified_cleanup_after_interrupted_recovery(
    app,
    client,
    monkeypatch,
):
    system_id = client.post("/api/systems/", json={
        "name": "Unverified Recovery Target",
        "hostname": "fyp-linux-target",
        "os_type": "Ubuntu Linux",
        "ip_address": "192.168.56.30",
        "environment": "lab",
        "status": "active",
    }).get_json()["system"]["id"]
    monkeypatch.setattr(
        "app.api.attack_run_routes.resolve_simulation_target",
        lambda _system: None,
    )
    with app.app_context():
        db.session.add(RecoveryLog(
            system_id=system_id,
            recovery_type="ATTACK_SIMULATION_SNAPSHOT",
            recovery_method="Per-run snapshot restore",
            recovery_status="interrupted",
            recovery_details={"post_restore_verified": False},
        ))
        db.session.commit()

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 409
    assert "restoration is unverified" in response.get_json()["error"]
    assert response.get_json()["recovery_id"] is not None
    with app.app_context():
        assert AttackRun.query.filter_by(system_id=system_id).count() == 0


def test_force_cleanup_reconciles_interrupted_recovery_once(
    app,
    client,
    monkeypatch,
):
    system_id = client.post("/api/systems/", json={
        "name": "Interrupted Recovery Target",
        "hostname": "fyp-linux-target",
        "os_type": "Ubuntu Linux",
        "ip_address": "192.168.56.30",
        "environment": "lab",
        "status": "active",
    }).get_json()["system"]["id"]
    with app.app_context():
        recovery = RecoveryLog(
            system_id=system_id,
            recovery_type="ATTACK_SIMULATION_SNAPSHOT",
            snapshot_identifier="InfraSecure-Attack-Run-1-abcdef01",
            recovery_method="VirtualBox snapshot restore",
            recovery_status="interrupted",
            recovery_details={
                "vm_name": "FYP-Linux-Target",
                "original_vm_state": "running",
                "post_restore_verified": False,
            },
        )
        db.session.add(recovery)
        db.session.commit()
        recovery_id = recovery.id

    calls = []
    monkeypatch.setattr(
        "app.api.attack_run_routes.resolve_simulation_target",
        lambda _system: SimpleNamespace(
            machine_name="default",
            virtualbox_name="FYP-Linux-Target",
        ),
    )
    monkeypatch.setattr(
        "app.services.attack_run_snapshot_service.AttackRunSnapshotService._restore_snapshot",
        classmethod(
            lambda cls, context, verify_marker: calls.append(
                (context["snapshot_name"], verify_marker)
            )
        ),
    )
    monkeypatch.setattr(
        "app.services.attack_run_snapshot_service.AttackRunSnapshotService._restore_power_state",
        classmethod(lambda cls, _context: calls.append("power_state")),
    )

    response = client.post(
        f"/api/attack-runs/system/{system_id}/force-cleanup"
    )

    assert response.status_code == 200
    assert calls == [
        ("InfraSecure-Attack-Run-1-abcdef01", False),
        "power_state",
    ]
    with app.app_context():
        recovery = db.session.get(RecoveryLog, recovery_id)
        assert recovery.recovery_status == "completed"
        assert recovery.recovery_details["post_restore_verified"] is True
        assert recovery.recovery_details["force_cleanup"]["status"] == (
            "completed"
        )


def test_force_cleanup_rejects_non_loopback_clients(client):
    response = client.post(
        "/api/attack-runs/system/1/force-cleanup",
        environ_overrides={"REMOTE_ADDR": "192.168.56.99"},
    )

    assert response.status_code == 403
    assert "local clients" in response.get_json()["error"]


def test_get_attack_run_by_id(client):
    system_id = create_test_system(client)

    create_response = create_test_attack_run(client, system_id)

    attack_run_id = create_response.get_json()["attack_run"]["id"]

    response = client.get(f"/api/attack-runs/{attack_run_id}")

    assert response.status_code == 200

    data = response.get_json()["attack_run"]

    assert data["id"] == attack_run_id
    assert data["technique_id"] == "T1059"


def test_update_attack_run(client):
    system_id = create_test_system(client)

    create_response = create_test_attack_run(client, system_id)

    attack_run_id = create_response.get_json()["attack_run"]["id"]

    response = client.put(f"/api/attack-runs/{attack_run_id}", json={
        "technique_name": "Updated Command Execution Test"
    })

    assert response.status_code == 200

    data = response.get_json()["attack_run"]

    assert data["technique_name"] == "Updated Command Execution Test"
    assert data["execution_status"] == "pending"


def test_create_attack_run_cannot_claim_completed_execution(client):
    system_id = create_test_system(client)

    response = client.post("/api/attack-runs/", json={
        "system_id": system_id,
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "execution_status": "completed"
    })

    assert response.status_code == 400
    assert "verified simulation execution" in response.get_json()["error"]


def test_update_attack_run_cannot_claim_completed_execution(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(
        client,
        system_id
    ).get_json()["attack_run"]["id"]

    response = client.put(
        f"/api/attack-runs/{attack_run_id}",
        json={"execution_status": "completed"}
    )

    assert response.status_code == 400
    assert "verified simulation execution" in response.get_json()["error"]


def test_delete_attack_run(client):
    system_id = create_test_system(client)

    create_response = create_test_attack_run(client, system_id)

    attack_run_id = create_response.get_json()["attack_run"]["id"]

    delete_response = client.delete(
        f"/api/attack-runs/{attack_run_id}"
    )

    assert delete_response.status_code == 200

    get_response = client.get(
        f"/api/attack-runs/{attack_run_id}"
    )

    assert get_response.status_code == 404

def test_create_attack_run_without_system_id(client):
    response = client.post("/api/attack-runs/", json={
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "system_id is required"


def test_create_attack_run_with_nonexistent_system(client):
    response = client.post("/api/attack-runs/", json={
        "system_id": 9999,
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter"
    })

    assert response.status_code == 404
    assert response.get_json()["error"] == "Target system not found"


def test_create_attack_run_without_technique_name(client):
    system_id = create_test_system(client)

    response = client.post("/api/attack-runs/", json={
        "system_id": system_id,
        "technique_id": "T1059"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "technique_name is required"


def test_get_nonexistent_attack_run(client):
    response = client.get("/api/attack-runs/9999")

    assert response.status_code == 404
    assert response.get_json()["error"] == "Attack run not found"
