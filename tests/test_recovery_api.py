
import pytest

from app.extensions import db
from app.models import System, AttackRun, RecoveryLog


def create_test_data():
    """Create a test system and an associated attack run."""

    system = System(
        name="Recovery Test System",
        hostname="recovery-test",
        ip_address="192.168.56.40",
        os_type="Ubuntu Linux",
        environment="lab",
        status="active",
    )
    db.session.add(system)
    db.session.flush()

    attack_run = AttackRun(
        system_id=system.id,
        technique_id="T1059",
        technique_name="Command and Scripting Interpreter",
        attack_name="Recovery API Test",
        execution_status="pending",
    )
    db.session.add(attack_run)
    db.session.commit()

    return {
        "system_id": system.id,
        "attack_run_id": attack_run.id,
    }


def create_test_recovery(client, extra_data=None):
    """Create a recovery record through the API."""

    ids = create_test_data()

    payload = {
        "system_id": ids["system_id"],
        "attack_run_id": ids["attack_run_id"],
        "recovery_type": "SNAPSHOT_RESTORE",
        "snapshot_identifier": "FYP-Test-Snapshot",
        "recovery_method": "VirtualBox Snapshot",
        "recovery_status": "pending",
        "reason": "Automated API testing only",
        "recovery_details": {
            "test_only": True,
            "restoration_executed": False,
        },
    }

    if extra_data:
        payload.update(extra_data)

    response = client.post("/api/recovery/", json=payload)

    return response, ids


# --------------------------------------------------
# CREATE TESTS
# --------------------------------------------------

def test_create_recovery(client):
    response, ids = create_test_recovery(client)

    assert response.status_code == 201

    data = response.get_json()["recovery"]

    assert data["system_id"] == ids["system_id"]
    assert data["attack_run_id"] == ids["attack_run_id"]
    assert data["recovery_type"] == "SNAPSHOT_RESTORE"
    assert data["recovery_method"] == "VirtualBox Snapshot"
    assert data["recovery_status"] == "pending"
    assert data["recovery_details"]["test_only"] is True


def test_create_recovery_without_recovery_type(client):
    ids = create_test_data()

    response = client.post(
        "/api/recovery/",
        json={
            "system_id": ids["system_id"],
            "recovery_method": "VirtualBox Snapshot",
        },
    )

    assert response.status_code == 400


def test_create_recovery_without_system_id(client):
    response = client.post(
        "/api/recovery/",
        json={
            "recovery_type": "SNAPSHOT_RESTORE",
            "recovery_method": "VirtualBox Snapshot",
        },
    )

    assert response.status_code == 400


def test_create_recovery_without_recovery_method(client):
    ids = create_test_data()

    response = client.post(
        "/api/recovery/",
        json={
            "system_id": ids["system_id"],
            "recovery_type": "SNAPSHOT_RESTORE",
        },
    )

    assert response.status_code == 400


# --------------------------------------------------
# RELATIONSHIP VALIDATION TESTS
# --------------------------------------------------

def test_create_recovery_with_nonexistent_system(client):
    response = client.post(
        "/api/recovery/",
        json={
            "system_id": 99999,
            "recovery_type": "SNAPSHOT_RESTORE",
            "recovery_method": "VirtualBox Snapshot",
        },
    )

    assert response.status_code == 404


def test_create_recovery_with_nonexistent_attack_run(client):
    ids = create_test_data()

    response = client.post(
        "/api/recovery/",
        json={
            "system_id": ids["system_id"],
            "attack_run_id": 99999,
            "recovery_type": "SNAPSHOT_RESTORE",
            "recovery_method": "VirtualBox Snapshot",
        },
    )

    assert response.status_code == 404


def test_create_recovery_with_mismatched_attack_run(client):
    ids = create_test_data()

    another_system = System(
        name="Another Recovery Test System"
    )
    db.session.add(another_system)
    db.session.flush()

    another_attack_run = AttackRun(
        system_id=another_system.id,
        technique_id="T1110",
        technique_name="Brute Force",
        attack_name="Second Recovery Test",
        execution_status="pending",
    )
    db.session.add(another_attack_run)
    db.session.commit()

    response = client.post(
        "/api/recovery/",
        json={
            "system_id": ids["system_id"],
            "attack_run_id": another_attack_run.id,
            "recovery_type": "SNAPSHOT_RESTORE",
            "recovery_method": "VirtualBox Snapshot",
        },
    )

    assert response.status_code == 400


# --------------------------------------------------
# FIELD VALIDATION TESTS
# --------------------------------------------------

def test_create_recovery_with_invalid_status(client):
    response, _ = create_test_recovery(
        client,
        {"recovery_status": "unknown"},
    )

    assert response.status_code == 400


def test_create_recovery_with_empty_recovery_type(client):
    response, _ = create_test_recovery(
        client,
        {"recovery_type": "   "},
    )

    assert response.status_code == 400


def test_create_recovery_with_empty_recovery_method(client):
    response, _ = create_test_recovery(
        client,
        {"recovery_method": ""},
    )

    assert response.status_code == 400


def test_create_recovery_with_invalid_timestamp(client):
    response, _ = create_test_recovery(
        client,
        {"started_at": "not-a-valid-date"},
    )

    assert response.status_code == 400


def test_create_recovery_with_invalid_recovery_details(client):
    response, _ = create_test_recovery(
        client,
        {"recovery_details": ["invalid", "array"]},
    )

    assert response.status_code == 400


def test_create_recovery_with_invalid_system_id(client):
    create_test_data()

    response = client.post(
        "/api/recovery/",
        json={
            "system_id": True,
            "recovery_type": "SNAPSHOT_RESTORE",
            "recovery_method": "VirtualBox Snapshot",
        },
    )

    assert response.status_code == 400


# --------------------------------------------------
# RETRIEVAL TESTS
# --------------------------------------------------

def test_get_all_recoveries(client):
    create_test_recovery(client)

    response = client.get("/api/recovery/")

    assert response.status_code == 200
    assert response.get_json()["total"] == 1


def test_get_recovery_by_id(client):
    create_response, _ = create_test_recovery(client)
    recovery_id = create_response.get_json()["recovery"]["id"]

    response = client.get(f"/api/recovery/{recovery_id}")

    assert response.status_code == 200
    assert response.get_json()["id"] == recovery_id


def test_get_recoveries_by_system(client):
    _, ids = create_test_recovery(client)

    response = client.get(
        f"/api/recovery/system/{ids['system_id']}"
    )

    assert response.status_code == 200
    assert response.get_json()["total"] == 1


def test_get_recoveries_by_attack_run(client):
    _, ids = create_test_recovery(client)

    response = client.get(
        f"/api/recovery/attack-run/{ids['attack_run_id']}"
    )

    assert response.status_code == 200
    assert response.get_json()["total"] == 1


def test_get_nonexistent_recovery(client):
    response = client.get("/api/recovery/99999")

    assert response.status_code == 404


def test_get_recoveries_for_nonexistent_system(client):
    response = client.get("/api/recovery/system/99999")

    assert response.status_code == 404


def test_get_recoveries_for_nonexistent_attack_run(client):
    response = client.get("/api/recovery/attack-run/99999")

    assert response.status_code == 404


# --------------------------------------------------
# UPDATE TESTS
# --------------------------------------------------

def test_update_recovery(client):
    create_response, _ = create_test_recovery(client)
    recovery_id = create_response.get_json()["recovery"]["id"]

    response = client.put(
        f"/api/recovery/{recovery_id}",
        json={
            "reason": "Recovery started during API testing",
        },
    )

    assert response.status_code == 200

    data = response.get_json()["recovery"]

    assert data["recovery_status"] == "pending"
    assert data["reason"] == "Recovery started during API testing"
    assert data["started_at"] is None


def test_update_recovery_to_completed_sets_timestamp(client):
    create_response, _ = create_test_recovery(client)
    recovery_id = create_response.get_json()["recovery"]["id"]

    response = client.put(
        f"/api/recovery/{recovery_id}",
        json={"recovery_status": "completed"},
    )

    assert response.status_code == 400
    assert "verified recovery executor" in response.get_json()["error"]

    unchanged = client.get(f"/api/recovery/{recovery_id}")
    assert unchanged.get_json()["recovery_status"] == "pending"


@pytest.mark.parametrize(
    "claim",
    [
        {"recovery_status": "running"},
        {"recovery_status": "completed"},
        {"completed_at": "2026-12-03T00:00:00Z"},
        {"recovery_details": {"restoration_executed": True}},
        {"recovery_details": {"post_restore_verified": True}},
    ],
)
def test_generic_api_cannot_claim_a_snapshot_was_restored(client, claim):
    response, _ = create_test_recovery(client, claim)

    assert response.status_code == 400
    assert "verified recovery executor" in response.get_json()["error"]


def test_generic_api_cannot_claim_post_restore_verification(client):
    create_response, _ = create_test_recovery(client)
    recovery_id = create_response.get_json()["recovery"]["id"]
    with client.application.app_context():
        recovery = db.session.get(RecoveryLog, recovery_id)
        recovery.recovery_status = "failed"
        recovery.recovery_details = {"post_restore_verified": False}
        db.session.commit()

    response = client.put(
        f"/api/recovery/{recovery_id}",
        json={
            "recovery_details": {
                "restoration_executed": False,
                "post_restore_verified": True,
            },
        },
    )

    assert response.status_code == 400
    assert "verified recovery executor" in response.get_json()["error"]
    with client.application.app_context():
        recovery = db.session.get(RecoveryLog, recovery_id)
        assert recovery.recovery_status == "failed"
        assert recovery.recovery_details["post_restore_verified"] is False


def test_generic_api_cannot_reset_failed_recovery_to_pending(client):
    create_response, _ = create_test_recovery(client)
    recovery_id = create_response.get_json()["recovery"]["id"]
    with client.application.app_context():
        recovery = db.session.get(RecoveryLog, recovery_id)
        recovery.recovery_status = "failed"
        db.session.commit()

    response = client.put(
        f"/api/recovery/{recovery_id}",
        json={"recovery_status": "pending"},
    )

    assert response.status_code == 400
    assert "verified recovery executor" in response.get_json()["error"]
    with client.application.app_context():
        assert db.session.get(
            RecoveryLog, recovery_id
        ).recovery_status == "failed"


def test_update_recovery_with_mismatched_system(client):
    create_response, _ = create_test_recovery(client)
    recovery_id = create_response.get_json()["recovery"]["id"]

    another_system = System(
        name="Recovery Update Mismatch System"
    )
    db.session.add(another_system)
    db.session.commit()

    response = client.put(
        f"/api/recovery/{recovery_id}",
        json={"system_id": another_system.id},
    )

    assert response.status_code == 400


def test_update_recovery_with_invalid_status(client):
    create_response, _ = create_test_recovery(client)
    recovery_id = create_response.get_json()["recovery"]["id"]

    response = client.put(
        f"/api/recovery/{recovery_id}",
        json={"recovery_status": "invalid"},
    )

    assert response.status_code == 400


def test_update_nonexistent_recovery(client):
    response = client.put(
        "/api/recovery/99999",
        json={"recovery_status": "completed"},
    )

    assert response.status_code == 404
