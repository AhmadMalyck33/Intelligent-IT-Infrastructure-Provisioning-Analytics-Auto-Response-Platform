
import pytest

from app.extensions import db
from app.models import System, AttackRun, AIRule, Evaluation


def create_test_data():
    """Create related database records for auto-response tests."""

    system = System(
        name="Auto Response Test System",
        hostname="auto-response-test",
        ip_address="192.168.56.30",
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
        attack_name="Auto Response Test",
        execution_status="pending",
    )
    db.session.add(attack_run)
    db.session.flush()

    ai_rule = AIRule(
        attack_run_id=attack_run.id,
        rule_name="Test PowerShell Detection",
        rule_type="Sigma",
        detection_query="Detect suspicious process execution",
    )
    db.session.add(ai_rule)
    db.session.flush()

    evaluation = Evaluation(
        attack_run_id=attack_run.id,
        ai_rule_id=ai_rule.id,
        detection_success=True,
        detection_rate=0.90,
        false_positive_rate=0.05,
        time_to_detect=2.5,
        confidence_score=0.85,
        evaluation_status="completed",
    )
    db.session.add(evaluation)
    db.session.commit()

    return {
        "system_id": system.id,
        "attack_run_id": attack_run.id,
        "ai_rule_id": ai_rule.id,
        "evaluation_id": evaluation.id,
    }


def create_test_response(client, data=None):
    """Create a valid auto-response log through the API."""

    ids = create_test_data()

    payload = {
        "attack_run_id": ids["attack_run_id"],
        "evaluation_id": ids["evaluation_id"],
        "system_id": ids["system_id"],
        "response_type": "SIMULATED_IP_BLOCK",
        "target": "192.168.56.30",
        "action_description": "Test-only response record",
        "trigger_reason": "Automated API testing",
        "confidence_score": 0.90,
        "execution_status": "pending",
        "is_reversible": True,
        "result_details": {
            "test_only": True,
            "action_executed": False,
        },
    }

    if data:
        payload.update(data)

    response = client.post("/api/auto-responses/", json=payload)

    return response, ids


# --------------------------------------------------
# CREATE TESTS
# --------------------------------------------------

def test_create_auto_response(client):
    response, ids = create_test_response(client)

    assert response.status_code == 201

    data = response.get_json()["response"]

    assert data["attack_run_id"] == ids["attack_run_id"]
    assert data["evaluation_id"] == ids["evaluation_id"]
    assert data["system_id"] == ids["system_id"]
    assert data["response_type"] == "SIMULATED_IP_BLOCK"
    assert data["execution_status"] == "pending"
    assert data["is_reversible"] is True


def test_create_auto_response_without_attack_run_id(client):
    ids = create_test_data()

    response = client.post(
        "/api/auto-responses/",
        json={
            "system_id": ids["system_id"],
            "response_type": "SIMULATED_IP_BLOCK",
        },
    )

    assert response.status_code == 400


def test_create_auto_response_without_system_id(client):
    ids = create_test_data()

    response = client.post(
        "/api/auto-responses/",
        json={
            "attack_run_id": ids["attack_run_id"],
            "response_type": "SIMULATED_IP_BLOCK",
        },
    )

    assert response.status_code == 400


def test_create_auto_response_without_response_type(client):
    ids = create_test_data()

    response = client.post(
        "/api/auto-responses/",
        json={
            "attack_run_id": ids["attack_run_id"],
            "system_id": ids["system_id"],
        },
    )

    assert response.status_code == 400


# --------------------------------------------------
# RELATIONSHIP VALIDATION TESTS
# --------------------------------------------------

def test_create_response_with_nonexistent_attack_run(client):
    ids = create_test_data()

    response = client.post(
        "/api/auto-responses/",
        json={
            "attack_run_id": 99999,
            "system_id": ids["system_id"],
            "response_type": "SIMULATED_IP_BLOCK",
        },
    )

    assert response.status_code == 404


def test_create_response_with_nonexistent_system(client):
    ids = create_test_data()

    response = client.post(
        "/api/auto-responses/",
        json={
            "attack_run_id": ids["attack_run_id"],
            "system_id": 99999,
            "response_type": "SIMULATED_IP_BLOCK",
        },
    )

    assert response.status_code == 404


def test_create_response_with_mismatched_system(client):
    ids = create_test_data()

    another_system = System(name="Another Test System")
    db.session.add(another_system)
    db.session.commit()

    response = client.post(
        "/api/auto-responses/",
        json={
            "attack_run_id": ids["attack_run_id"],
            "system_id": another_system.id,
            "response_type": "SIMULATED_IP_BLOCK",
        },
    )

    assert response.status_code == 400


def test_create_response_with_nonexistent_evaluation(client):
    ids = create_test_data()

    response = client.post(
        "/api/auto-responses/",
        json={
            "attack_run_id": ids["attack_run_id"],
            "system_id": ids["system_id"],
            "evaluation_id": 99999,
            "response_type": "SIMULATED_IP_BLOCK",
        },
    )

    assert response.status_code == 404


def test_create_response_with_mismatched_evaluation(client):
    ids = create_test_data()

    another_attack_run = AttackRun(
        system_id=ids["system_id"],
        technique_id="T1110",
        technique_name="Brute Force",
        attack_name="Second Test Attack",
        execution_status="pending",
    )
    db.session.add(another_attack_run)
    db.session.flush()

    another_rule = AIRule(
        attack_run_id=another_attack_run.id,
        rule_name="Second Test Rule",
        rule_type="Sigma",
        detection_query="Test query",
    )
    db.session.add(another_rule)
    db.session.flush()

    another_evaluation = Evaluation(
        attack_run_id=another_attack_run.id,
        ai_rule_id=another_rule.id,
    )
    db.session.add(another_evaluation)
    db.session.commit()

    response = client.post(
        "/api/auto-responses/",
        json={
            "attack_run_id": ids["attack_run_id"],
            "system_id": ids["system_id"],
            "evaluation_id": another_evaluation.id,
            "response_type": "SIMULATED_IP_BLOCK",
        },
    )

    assert response.status_code == 400


# --------------------------------------------------
# OPTIONAL FIELD VALIDATION TESTS
# --------------------------------------------------

def test_create_response_with_invalid_confidence(client):
    response, _ = create_test_response(
        client,
        {"confidence_score": 1.5},
    )

    assert response.status_code == 400


def test_create_response_with_negative_confidence(client):
    response, _ = create_test_response(
        client,
        {"confidence_score": -0.1},
    )

    assert response.status_code == 400


def test_create_response_with_invalid_status(client):
    response, _ = create_test_response(
        client,
        {"execution_status": "unknown"},
    )

    assert response.status_code == 400


def test_create_response_with_invalid_reversibility(client):
    response, _ = create_test_response(
        client,
        {"is_reversible": "yes"},
    )

    assert response.status_code == 400


def test_create_response_with_invalid_timestamp(client):
    response, _ = create_test_response(
        client,
        {"executed_at": "not-a-valid-date"},
    )

    assert response.status_code == 400


def test_create_response_with_invalid_result_details(client):
    response, _ = create_test_response(
        client,
        {"result_details": ["invalid", "array"]},
    )

    assert response.status_code == 400


# --------------------------------------------------
# RETRIEVAL TESTS
# --------------------------------------------------

def test_get_all_auto_responses(client):
    create_test_response(client)

    response = client.get("/api/auto-responses/")

    assert response.status_code == 200
    assert response.get_json()["total"] == 1


def test_get_auto_response_by_id(client):
    create_response, _ = create_test_response(client)
    response_id = create_response.get_json()["response"]["id"]

    response = client.get(f"/api/auto-responses/{response_id}")

    assert response.status_code == 200
    assert response.get_json()["id"] == response_id


def test_get_responses_by_attack_run(client):
    _, ids = create_test_response(client)

    response = client.get(
        f"/api/auto-responses/attack-run/{ids['attack_run_id']}"
    )

    assert response.status_code == 200
    assert response.get_json()["total"] == 1


def test_get_responses_by_system(client):
    _, ids = create_test_response(client)

    response = client.get(
        f"/api/auto-responses/system/{ids['system_id']}"
    )

    assert response.status_code == 200
    assert response.get_json()["total"] == 1


def test_get_responses_by_evaluation(client):
    _, ids = create_test_response(client)

    response = client.get(
        f"/api/auto-responses/evaluation/{ids['evaluation_id']}"
    )

    assert response.status_code == 200
    assert response.get_json()["total"] == 1


def test_get_nonexistent_auto_response(client):
    response = client.get("/api/auto-responses/99999")

    assert response.status_code == 404


def test_get_responses_for_nonexistent_attack_run(client):
    response = client.get("/api/auto-responses/attack-run/99999")

    assert response.status_code == 404


def test_get_responses_for_nonexistent_system(client):
    response = client.get("/api/auto-responses/system/99999")

    assert response.status_code == 404


def test_get_responses_for_nonexistent_evaluation(client):
    response = client.get("/api/auto-responses/evaluation/99999")

    assert response.status_code == 404


# --------------------------------------------------
# UPDATE TESTS
# --------------------------------------------------

def test_update_auto_response(client):
    create_response, _ = create_test_response(client)
    response_id = create_response.get_json()["response"]["id"]

    response = client.put(
        f"/api/auto-responses/{response_id}",
        json={
            "execution_status": "completed",
            "action_description": "Updated test-only response record",
        },
    )

    assert response.status_code == 400
    assert "verified response executor" in response.get_json()["error"]

    unchanged = client.get(f"/api/auto-responses/{response_id}")
    assert unchanged.get_json()["execution_status"] == "pending"


@pytest.mark.parametrize(
    "claim",
    [
        {"execution_status": "completed"},
        {"execution_status": "running"},
        {"result_details": {"action_executed": True}},
        {"executed_at": "2026-12-03T00:00:00Z"},
    ],
)
def test_generic_api_cannot_claim_a_response_was_executed(client, claim):
    response, _ = create_test_response(client, claim)

    assert response.status_code == 400
    assert "verified response executor" in response.get_json()["error"]


def test_update_auto_response_with_mismatched_system(client):
    create_response, ids = create_test_response(client)
    response_id = create_response.get_json()["response"]["id"]

    another_system = System(name="Update Mismatch System")
    db.session.add(another_system)
    db.session.commit()

    response = client.put(
        f"/api/auto-responses/{response_id}",
        json={"system_id": another_system.id},
    )

    assert response.status_code == 400


def test_update_nonexistent_auto_response(client):
    response = client.put(
        "/api/auto-responses/99999",
        json={"execution_status": "completed"},
    )

    assert response.status_code == 404
