
from app.extensions import db
from app.models import Evaluation


def create_test_system(client, name="Evaluation-Test-System"):
    response = client.post("/api/systems/", json={
        "name": name,
        "hostname": "evaluation-test-01",
        "os_type": "Ubuntu Linux",
        "environment": "testing",
        "status": "active"
    })

    assert response.status_code == 201
    return response.get_json()["system"]["id"]


def create_test_attack_run(client, system_id, name="Evaluation-Test-Attack"):
    response = client.post("/api/attack-runs/", json={
        "system_id": system_id,
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "attack_name": name,
        "execution_status": "pending",
        "description": "Automated API test only. No attack executed."
    })

    assert response.status_code == 201
    return response.get_json()["attack_run"]["id"]


def create_test_ai_rule(client, attack_run_id):
    response = client.post("/api/ai-rules/", json={
        "attack_run_id": attack_run_id,
        "rule_name": "Evaluation Test Detection Rule",
        "rule_type": "Sigma",
        "detection_query": "Detect suspicious PowerShell execution",
        "explanation": "Test rule for evaluation API testing.",
        "generated_by": "Automated-Test",
        "model_name": "llama3.2:3b",
        "status": "candidate"
    })

    assert response.status_code == 201
    return response.get_json()["ai_rule"]["id"]


def create_test_evaluation(client, attack_run_id, ai_rule_id):
    return client.post("/api/evaluations/", json={
        "attack_run_id": attack_run_id,
        "ai_rule_id": ai_rule_id,
        "detection_success": True,
        "detection_rate": 0.90,
        "false_positive_rate": 0.05,
        "time_to_detect": 2.5,
        "confidence_score": 0.85,
        "evaluation_status": "pending",
        "evaluation_details": {
            "test_only": True,
            "actual_attack_executed": False
        }
    })


def test_create_evaluation(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    response = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    assert response.status_code == 201

    data = response.get_json()["evaluation"]

    assert data["attack_run_id"] == attack_run_id
    assert data["ai_rule_id"] == ai_rule_id
    assert data["detection_success"] is True
    assert data["detection_rate"] == 0.90
    assert data["false_positive_rate"] == 0.05
    assert data["time_to_detect"] == 2.5
    assert data["confidence_score"] == 0.85
    assert data["evaluation_status"] == "pending"


def test_create_evaluation_accepts_null_confidence_score(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    response = client.post("/api/evaluations/", json={
        "attack_run_id": attack_run_id,
        "ai_rule_id": ai_rule_id,
        "confidence_score": None,
    })

    assert response.status_code == 201
    assert response.get_json()["evaluation"]["confidence_score"] is None


def test_get_all_evaluations(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    create_test_evaluation(client, attack_run_id, ai_rule_id)

    response = client.get("/api/evaluations/")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert len(data["evaluations"]) == 1


def test_get_evaluation_by_id(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    create_response = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    evaluation_id = create_response.get_json()["evaluation"]["id"]

    response = client.get(f"/api/evaluations/{evaluation_id}")

    assert response.status_code == 200
    assert response.get_json()["evaluation"]["id"] == evaluation_id


def test_get_evaluations_by_attack_run(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    create_test_evaluation(client, attack_run_id, ai_rule_id)

    response = client.get(
        f"/api/evaluations/attack-run/{attack_run_id}"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["attack_run_id"] == attack_run_id
    assert data["total"] == 1
    assert data["evaluations"][0]["attack_run_id"] == attack_run_id


def test_get_evaluations_by_ai_rule(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    create_test_evaluation(client, attack_run_id, ai_rule_id)

    response = client.get(
        f"/api/evaluations/ai-rule/{ai_rule_id}"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["ai_rule_id"] == ai_rule_id
    assert data["total"] == 1
    assert data["evaluations"][0]["ai_rule_id"] == ai_rule_id


def test_update_evaluation(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    create_response = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    evaluation_id = create_response.get_json()["evaluation"]["id"]

    response = client.put(
        f"/api/evaluations/{evaluation_id}",
        json={
            "detection_success": True,
            "detection_rate": 0.95,
            "false_positive_rate": 0.02,
            "confidence_score": 0.90,
            "evaluation_details": {
                "test_only": True,
                "updated": True
            }
        }
    )

    assert response.status_code == 200

    data = response.get_json()["evaluation"]

    assert data["detection_rate"] == 0.95
    assert data["false_positive_rate"] == 0.02
    assert data["confidence_score"] == 0.90
    assert data["evaluation_status"] == "pending"
    assert data["evaluated_at"] is None


def test_update_evaluation_cannot_claim_splunk_completion(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    ).get_json()["evaluation"]["id"]

    response = client.put(
        f"/api/evaluations/{evaluation_id}",
        json={"evaluation_status": "completed"},
    )

    assert response.status_code == 400
    assert "Splunk-backed workflow" in response.get_json()["error"]


def test_create_evaluation_cannot_claim_splunk_completion(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    response = client.post("/api/evaluations/", json={
        "attack_run_id": attack_run_id,
        "ai_rule_id": ai_rule_id,
        "evaluation_status": "completed",
    })

    assert response.status_code == 400
    assert "Splunk-backed workflow" in response.get_json()["error"]


def test_completed_evaluation_evidence_cannot_be_manually_changed(
    client,
    app,
):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    ).get_json()["evaluation"]["id"]
    with app.app_context():
        evaluation = db.session.get(Evaluation, evaluation_id)
        evaluation.evaluation_status = "completed"
        db.session.commit()

    response = client.put(
        f"/api/evaluations/{evaluation_id}",
        json={"detection_rate": 0.25},
    )

    assert response.status_code == 409
    assert response.get_json()["error"] == (
        "Completed evaluation evidence is immutable"
    )


def test_create_evaluation_without_attack_run_id(client):
    response = client.post("/api/evaluations/", json={
        "ai_rule_id": 1
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "attack_run_id is required"


def test_create_evaluation_with_nonexistent_attack_run(client):
    response = client.post("/api/evaluations/", json={
        "attack_run_id": 9999,
        "ai_rule_id": 1
    })

    assert response.status_code == 404
    assert response.get_json()["error"] == "Attack run not found"


def test_create_evaluation_with_nonexistent_ai_rule(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    response = client.post("/api/evaluations/", json={
        "attack_run_id": attack_run_id,
        "ai_rule_id": 9999
    })

    assert response.status_code == 404
    assert response.get_json()["error"] == "AI rule not found"


def test_create_evaluation_with_mismatched_ai_rule(client):
    system_id = create_test_system(client)

    first_attack_run_id = create_test_attack_run(
        client, system_id, "First-Evaluation-Attack"
    )

    second_attack_run_id = create_test_attack_run(
        client, system_id, "Second-Evaluation-Attack"
    )

    ai_rule_id = create_test_ai_rule(client, first_attack_run_id)

    response = client.post("/api/evaluations/", json={
        "attack_run_id": second_attack_run_id,
        "ai_rule_id": ai_rule_id
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "AI rule does not belong to the specified attack run"
    )


def test_create_evaluation_with_invalid_detection_rate(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    response = client.post("/api/evaluations/", json={
        "attack_run_id": attack_run_id,
        "ai_rule_id": ai_rule_id,
        "detection_rate": 1.5
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "detection_rate must be between 0 and 1"
    )


def test_create_evaluation_with_invalid_false_positive_rate(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    response = client.post("/api/evaluations/", json={
        "attack_run_id": attack_run_id,
        "ai_rule_id": ai_rule_id,
        "false_positive_rate": -0.1
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "false_positive_rate must be between 0 and 1"
    )


def test_create_evaluation_with_negative_detection_time(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)

    response = client.post("/api/evaluations/", json={
        "attack_run_id": attack_run_id,
        "ai_rule_id": ai_rule_id,
        "time_to_detect": -2
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "time_to_detect cannot be negative"
    )


def test_get_nonexistent_evaluation(client):
    response = client.get("/api/evaluations/9999")

    assert response.status_code == 404
    assert response.get_json()["error"] == "Evaluation not found"
