
def create_test_system(client):
    response = client.post("/api/systems/", json={
        "name": "Baseline-Test-System",
        "hostname": "baseline-test-01",
        "os_type": "Ubuntu Linux",
        "environment": "testing",
        "status": "active"
    })

    assert response.status_code == 201
    return response.get_json()["system"]["id"]


def create_test_attack_run(client, system_id):
    response = client.post("/api/attack-runs/", json={
        "system_id": system_id,
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "attack_name": "Baseline Comparison Test",
        "execution_status": "pending",
        "description": "Automated API test only. No attack executed."
    })

    assert response.status_code == 201
    return response.get_json()["attack_run"]["id"]


def create_test_ai_rule(client, attack_run_id):
    response = client.post("/api/ai-rules/", json={
        "attack_run_id": attack_run_id,
        "rule_name": "Baseline Test AI Rule",
        "rule_type": "Sigma",
        "detection_query": "Detect suspicious PowerShell execution",
        "explanation": "Automated test rule.",
        "generated_by": "Automated-Test",
        "status": "candidate"
    })

    assert response.status_code == 201
    return response.get_json()["ai_rule"]["id"]


def create_test_evaluation(client, attack_run_id, ai_rule_id):
    response = client.post("/api/evaluations/", json={
        "attack_run_id": attack_run_id,
        "ai_rule_id": ai_rule_id,
        "detection_success": True,
        "detection_rate": 0.90,
        "false_positive_rate": 0.05,
        "time_to_detect": 2.5,
        "confidence_score": 0.85,
        "evaluation_status": "completed",
        "evaluation_details": {
            "test_only": True,
            "actual_attack_executed": False
        }
    })

    assert response.status_code == 201
    return response.get_json()["evaluation"]["id"]


def create_test_comparison(client, evaluation_id):
    return client.post("/api/baseline-comparisons/", json={
        "evaluation_id": evaluation_id,
        "baseline_rule_name": "Manual PowerShell Detection",
        "baseline_detection_query": "Detect suspicious PowerShell activity",
        "baseline_detection_rate": 0.80,
        "baseline_false_positive_rate": 0.10,
        "baseline_time_to_detect": 4.0,
        "baseline_confidence_score": 0.70,
        "comparison_details": {
            "test_only": True
        }
    })


def test_create_baseline_comparison(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    response = create_test_comparison(client, evaluation_id)

    assert response.status_code == 201

    data = response.get_json()["comparison"]

    assert data["evaluation_id"] == evaluation_id
    assert data["baseline_rule_name"] == "Manual PowerShell Detection"
    assert data["baseline_detection_rate"] == 0.80
    assert data["baseline_false_positive_rate"] == 0.10
    assert data["baseline_time_to_detect"] == 4.0


def test_calculate_detection_rate_difference(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    response = create_test_comparison(client, evaluation_id)

    data = response.get_json()["comparison"]

    assert response.status_code == 201
    assert abs(data["detection_rate_difference"] - 0.10) < 0.000001


def test_calculate_false_positive_rate_difference(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    response = create_test_comparison(client, evaluation_id)

    data = response.get_json()["comparison"]

    assert response.status_code == 201
    assert abs(data["false_positive_rate_difference"] - (-0.05)) < 0.000001


def test_calculate_detection_time_difference(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    response = create_test_comparison(client, evaluation_id)

    data = response.get_json()["comparison"]

    assert response.status_code == 201
    assert data["time_to_detect_difference"] == -1.5


def test_get_all_baseline_comparisons(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    create_test_comparison(client, evaluation_id)

    response = client.get("/api/baseline-comparisons/")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert len(data["comparisons"]) == 1


def test_get_baseline_comparison_by_id(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    create_response = create_test_comparison(client, evaluation_id)
    comparison_id = create_response.get_json()["comparison"]["id"]

    response = client.get(
        f"/api/baseline-comparisons/{comparison_id}"
    )

    assert response.status_code == 200
    assert response.get_json()["comparison"]["id"] == comparison_id


def test_get_comparisons_by_evaluation(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    create_test_comparison(client, evaluation_id)

    response = client.get(
        f"/api/baseline-comparisons/evaluation/{evaluation_id}"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["evaluation_id"] == evaluation_id
    assert data["total"] == 1
    assert data["comparisons"][0]["evaluation_id"] == evaluation_id


def test_update_baseline_comparison(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    create_response = create_test_comparison(client, evaluation_id)
    comparison_id = create_response.get_json()["comparison"]["id"]

    response = client.put(
        f"/api/baseline-comparisons/{comparison_id}",
        json={
            "baseline_rule_name": "Updated Manual Detection",
            "baseline_detection_rate": 0.75,
            "baseline_false_positive_rate": 0.08,
            "baseline_time_to_detect": 3.0,
            "comparison_details": {
                "test_only": True,
                "updated": True
            }
        }
    )

    assert response.status_code == 200

    data = response.get_json()["comparison"]

    assert data["baseline_rule_name"] == "Updated Manual Detection"
    assert data["baseline_detection_rate"] == 0.75
    assert data["baseline_false_positive_rate"] == 0.08
    assert data["baseline_time_to_detect"] == 3.0

    # Differences should be recalculated after updating the baseline.
    assert abs(data["detection_rate_difference"] - 0.15) < 0.000001
    assert abs(data["false_positive_rate_difference"] - (-0.03)) < 0.000001
    assert data["time_to_detect_difference"] == -0.5


def test_create_comparison_without_evaluation_id(client):
    response = client.post("/api/baseline-comparisons/", json={
        "baseline_rule_name": "Manual Test Rule"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "evaluation_id is required"


def test_create_comparison_with_nonexistent_evaluation(client):
    response = client.post("/api/baseline-comparisons/", json={
        "evaluation_id": 9999,
        "baseline_rule_name": "Manual Test Rule"
    })

    assert response.status_code == 404
    assert response.get_json()["error"] == "Evaluation not found"


def test_create_comparison_without_rule_name(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    response = client.post("/api/baseline-comparisons/", json={
        "evaluation_id": evaluation_id
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "baseline_rule_name is required"


def test_create_comparison_with_invalid_detection_rate(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    response = client.post("/api/baseline-comparisons/", json={
        "evaluation_id": evaluation_id,
        "baseline_rule_name": "Manual Test Rule",
        "baseline_detection_rate": 1.5
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "baseline_detection_rate must be between 0 and 1"
    )


def test_create_comparison_with_negative_detection_time(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)
    ai_rule_id = create_test_ai_rule(client, attack_run_id)
    evaluation_id = create_test_evaluation(
        client, attack_run_id, ai_rule_id
    )

    response = client.post("/api/baseline-comparisons/", json={
        "evaluation_id": evaluation_id,
        "baseline_rule_name": "Manual Test Rule",
        "baseline_time_to_detect": -1
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "baseline_time_to_detect cannot be negative"
    )


def test_get_nonexistent_baseline_comparison(client):
    response = client.get("/api/baseline-comparisons/9999")

    assert response.status_code == 404
    assert response.get_json()["error"] == "Baseline comparison not found"


def test_get_comparisons_for_nonexistent_evaluation(client):
    response = client.get(
        "/api/baseline-comparisons/evaluation/9999"
    )

    assert response.status_code == 404
    assert response.get_json()["error"] == "Evaluation not found"
