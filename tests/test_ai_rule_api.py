
def create_test_system(client):
    response = client.post("/api/systems/", json={
        "name": "AI-Rule-Test-System",
        "hostname": "ai-rule-test-01",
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
        "attack_name": "AI Rule Automated Test",
        "execution_status": "pending",
        "description": "Automated API test only. No attack executed."
    })

    assert response.status_code == 201
    return response.get_json()["attack_run"]["id"]


def create_test_ai_rule(client, attack_run_id):
    return client.post("/api/ai-rules/", json={
        "attack_run_id": attack_run_id,
        "rule_name": "Suspicious PowerShell Execution",
        "rule_type": "Sigma",
        "detection_query": "Detect suspicious powershell.exe process execution",
        "explanation": "Test rule for automated API testing.",
        "generated_by": "Automated-Test",
        "model_name": "llama3.2:3b",
        "status": "candidate"
    })


def test_classify_event_validates_sample_id(client):
    response = client.post(
        "/api/ai-rules/classify-event",
        json={"log_sample_id": "52"},
    )
    assert response.status_code == 400


def test_classify_event_rejects_unknown_sample(client):
    response = client.post(
        "/api/ai-rules/classify-event",
        json={"log_sample_id": 999999},
    )
    assert response.status_code == 404


def test_create_ai_rule(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    response = create_test_ai_rule(client, attack_run_id)

    assert response.status_code == 201

    data = response.get_json()["ai_rule"]

    assert data["attack_run_id"] == attack_run_id
    assert data["rule_name"] == "Suspicious PowerShell Execution"
    assert data["rule_type"] == "Sigma"
    assert data["generated_by"] == "Automated-Test"
    assert data["model_name"] == "llama3.2:3b"
    assert data["status"] == "candidate"
    assert data["attack_name"] == "AI Rule Automated Test"
    assert data["technique_id"] == "T1059"
    assert data["technique_name"] == "Command and Scripting Interpreter"


def test_get_all_ai_rules(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    create_test_ai_rule(client, attack_run_id)

    response = client.get("/api/ai-rules/")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert len(data["ai_rules"]) == 1


def test_get_ai_rule_by_id(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    create_response = create_test_ai_rule(client, attack_run_id)
    rule_id = create_response.get_json()["ai_rule"]["id"]

    response = client.get(f"/api/ai-rules/{rule_id}")

    assert response.status_code == 200
    assert response.get_json()["ai_rule"]["id"] == rule_id
    assert response.get_json()["ai_rule"]["attack_name"] == (
        "AI Rule Automated Test"
    )


def test_get_ai_rules_by_attack_run(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    create_test_ai_rule(client, attack_run_id)

    response = client.get(
        f"/api/ai-rules/attack-run/{attack_run_id}"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["attack_run_id"] == attack_run_id
    assert data["total"] == 1
    assert data["ai_rules"][0]["attack_run_id"] == attack_run_id


def test_update_ai_rule(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    create_response = create_test_ai_rule(client, attack_run_id)
    rule_id = create_response.get_json()["ai_rule"]["id"]

    response = client.put(
        f"/api/ai-rules/{rule_id}",
        json={
            "rule_name": "Updated PowerShell Detection Rule",
            "status": "validated",
            "explanation": "Updated during automated testing."
        }
    )

    assert response.status_code == 200

    data = response.get_json()["ai_rule"]

    assert data["rule_name"] == "Updated PowerShell Detection Rule"
    assert data["status"] == "validated"
    assert data["explanation"] == "Updated during automated testing."
    assert data["attack_name"] == "AI Rule Automated Test"


def test_update_ai_rule_status_transitions(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    create_response = create_test_ai_rule(client, attack_run_id)
    rule_id = create_response.get_json()["ai_rule"]["id"]

    response = client.put(
        f"/api/ai-rules/{rule_id}",
        json={"status": "approved"}
    )

    assert response.status_code == 200
    assert response.get_json()["ai_rule"]["status"] == "approved"

    response = client.put(
        f"/api/ai-rules/{rule_id}",
        json={"status": "rejected"}
    )

    assert response.status_code == 200
    assert response.get_json()["ai_rule"]["status"] == "rejected"

    response = client.put(
        f"/api/ai-rules/{rule_id}",
        json={"status": "archived"}
    )

    assert response.status_code == 200
    assert response.get_json()["ai_rule"]["status"] == "archived"


def test_update_ai_rule_rejects_invalid_status(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    create_response = create_test_ai_rule(client, attack_run_id)
    rule_id = create_response.get_json()["ai_rule"]["id"]

    response = client.put(
        f"/api/ai-rules/{rule_id}",
        json={"status": "not_a_real_status"}
    )

    assert response.status_code == 400


def test_create_ai_rule_without_attack_run_id(client):
    response = client.post("/api/ai-rules/", json={
        "rule_name": "Test Rule",
        "rule_type": "Sigma",
        "detection_query": "Test detection query"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "attack_run_id is required"


def test_create_ai_rule_with_nonexistent_attack_run(client):
    response = client.post("/api/ai-rules/", json={
        "attack_run_id": 9999,
        "rule_name": "Test Rule",
        "rule_type": "Sigma",
        "detection_query": "Test detection query"
    })

    assert response.status_code == 404
    assert response.get_json()["error"] == "Attack run not found"


def test_create_ai_rule_without_rule_name(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    response = client.post("/api/ai-rules/", json={
        "attack_run_id": attack_run_id,
        "rule_type": "Sigma",
        "detection_query": "Test detection query"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "rule_name is required"


def test_create_ai_rule_with_empty_detection_query(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    response = client.post("/api/ai-rules/", json={
        "attack_run_id": attack_run_id,
        "rule_name": "Test Rule",
        "rule_type": "Sigma",
        "detection_query": "   "
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "detection_query must be a non-empty string"
    )


def test_get_nonexistent_ai_rule(client):
    response = client.get("/api/ai-rules/9999")

    assert response.status_code == 404
    assert response.get_json()["error"] == "AI detection rule not found"


def test_get_ai_rules_for_nonexistent_attack_run(client):
    response = client.get("/api/ai-rules/attack-run/9999")

    assert response.status_code == 404
    assert response.get_json()["error"] == "Attack run not found"
