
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


def test_get_all_attack_runs(client):
    system_id = create_test_system(client)

    create_test_attack_run(client, system_id)

    response = client.get("/api/attack-runs/")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["attack_runs"][0]["technique_id"] == "T1059"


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
