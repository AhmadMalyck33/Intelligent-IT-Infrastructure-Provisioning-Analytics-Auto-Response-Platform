
def create_test_system(client):
    response = client.post("/api/systems/", json={
        "name": "Log-Test-System",
        "hostname": "log-test-01",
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
        "attack_name": "Log Sample Automated Test",
        "execution_status": "pending",
        "description": "Automated API test only. No attack executed."
    })

    assert response.status_code == 201
    return response.get_json()["attack_run"]["id"]


def create_test_log_sample(client, attack_run_id):
    return client.post("/api/log-samples/", json={
        "attack_run_id": attack_run_id,
        "source": "Automated-Test-Source",
        "event_type": "Process Creation",
        "log_level": "Information",
        "raw_log": "A test process creation event was recorded.",
        "parsed_data": {
            "event_id": 4688,
            "process_name": "powershell.exe",
            "technique_id": "T1059",
            "test_only": True
        }
    })


def test_create_log_sample(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    response = create_test_log_sample(client, attack_run_id)

    assert response.status_code == 201

    data = response.get_json()["log_sample"]

    assert data["attack_run_id"] == attack_run_id
    assert data["source"] == "Automated-Test-Source"
    assert data["event_type"] == "Process Creation"
    assert data["log_level"] == "Information"
    assert data["parsed_data"]["event_id"] == 4688


def test_get_all_log_samples(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    create_test_log_sample(client, attack_run_id)

    response = client.get("/api/log-samples/")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert len(data["log_samples"]) == 1


def test_get_log_sample_by_id(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    create_response = create_test_log_sample(client, attack_run_id)
    log_sample_id = create_response.get_json()["log_sample"]["id"]

    response = client.get(f"/api/log-samples/{log_sample_id}")

    assert response.status_code == 200
    assert response.get_json()["log_sample"]["id"] == log_sample_id


def test_get_logs_by_attack_run(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    create_test_log_sample(client, attack_run_id)

    response = client.get(
        f"/api/log-samples/attack-run/{attack_run_id}"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["attack_run_id"] == attack_run_id
    assert data["total"] == 1
    assert data["log_samples"][0]["attack_run_id"] == attack_run_id


def test_create_log_sample_without_attack_run_id(client):
    response = client.post("/api/log-samples/", json={
        "source": "Test-Source",
        "raw_log": "Test log entry"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "attack_run_id is required"


def test_create_log_sample_with_nonexistent_attack_run(client):
    response = client.post("/api/log-samples/", json={
        "attack_run_id": 9999,
        "source": "Test-Source",
        "raw_log": "Test log entry"
    })

    assert response.status_code == 404
    assert response.get_json()["error"] == "Attack run not found"


def test_create_log_sample_without_source(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    response = client.post("/api/log-samples/", json={
        "attack_run_id": attack_run_id,
        "raw_log": "Test log entry"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "source is required"


def test_create_log_sample_with_invalid_parsed_data(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    response = client.post("/api/log-samples/", json={
        "attack_run_id": attack_run_id,
        "source": "Test-Source",
        "raw_log": "Test log entry",
        "parsed_data": ["invalid", "array"]
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "parsed_data must be a JSON object"


def test_get_nonexistent_log_sample(client):
    response = client.get("/api/log-samples/9999")

    assert response.status_code == 404
    assert response.get_json()["error"] == "Log sample not found"


def test_get_logs_for_nonexistent_attack_run(client):
    response = client.get("/api/log-samples/attack-run/9999")

    assert response.status_code == 404
    assert response.get_json()["error"] == "Attack run not found"


# Timestamp tests

def test_create_log_sample_with_valid_timestamp(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    event_timestamp = "2026-11-09T09:50:51.494511+00:00"

    response = client.post("/api/log-samples/", json={
        "attack_run_id": attack_run_id,
        "source": "Ubuntu-auth.log",
        "event_type": "Authentication Event",
        "raw_log": "SSH session opened for user vagrant.",
        "timestamp": event_timestamp
    })

    assert response.status_code == 201

    data = response.get_json()["log_sample"]

    assert data["timestamp"] is not None
    assert data["timestamp"].startswith("2026-11-09T09:50:51")
    assert data["created_at"] is not None


def test_create_log_sample_with_invalid_timestamp(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    response = client.post("/api/log-samples/", json={
        "attack_run_id": attack_run_id,
        "source": "Ubuntu-auth.log",
        "raw_log": "Test log entry.",
        "timestamp": "not-a-valid-timestamp"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "timestamp must be a valid ISO 8601 datetime"
    )


def test_create_log_sample_with_timestamp_without_timezone(client):
    system_id = create_test_system(client)
    attack_run_id = create_test_attack_run(client, system_id)

    response = client.post("/api/log-samples/", json={
        "attack_run_id": attack_run_id,
        "source": "Ubuntu-auth.log",
        "raw_log": "Test log entry.",
        "timestamp": "2026-11-09T09:50:51"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "timestamp must include a timezone"
    )
