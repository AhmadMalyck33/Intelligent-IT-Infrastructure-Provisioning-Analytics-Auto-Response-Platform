
def test_create_system(client):
    response = client.post("/api/systems/", json={
        "name": "Automated-Test-System",
        "hostname": "automated-test-01",
        "ip_address": "192.168.56.101",
        "os_type": "Ubuntu Linux",
        "environment": "testing",
        "status": "active",
        "configuration_state": {
            "test_only": True
        }
    })

    assert response.status_code == 201

    data = response.get_json()

    assert data["system"]["name"] == "Automated-Test-System"
    assert data["system"]["hostname"] == "automated-test-01"


def test_get_all_systems(client):
    client.post("/api/systems/", json={
        "name": "System-List-Test",
        "hostname": "system-list-01"
    })

    response = client.get("/api/systems/")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] >= 1
    assert any(
        system["name"] == "System-List-Test"
        for system in data["systems"]
    )



def test_get_system_by_id(client):
    create_response = client.post("/api/systems/", json={
        "name": "System-Details-Test",
        "hostname": "system-details-01"
    })

    system_id = create_response.get_json()["system"]["id"]

    response = client.get(f"/api/systems/{system_id}")

    assert response.status_code == 200

    data = response.get_json()

    assert data["system"]["name"] == "System-Details-Test"
    assert data["system"]["hostname"] == "system-details-01"



def test_update_system(client):
    create_response = client.post("/api/systems/", json={
        "name": "System-Before-Update",
        "hostname": "system-update-01"
    })

    system_id = create_response.get_json()["system"]["id"]

    response = client.put(f"/api/systems/{system_id}", json={
        "name": "System-After-Update",
        "status": "inactive"
    })

    assert response.status_code == 200

    data = response.get_json()["system"]

    assert data["name"] == "System-After-Update"
    assert data["status"] == "inactive"


def test_delete_system(client):
    create_response = client.post("/api/systems/", json={
        "name": "System-Delete-Test",
        "hostname": "system-delete-01"
    })

    system_id = create_response.get_json()["system"]["id"]

    delete_response = client.delete(f"/api/systems/{system_id}")

    assert delete_response.status_code == 200

    get_response = client.get(f"/api/systems/{system_id}")

    assert get_response.status_code == 404

def test_create_system_without_name(client):
    response = client.post("/api/systems/", json={
        "hostname": "missing-name-test"
    })

    assert response.status_code == 400
    assert response.get_json()["error"] == "System name is required"


def test_create_system_with_duplicate_name(client):
    data = {
        "name": "Duplicate-System-Test",
        "hostname": "duplicate-01"
    }

    first_response = client.post("/api/systems/", json=data)
    second_response = client.post("/api/systems/", json=data)

    assert first_response.status_code == 201
    assert second_response.status_code == 409


def test_get_nonexistent_system(client):
    response = client.get("/api/systems/9999")

    assert response.status_code == 404
    assert response.get_json()["error"] == "System not found"
