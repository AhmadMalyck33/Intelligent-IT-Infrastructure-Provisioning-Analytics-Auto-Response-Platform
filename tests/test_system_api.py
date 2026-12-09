
from app.services import system_monitor_service
from app.api import system_routes
from app.models import ProvisioningLog


def test_dashboard_cors_allows_local_dashboard_ports(client):
    for origin in (
        "http://127.0.0.1:5500",
        "http://127.0.0.1:5501",
    ):
        response = client.options(
            "/api/systems/",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
            },
        )

        assert response.headers["Access-Control-Allow-Origin"] == origin


def test_dashboard_cors_rejects_untrusted_origin(client):
    response = client.options(
        "/api/systems/",
        headers={
            "Origin": "https://example.invalid",
            "Access-Control-Request-Method": "GET",
        },
    )

    assert "Access-Control-Allow-Origin" not in response.headers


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


def test_dashboard_vm_provisioning_starts_only_local_provisioner(
    client,
    monkeypatch,
):
    calls = []
    monkeypatch.setattr(
        system_routes,
        "start_managed_vm_provisioner",
        lambda: calls.append("started"),
    )

    response = client.post("/api/systems/virtual-machines/provision")

    assert response.status_code == 202
    assert response.get_json()["status"] == "started"
    assert "PowerShell" in response.get_json()["message"]
    assert calls == ["started"]


def test_dashboard_vm_provisioning_rejects_remote_clients(
    client,
    monkeypatch,
):
    calls = []
    monkeypatch.setattr(
        system_routes,
        "start_managed_vm_provisioner",
        lambda: calls.append("started"),
    )

    response = client.post(
        "/api/systems/virtual-machines/provision",
        environ_base={"REMOTE_ADDR": "192.168.56.1"},
    )

    assert response.status_code == 403
    assert calls == []


def test_dashboard_vm_provisioning_returns_stable_error(
    client,
    monkeypatch,
):
    def fail_to_launch():
        raise system_routes.ManagedVMError(
            "C:\\private\\powershell.exe failed with internal details"
        )

    monkeypatch.setattr(
        system_routes,
        "start_managed_vm_provisioner",
        fail_to_launch,
    )

    response = client.post("/api/systems/virtual-machines/provision")

    assert response.status_code == 503
    assert response.get_json()["error"] == "vm_provisioning_start_failed"
    assert response.get_json()["message"] == (
        "The local VM provisioner could not be started."
    )
    assert "C:\\private" not in response.get_data(as_text=True)


def test_destroy_managed_vm_requires_exact_confirmation(client, monkeypatch):
    created = client.post("/api/systems/", json={
        "name": "Managed-Target02",
        "hostname": "infrasecure-target02",
        "ip_address": "192.168.56.31",
        "configuration_state": {
            "managed_by": "infrasecure-provisioner",
            "vagrant_machine": "target02",
            "virtual_machine_state": "running",
        },
    })
    system_id = created.get_json()["system"]["id"]
    destroy_calls = []
    monkeypatch.setattr(
        system_routes,
        "destroy_managed_vm",
        lambda machine_name: destroy_calls.append(machine_name),
    )

    response = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={"confirmation": "DESTROY target03"},
    )

    assert response.status_code == 400
    assert destroy_calls == []


def test_destroy_vm_rejects_unmanaged_system(client, monkeypatch):
    created = client.post("/api/systems/", json={
        "name": "External-Target",
        "ip_address": "192.168.56.31",
    })
    system_id = created.get_json()["system"]["id"]
    destroy_calls = []
    monkeypatch.setattr(
        system_routes,
        "destroy_managed_vm",
        lambda machine_name: destroy_calls.append(machine_name),
    )

    response = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={"confirmation": "DESTROY target02"},
    )

    assert response.status_code == 409
    assert destroy_calls == []


def test_destroy_managed_vm_retains_inventory_record(client, monkeypatch):
    created = client.post("/api/systems/", json={
        "name": "Managed-Target03",
        "hostname": "infrasecure-target03",
        "ip_address": "192.168.56.32",
        "configuration_state": {
            "managed_by": "infrasecure-provisioner",
            "vagrant_machine": "target03",
            "virtual_machine_state": "running",
        },
    })
    system_id = created.get_json()["system"]["id"]
    destroy_calls = []
    monkeypatch.setattr(
        system_routes,
        "destroy_managed_vm",
        lambda machine_name: destroy_calls.append(machine_name),
    )

    response = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={"confirmation": "DESTROY target03"},
    )

    assert response.status_code == 200
    assert destroy_calls == ["target03"]
    system = response.get_json()["system"]
    assert system["status"] == "inactive"
    assert system["configuration_state"]["virtual_machine_state"] == "destroyed"
    assert client.get(f"/api/systems/{system_id}").status_code == 200
    destroy_logs = ProvisioningLog.query.filter_by(
        system_id=system_id,
        step_name="vm-destroy",
    ).all()
    assert [log.status for log in destroy_logs] == ["started", "succeeded"]


def test_destroy_vm_is_loopback_only(client, monkeypatch):
    destroy_calls = []
    monkeypatch.setattr(
        system_routes,
        "destroy_managed_vm",
        lambda machine_name: destroy_calls.append(machine_name),
    )
    response = client.delete(
        "/api/systems/1/virtual-machine",
        json={"confirmation": "DESTROY target02"},
        environ_base={"REMOTE_ADDR": "192.168.56.1"},
    )

    assert response.status_code == 403
    assert destroy_calls == []


def test_destroy_managed_vm_failure_keeps_inventory_active(
    client,
    monkeypatch,
    caplog,
):
    created = client.post("/api/systems/", json={
        "name": "Managed-Target04",
        "hostname": "infrasecure-target04",
        "ip_address": "192.168.56.33",
        "configuration_state": {
            "managed_by": "infrasecure-provisioner",
            "vagrant_machine": "target04",
            "virtual_machine_state": "running",
        },
    })
    system_id = created.get_json()["system"]["id"]

    def fail_destroy(machine_name):
        raise system_routes.ManagedVMError(
            "C:\\private\\vagrant.exe destroy target04\n"
            "Traceback (most recent call last):\n"
            "  File 'C:\\private\\server.py', line 42"
        )

    monkeypatch.setattr(system_routes, "destroy_managed_vm", fail_destroy)
    response = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={"confirmation": "DESTROY target04"},
    )

    assert response.status_code == 502
    response_text = response.get_data(as_text=True)
    assert response.get_json()["error"] == "vm_destruction_failed"
    assert response.get_json()["message"] == (
        "The managed virtual machine could not be destroyed."
    )
    assert "C:\\private" not in response_text
    assert "vagrant.exe" not in response_text
    assert "Traceback" not in response_text
    assert "C:\\private\\vagrant.exe" in caplog.text
    system = client.get(f"/api/systems/{system_id}").get_json()["system"]
    assert system["configuration_state"]["virtual_machine_state"] == "running"
    destroy_logs = ProvisioningLog.query.filter_by(
        system_id=system_id,
        step_name="vm-destroy",
    ).all()
    assert [log.status for log in destroy_logs] == ["started", "failed"]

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


def test_bulk_create_systems(client):
    systems = [
        {
            "name": f"Bulk-System-{number}",
            "hostname": f"bulk-system-{number:02}",
            "ip_address": f"192.168.56.{number}",
            "os_type": "Ubuntu Linux"
        }
        for number in range(1, 6)
    ]

    response = client.post("/api/systems/bulk", json=systems)

    assert response.status_code == 201

    data = response.get_json()

    assert data["total"] == 5
    assert len(data["systems"]) == 5
    assert [system["name"] for system in data["systems"]] == [
        system["name"] for system in systems
    ]
    assert client.get("/api/systems/").get_json()["total"] == 5


def test_bulk_create_systems_rejects_invalid_item_without_partial_insert(client):
    response = client.post("/api/systems/bulk", json=[
        {"name": "Bulk-Valid-System"},
        {"hostname": "missing-name"}
    ])

    assert response.status_code == 400
    assert response.get_json()["error"] == "System name is required at index 1"
    assert client.get("/api/systems/").get_json()["total"] == 0


def test_bulk_create_systems_rejects_duplicate_names_in_request(client):
    response = client.post("/api/systems/bulk", json=[
        {"name": "Repeated-Bulk-System"},
        {"name": "Repeated-Bulk-System"}
    ])

    assert response.status_code == 409
    assert client.get("/api/systems/").get_json()["total"] == 0


def test_bulk_create_systems_conflict_does_not_partially_insert(client):
    client.post("/api/systems/", json={"name": "Already-Registered-System"})

    response = client.post("/api/systems/bulk", json=[
        {"name": "New-Bulk-System"},
        {"name": "Already-Registered-System"}
    ])

    assert response.status_code == 409
    systems = client.get("/api/systems/").get_json()["systems"]
    assert [system["name"] for system in systems] == [
        "Already-Registered-System"
    ]


def test_bulk_create_systems_requires_nonempty_json_array(client):
    for payload in (None, {}, []):
        response = client.post("/api/systems/bulk", json=payload)

        assert response.status_code == 400


def test_get_nonexistent_system(client):
    response = client.get("/api/systems/9999")

    assert response.status_code == 404
    assert response.get_json()["error"] == "System not found"


def test_registered_status_does_not_imply_reachability(client, monkeypatch):
    def unexpected_probe(*args, **kwargs):
        raise AssertionError("GET must not trigger a network probe")

    monkeypatch.setattr(system_monitor_service, "ping_host", unexpected_probe)

    response = client.post("/api/systems/", json={
        "name": "Registered-But-Unchecked-System",
        "ip_address": "192.168.56.31",
        "status": "active"
    })

    system_id = response.get_json()["system"]["id"]
    listed_system = client.get("/api/systems/").get_json()["systems"][0]

    assert response.status_code == 201
    assert listed_system["id"] == system_id
    assert listed_system["status"] == "active"
    assert listed_system["connectivity_status"] == "unknown"
    assert listed_system["last_checked_at"] is None
    assert listed_system["last_successful_check_at"] is None


def test_monitor_records_reachable_and_unreachable_systems(client, monkeypatch):
    for name, ip_address in (
        ("Reachable-Monitor-Test", "192.168.56.31"),
        ("Powered-Off-Monitor-Test", "192.168.56.32"),
    ):
        client.post("/api/systems/", json={
            "name": name,
            "ip_address": ip_address,
            "os_type": "Ubuntu Linux"
        })

    probed_addresses = []

    def fake_ping(ip_address, timeout_seconds):
        probed_addresses.append(ip_address)
        return ip_address == "192.168.56.31"

    monkeypatch.setattr(system_monitor_service, "ping_host", fake_ping)

    response = client.post("/api/systems/monitor")

    assert response.status_code == 200
    data = response.get_json()
    systems = {system["name"]: system for system in data["systems"]}

    assert data["total"] == 2
    assert data["reachable"] == 1
    assert data["unreachable"] == 1
    assert set(probed_addresses) == {"192.168.56.31", "192.168.56.32"}
    assert systems["Reachable-Monitor-Test"]["connectivity_status"] == "reachable"
    assert systems["Reachable-Monitor-Test"]["last_successful_check_at"]
    assert systems["Powered-Off-Monitor-Test"]["connectivity_status"] == "unreachable"
    assert systems["Powered-Off-Monitor-Test"]["last_checked_at"]
    assert systems["Powered-Off-Monitor-Test"]["last_successful_check_at"] is None


def test_failed_monitoring_check_preserves_last_successful_check(client, monkeypatch):
    client.post("/api/systems/", json={
        "name": "Monitor-Last-Success-Test",
        "ip_address": "192.168.56.33"
    })

    monkeypatch.setattr(
        system_monitor_service,
        "ping_host",
        lambda ip_address, timeout_seconds: True
    )
    first_check = client.post("/api/systems/monitor").get_json()
    first_success = first_check["systems"][0]["last_successful_check_at"]

    monkeypatch.setattr(
        system_monitor_service,
        "ping_host",
        lambda ip_address, timeout_seconds: False
    )
    second_check = client.post("/api/systems/monitor").get_json()
    system = second_check["systems"][0]

    assert system["connectivity_status"] == "unreachable"
    assert system["last_checked_at"]
    assert system["last_successful_check_at"] == first_success


def test_monitor_skips_missing_and_out_of_scope_addresses(client, monkeypatch):
    client.post("/api/systems/", json={"name": "Monitor-No-IP-Test"})
    client.post("/api/systems/", json={
        "name": "Monitor-Public-IP-Test",
        "ip_address": "8.8.8.8"
    })

    def unexpected_probe(*args, **kwargs):
        raise AssertionError("Out-of-scope targets must not be probed")

    monkeypatch.setattr(system_monitor_service, "ping_host", unexpected_probe)

    response = client.post("/api/systems/monitor")

    assert response.status_code == 200
    data = response.get_json()
    systems = {system["name"]: system for system in data["systems"]}

    assert data["unknown"] == 1
    assert data["not_monitored"] == 1
    assert systems["Monitor-No-IP-Test"]["connectivity_status"] == "unknown"
    assert systems["Monitor-Public-IP-Test"]["connectivity_status"] == "not_monitored"


def test_monitoring_endpoint_rejects_nonlocal_clients(client, monkeypatch):
    def unexpected_probe(*args, **kwargs):
        raise AssertionError("Remote clients must not trigger monitoring")

    monkeypatch.setattr(system_monitor_service, "ping_host", unexpected_probe)

    response = client.post(
        "/api/systems/monitor",
        environ_base={"REMOTE_ADDR": "192.168.56.1"}
    )

    assert response.status_code == 403
    assert response.get_json()["error"] == "Monitoring is available only locally"


def test_monitoring_metadata_cannot_be_forged_and_survives_config_update(
    client,
    monkeypatch,
):
    rejected = client.post("/api/systems/", json={
        "name": "Forged-Monitoring-State",
        "configuration_state": {
            "_monitoring": {"connectivity_status": "reachable"}
        }
    })

    assert rejected.status_code == 400

    created = client.post("/api/systems/", json={
        "name": "Monitor-Config-Preservation-Test",
        "ip_address": "192.168.56.34"
    })
    system_id = created.get_json()["system"]["id"]

    monkeypatch.setattr(
        system_monitor_service,
        "ping_host",
        lambda ip_address, timeout_seconds: True
    )
    client.post("/api/systems/monitor")
    successful_check = client.get(
        f"/api/systems/{system_id}"
    ).get_json()["system"]["last_successful_check_at"]

    updated = client.put(f"/api/systems/{system_id}", json={
        "configuration_state": {"owner": "lab"}
    })

    assert updated.status_code == 200
    system = updated.get_json()["system"]
    assert system["configuration_state"] == {"owner": "lab"}
    assert system["connectivity_status"] == "reachable"
    assert system["last_successful_check_at"] == successful_check
