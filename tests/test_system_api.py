
import subprocess

from app.services import system_monitor_service
from app.api import system_routes
from app.extensions import db
from app.models import AttackRun, ProvisioningLog, RecoveryLog
from app.services.vm_control import VirtualBoxControl


_REGISTERED_VM_UUID = "ab013b6b-8465-4c3b-a1f2-2b9f30fcf803"


def _successful_destroy_plan(machine_name, force_discard_evidence=False):
    snapshots = []
    checks = [
        {
            "name": "virtualbox-identity",
            "status": "succeeded",
            "passed": True,
            "message": "VirtualBox VM UUID matches the registered UUID.",
        },
        {
            "name": "running-recovery",
            "status": "succeeded",
            "passed": True,
            "message": "No recovery operation is running.",
        },
        {
            "name": "running-attack",
            "status": "succeeded",
            "passed": True,
            "message": "No attack run is running.",
        },
        {
            "name": "snapshot-inventory",
            "status": "succeeded",
            "passed": True,
            "message": "VirtualBox snapshot inventory was read successfully.",
        },
        {
            "name": "retained-evidence-snapshots",
            "status": "succeeded",
            "passed": True,
            "message": "No retained evidence snapshots were found.",
        },
    ]
    return {
        "machine_name": machine_name,
        "vm_name": f"InfraSecure-{machine_name}",
        "expected_vm_uuid": _REGISTERED_VM_UUID,
        "observed_vm_uuid": _REGISTERED_VM_UUID,
        "vm_state": "running",
        "retained_evidence_snapshots": snapshots,
        "running_recovery_ids": [],
        "running_attack_run_ids": [],
        "force_discard_evidence": force_discard_evidence,
        "can_destroy": True,
        "checks": checks,
        "would_destroy": {
            "machine_name": machine_name,
            "virtualbox_name": f"InfraSecure-{machine_name}",
            "vm_uuid": _REGISTERED_VM_UUID,
            "virtual_disk": True,
            "retained_evidence_snapshots": snapshots,
        },
    }


def _mock_successful_destroy(monkeypatch, calls):
    def fake_destroy(system, force_discard_evidence=False, checks_callback=None):
        machine_name = system.configuration_state["vagrant_machine"]
        plan = _successful_destroy_plan(machine_name, force_discard_evidence)
        if checks_callback:
            checks_callback(plan)
        calls.append(machine_name)
        return plan

    monkeypatch.setattr(system_routes, "destroy_managed_vm", fake_destroy)


def _create_managed_system(client, machine_name, vm_uuid=_REGISTERED_VM_UUID):
    machine_number = int(machine_name.removeprefix("target"))
    response = client.post("/api/systems/", json={
        "name": f"Managed-{machine_name}",
        "hostname": f"infrasecure-{machine_name}",
        "ip_address": f"192.168.56.{29 + machine_number}",
        "configuration_state": {
            "managed_by": "infrasecure-provisioner",
            "vagrant_machine": machine_name,
            "virtual_machine_state": "running",
            "vm_uuid": vm_uuid,
        },
    })
    assert response.status_code in (200, 201)
    return response.get_json()["system"]["id"]


def _mock_virtualbox_destroy_tools(
    monkeypatch,
    observed_uuid=_REGISTERED_VM_UUID,
    snapshot_output="",
):
    vagrant_calls = []

    def fake_run_vbox(arguments, **kwargs):
        if arguments[0] == "showvminfo":
            output = (
                f'UUID="{observed_uuid}"\n'
                'VMState="running"\n'
            )
        else:
            output = snapshot_output
        return subprocess.CompletedProcess(
            arguments,
            0,
            stdout=output,
            stderr="",
        )

    def fake_run_vagrant(arguments, **kwargs):
        vagrant_calls.append(arguments)
        return subprocess.CompletedProcess(arguments, 0, stdout="", stderr="")

    monkeypatch.setattr(VirtualBoxControl, "run_vbox", fake_run_vbox)
    monkeypatch.setattr(VirtualBoxControl, "run_vagrant", fake_run_vagrant)
    return vagrant_calls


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
            "vm_uuid": _REGISTERED_VM_UUID,
        },
    })
    system_id = created.get_json()["system"]["id"]
    destroy_calls = []
    _mock_successful_destroy(monkeypatch, destroy_calls)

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
    _mock_successful_destroy(monkeypatch, destroy_calls)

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
            "vm_uuid": _REGISTERED_VM_UUID,
        },
    })
    system_id = created.get_json()["system"]["id"]
    destroy_calls = []
    _mock_successful_destroy(monkeypatch, destroy_calls)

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
            "vm_uuid": _REGISTERED_VM_UUID,
        },
    })
    system_id = created.get_json()["system"]["id"]

    def fail_destroy(system, force_discard_evidence=False, checks_callback=None):
        if checks_callback:
            checks_callback(_successful_destroy_plan("target04"))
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


def test_destroy_vm_refuses_virtualbox_uuid_mismatch(client, monkeypatch):
    mismatched_uuid = "bc013b6b-8465-4c3b-a1f2-2b9f30fcf803"
    system_id = _create_managed_system(client, "target05")
    vagrant_calls = _mock_virtualbox_destroy_tools(
        monkeypatch,
        observed_uuid=mismatched_uuid,
    )

    response = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={"confirmation": "DESTROY target05"},
    )

    assert response.status_code == 409
    assert "UUID does not match" in response.get_json()["blockers"][0]
    assert vagrant_calls == []
    identity_log = ProvisioningLog.query.filter_by(
        system_id=system_id,
        step_name="vm-destroy-check-virtualbox-identity",
    ).one()
    assert identity_log.status == "failed"


def test_destroy_vm_refuses_while_recovery_is_running(client, monkeypatch):
    system_id = _create_managed_system(client, "target06")
    db.session.add(RecoveryLog(
        system_id=system_id,
        recovery_type="snapshot",
        recovery_method="restore",
        recovery_status="running",
    ))
    db.session.commit()
    vagrant_calls = _mock_virtualbox_destroy_tools(monkeypatch)

    response = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={
            "confirmation": (
                "DESTROY target06 AND DISCARD RETAINED EVIDENCE"
            ),
            "force_discard_evidence": True,
        },
    )

    assert response.status_code == 409
    assert any("recovery record" in message for message in response.get_json()["blockers"])
    assert vagrant_calls == []
    recovery_log = ProvisioningLog.query.filter_by(
        system_id=system_id,
        step_name="vm-destroy-check-running-recovery",
    ).one()
    assert recovery_log.status == "failed"


def test_destroy_vm_refuses_while_attack_run_is_running(client, monkeypatch):
    system_id = _create_managed_system(client, "target07")
    db.session.add(AttackRun(
        system_id=system_id,
        technique_id="T1003",
        technique_name="Credential Access",
        execution_status="running",
    ))
    db.session.commit()
    vagrant_calls = _mock_virtualbox_destroy_tools(monkeypatch)

    response = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={"confirmation": "DESTROY target07"},
    )

    assert response.status_code == 409
    assert any("attack run" in message for message in response.get_json()["blockers"])
    assert vagrant_calls == []


def test_destroy_vm_requires_explicit_confirmation_to_discard_snapshots(
    client,
    monkeypatch,
):
    snapshot_name = "InfraSecure-Attack-Run-31-abc12345"
    snapshot_output = (
        'SnapshotName="InfraSecure-Recovery-Baseline"\n'
        'SnapshotUUID="11111111-1111-1111-1111-111111111111"\n'
        f'SnapshotName-1-2="{snapshot_name}"\n'
        'SnapshotUUID-1-2="22222222-2222-2222-2222-222222222222"\n'
    )
    system_id = _create_managed_system(client, "target08")
    vagrant_calls = _mock_virtualbox_destroy_tools(
        monkeypatch,
        snapshot_output=snapshot_output,
    )

    refused = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={"confirmation": "DESTROY target08"},
    )

    assert refused.status_code == 409
    assert refused.get_json()["retained_evidence_snapshots"] == [snapshot_name]
    assert vagrant_calls == []

    approved_confirmation = (
        "DESTROY target08 AND DISCARD RETAINED EVIDENCE"
    )
    approved = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={
            "confirmation": approved_confirmation,
            "force_discard_evidence": True,
        },
    )

    assert approved.status_code == 200
    assert approved.get_json()["discarded_evidence_snapshots"] == [snapshot_name]
    assert vagrant_calls == [("destroy", "target08", "-f")]
    evidence_log = ProvisioningLog.query.filter_by(
        system_id=system_id,
        step_name="vm-destroy-check-retained-evidence-snapshots",
    ).order_by(ProvisioningLog.id.desc()).first()
    assert evidence_log.status == "succeeded"
    assert snapshot_name in evidence_log.message


def test_destroy_dry_run_reports_plan_without_destroying_vm(client, monkeypatch):
    snapshot_output = (
        'SnapshotName-1="InfraSecure-Attack-Run-42-abc12345"\n'
        'SnapshotUUID-1="33333333-3333-3333-3333-333333333333"\n'
    )
    system_id = _create_managed_system(client, "target09")
    vagrant_calls = _mock_virtualbox_destroy_tools(
        monkeypatch,
        snapshot_output=snapshot_output,
    )

    response = client.delete(
        f"/api/systems/{system_id}/virtual-machine",
        json={"dry_run": True},
    )

    assert response.status_code == 200
    plan = response.get_json()
    assert plan["dry_run"] is True
    assert plan["can_destroy"] is False
    assert plan["would_destroy"]["virtual_disk"] is True
    assert plan["retained_evidence_snapshots"] == [
        "InfraSecure-Attack-Run-42-abc12345"
    ]
    assert vagrant_calls == []
    check_logs = ProvisioningLog.query.filter(
        ProvisioningLog.system_id == system_id,
        ProvisioningLog.step_name.like("vm-destroy-check-%"),
    ).all()
    assert len(check_logs) == 5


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


def test_repeated_managed_vm_registration_cannot_create_duplicate_systems(client):
    registration = {
        "name": "InfraSecure-target02",
        "hostname": "infrasecure-target02",
        "ip_address": "192.168.56.31",
        "os_type": "Ubuntu 24.04",
        "environment": "lab",
        "status": "active",
        "configuration_state": {
            "managed_by": "infrasecure-provisioner",
            "vagrant_machine": "target02",
            "vm_uuid": _REGISTERED_VM_UUID,
            "guest_verified": True,
            "recovery_baseline_snapshot_uuid": (
                "11111111-1111-1111-1111-111111111111"
            ),
        },
    }

    first = client.post("/api/systems/", json=registration)
    retry = client.post("/api/systems/", json=registration)

    assert first.status_code == 201
    assert retry.status_code == 409
    systems = client.get("/api/systems/").get_json()["systems"]
    assert sum(
        system["configuration_state"].get("vagrant_machine") == "target02"
        for system in systems
    ) == 1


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
