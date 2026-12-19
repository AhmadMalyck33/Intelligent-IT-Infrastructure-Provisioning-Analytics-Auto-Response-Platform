import uuid

import pytest

from app.extensions import db
from app.models import ProvisioningLog, System


@pytest.fixture
def registered_system(app):
    with app.app_context():
        system = System(
            name="Provisioning Log Test System",
            environment="lab",
            status="unknown",
        )
        db.session.add(system)
        db.session.commit()
        return system.id


def test_local_client_can_store_and_filter_step_logs(client, registered_system):
    execution_id = str(uuid.uuid4())
    response = client.post(
        "/api/provisioning-logs/",
        json={
            "execution_id": execution_id,
            "system_id": registered_system,
            "machine_name": "target02",
            "step_name": "Ansible configuration",
            "status": "failed",
            "attempt": 2,
            "message": "SSH connection timed out",
            "error_type": "TimeoutError",
        },
    )

    assert response.status_code == 201
    stored = response.get_json()["provisioning_log"]
    assert stored["execution_id"] == execution_id
    assert stored["system_id"] == registered_system
    assert stored["status"] == "failed"
    assert stored["attempt"] == 2
    assert stored["error_type"] == "TimeoutError"
    assert stored["created_at"]

    filtered = client.get(
        "/api/provisioning-logs/",
        query_string={"execution_id": execution_id},
    )
    assert filtered.status_code == 200
    assert filtered.get_json()["total"] == 1
    assert filtered.get_json()["provisioning_logs"][0]["id"] == stored["id"]


def test_new_provisioning_run_marks_abandoned_stages_as_failed(client):
    abandoned_execution = str(uuid.uuid4())
    current_execution = str(uuid.uuid4())
    records = [
        ProvisioningLog(
            execution_id=abandoned_execution,
            machine_name="target02",
            step_name="vagrant-up",
            status="started",
            attempt=1,
            message="Starting this capacity-approved VM",
        ),
        ProvisioningLog(
            execution_id=abandoned_execution,
            machine_name="target02",
            step_name="dashboard-registration",
            status="succeeded",
            attempt=1,
            message="VM registered",
        ),
        ProvisioningLog(
            execution_id=abandoned_execution,
            machine_name="target02",
            step_name="vm-destroy",
            status="started",
            attempt=1,
            message="Destroy operation",
        ),
        ProvisioningLog(
            execution_id=current_execution,
            machine_name="target03",
            step_name="ansible-configuration",
            status="started",
            attempt=1,
            message="Current operation",
        ),
        ProvisioningLog(
            execution_id=abandoned_execution,
            machine_name="target04",
            step_name="vm-resume",
            status="started",
            attempt=1,
            message="Resuming existing VM",
        ),
    ]
    db.session.add_all(records)
    db.session.commit()

    response = client.post(
        "/api/provisioning-logs/reconcile",
        json={"execution_id": current_execution},
    )

    assert response.status_code == 200
    assert response.get_json()["reconciled"] == 2
    assert records[0].status == "failed"
    assert records[0].error_type == "ProvisioningInterrupted"
    assert "verify the VM before retrying" in records[0].message
    assert records[1].status == "succeeded"
    assert records[2].status == "started"
    assert records[3].status == "started"
    assert records[4].status == "failed"


def test_interrupted_log_reconciliation_rejects_remote_clients(client):
    response = client.post(
        "/api/provisioning-logs/reconcile",
        json={"execution_id": str(uuid.uuid4())},
        environ_base={"REMOTE_ADDR": "192.168.56.101"},
    )

    assert response.status_code == 403


@pytest.mark.parametrize(
    "payload",
    [
        {"execution_id": "not-a-uuid"},
        {"execution_id": str(uuid.uuid4()), "machine_name": "bad/name"},
        {
            "execution_id": str(uuid.uuid4()),
            "machine_name": "target02",
            "step_name": "Ansible",
            "status": "complete",
        },
        {
            "execution_id": str(uuid.uuid4()),
            "machine_name": "target02",
            "step_name": "Ansible",
            "status": [],
        },
        {
            "execution_id": str(uuid.uuid4()),
            "machine_name": "target02",
            "step_name": "Ansible",
            "status": "failed",
            "attempt": True,
        },
        {
            "execution_id": str(uuid.uuid4()),
            "machine_name": "target02",
            "step_name": "Ansible",
            "status": "failed",
            "message": "token=do-not-log",
        },
    ],
)
def test_invalid_or_secret_bearing_log_payload_is_rejected(client, payload):
    response = client.post("/api/provisioning-logs/", json=payload)

    assert response.status_code == 400
    assert ProvisioningLog.query.count() == 0


def test_remote_client_cannot_write_provisioning_logs(client):
    response = client.post(
        "/api/provisioning-logs/",
        json={},
        environ_base={"REMOTE_ADDR": "192.168.56.101"},
    )

    assert response.status_code == 403


def test_remote_client_cannot_read_provisioning_logs(client):
    response = client.get(
        "/api/provisioning-logs/",
        environ_base={"REMOTE_ADDR": "192.168.56.101"},
    )

    assert response.status_code == 403
