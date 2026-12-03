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
