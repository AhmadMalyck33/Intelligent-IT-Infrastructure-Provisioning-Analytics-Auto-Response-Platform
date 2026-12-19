import importlib.util
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.models import AttackRun, LogSample, System
from app.services.benign_workload_service import (
    BenignWorkloadError,
    BenignWorkloadService,
)


ROOT = Path(__file__).resolve().parents[1]
WORKLOAD_PATH = (
    ROOT
    / "backend"
    / "scripts"
    / "benign_admin_workload.py"
)
SPEC = importlib.util.spec_from_file_location(
    "infrasecure_benign_admin_workload",
    WORKLOAD_PATH,
)
WORKLOAD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORKLOAD)


def create_lab_target(client, ip_address="192.168.56.30"):
    response = client.post("/api/systems/", json={
        "name": "Benign-Workload-Test",
        "hostname": "fyp-linux-target",
        "ip_address": ip_address,
        "os_type": "Ubuntu Linux",
        "environment": "lab",
        "status": "active",
    })
    assert response.status_code == 201
    return response.get_json()["system"]["id"]


def create_managed_lab_target(client, machine_name="target05"):
    machine_number = int(machine_name.removeprefix("target"))
    hostname = f"infrasecure-{machine_name}"
    ip_address = f"192.168.56.{29 + machine_number}"
    response = client.post("/api/systems/", json={
        "name": f"Benign-Workload-{machine_name}",
        "hostname": hostname,
        "ip_address": ip_address,
        "os_type": "Ubuntu 24.04",
        "environment": "lab",
        "status": "active",
        "configuration_state": {
            "managed_by": "infrasecure-provisioner",
            "vagrant_machine": machine_name,
            "virtual_machine_state": "running",
            "provider": "virtualbox",
            "vm_uuid": "5b512176-360f-4e7b-b0f1-800f1310bc01",
            "guest_hostname": hostname,
            "guest_ip_address": ip_address,
            "guest_verified": True,
        },
    })
    assert response.status_code == 201
    return response.get_json()["system"]["id"]


def make_audit_event(cursor, event_time):
    microseconds = (
        int(event_time.timestamp()) * 1_000_000
        + event_time.microsecond
    )
    return {
        "__CURSOR": cursor,
        "__REALTIME_TIMESTAMP": str(microseconds),
        "_HOSTNAME": "fyp-linux-target",
        "SYSLOG_FACILITY": "22",
        "SYSLOG_IDENTIFIER": "audispd",
        "MESSAGE": (
            'type=SYSCALL msg=audit(1796400000.123:42): '
            'arch=c000003e syscall=59 auid=1000 uid=0 '
            'key="infrasecure_execve"'
        ),
        "PRIORITY": "6",
    }


def make_ssh_event(cursor, event_time):
    microseconds = (
        int(event_time.timestamp()) * 1_000_000
        + event_time.microsecond
    )
    return {
        "__CURSOR": cursor,
        "__REALTIME_TIMESTAMP": str(microseconds),
        "_HOSTNAME": "fyp-linux-target",
        "_SYSTEMD_UNIT": "ssh.service",
        "SYSLOG_IDENTIFIER": "sshd",
        "MESSAGE": (
            "Accepted publickey for vagrant from 127.0.0.1 port 2200 ssh2"
        ),
        "PRIORITY": "6",
    }


def workload_sessions(event_count=6):
    base = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
    sessions = []
    for session_number in range(3):
        events = []
        for event_number in range(event_count // 3):
            event_time = base + timedelta(
                seconds=session_number * 10 + event_number
            )
            events.append(make_audit_event(
                f"cursor-{session_number}-{event_number}",
                event_time,
            ))
        events.append(make_ssh_event(
            f"ssh-cursor-{session_number}",
            base + timedelta(seconds=session_number * 10),
        ))
        sessions.append({
            "session_id": uuid.uuid4().hex,
            "started_at": base + timedelta(seconds=session_number * 10),
            "completed_at": base + timedelta(
                seconds=session_number * 10 + 5
            ),
            "events": events,
        })
    return sessions


def test_stores_events_as_benign_timestamped_samples(
    client,
    app,
):
    system_id = create_lab_target(client)
    from app.extensions import db

    system = db.session.get(System, system_id)
    first_event = workload_sessions()[0]["events"][0]
    workload_id = uuid.uuid4().hex

    result = BenignWorkloadService.store_workload(
        system,
        workload_id,
        workload_sessions(),
    )

    run = result["attack_run"]
    assert run.technique_id == "BENIGN"
    assert run.test_name == "benign_admin_workload"
    assert run.execution_status == "completed"
    assert run.started_at is not None
    assert run.completed_at is not None
    assert result["sessions"] == 3
    assert result["events"] == 9

    samples = LogSample.query.filter_by(attack_run_id=run.id).all()
    assert len(samples) == result["events"]
    assert all(sample.parsed_data["label"] == "benign" for sample in samples)
    assert all(
        sample.parsed_data["test_only"] is False
        for sample in samples
    )
    assert all(sample.timestamp is not None for sample in samples)
    matching_sample = next(
        sample
        for sample in samples
        if sample.parsed_data["journal_event"]["__CURSOR"]
        == first_event["__CURSOR"]
    )
    assert matching_sample.timestamp.isoformat().startswith(
        "2026-12-04T10:00:00"
    )
    assert matching_sample.parsed_data["event_timestamp"] == (
        "2026-12-04T10:00:00+00:00"
    )


def test_stores_events_for_verified_managed_target05(client, app):
    system_id = create_managed_lab_target(client)
    from app.extensions import db

    system = db.session.get(System, system_id)
    result = BenignWorkloadService.store_workload(
        system,
        uuid.uuid4().hex,
        workload_sessions(),
    )

    assert result["attack_run"].system_id == system_id
    assert result["events"] == 9


def test_rejects_managed_targets_other_than_target05(client, app):
    system_id = create_managed_lab_target(client, machine_name="target06")
    from app.extensions import db

    system = db.session.get(System, system_id)
    with app.app_context(), pytest.raises(
        BenignWorkloadError,
        match="target05 at 192.168.56.34 only",
    ):
        BenignWorkloadService.store_workload(
            system,
            uuid.uuid4().hex,
            workload_sessions(),
        )


def test_refuses_to_store_duplicate_workload_without_changing_records(
    client,
    app,
):
    system_id = create_lab_target(client)
    from app.extensions import db
    system = db.session.get(System, system_id)
    workload_id = uuid.uuid4().hex
    sessions = workload_sessions()

    with app.app_context():
        first = BenignWorkloadService.store_workload(
            system,
            workload_id,
            sessions,
        )
        run_count = AttackRun.query.count()
        sample_count = LogSample.query.count()

        with pytest.raises(BenignWorkloadError, match="already been stored"):
            BenignWorkloadService.store_workload(
                system,
                workload_id,
                sessions,
            )

        assert AttackRun.query.count() == run_count
        assert LogSample.query.count() == sample_count
        assert first["events"] == sample_count


def test_rejects_non_allowlisted_target_before_persisting(client, app):
    system_id = create_lab_target(client, ip_address="192.168.56.31")
    from app.extensions import db
    from app.models import System

    system = db.session.get(System, system_id)
    with app.app_context(), pytest.raises(
        BenignWorkloadError,
        match="supports only the registered",
    ):
        BenignWorkloadService.store_workload(
            system,
            uuid.uuid4().hex,
            workload_sessions(),
        )

    assert AttackRun.query.count() == 0
    assert LogSample.query.count() == 0


def test_builds_bounded_workload_with_private_apt_guard_and_cleanup():
    command = WORKLOAD.build_session_command(
        uuid.uuid4().hex,
        uuid.uuid4().hex,
        duration=60,
        interval=15,
        apt_update=True,
    )

    assert "sudo -n apt " in command
    assert "Acquire::http::Proxy=DIRECT" in command
    assert "Acquire::https::Proxy=DIRECT" in command
    assert r"^192\.168\.56\.1$" in command
    assert "non-allowlisted-mirror" in command
    assert "ls -la" in command
    assert "ps -eo" in command
    assert "getent passwd" in command
    assert "/etc/cron.d" in command
    assert "admin-notes.txt" in command
    assert "trap cleanup EXIT HUP INT TERM" in command
    assert 'work_dir=$(mktemp -d -- "$HOME/infrasecure-benign-' in command
    assert "rmdir -- \"$work_dir\"" in command
    assert "rm -rf" not in command
    assert "archive.ubuntu.com" not in command


def test_managed_target_context_sets_machine_count_and_checks_vm_identity(
    monkeypatch,
):
    expected_uuid = "5b512176-360f-4e7b-b0f1-800f1310bc01"
    target = type("Target", (), {
        "managed": True,
        "machine_name": "target05",
        "virtualbox_name": "InfraSecure-target05",
        "expected_vm_uuid": expected_uuid,
        "additional_targets": 4,
    })()
    environment = WORKLOAD.build_vagrant_environment(
        target,
        {"PATH": "test-path"},
    )
    assert environment == {
        "PATH": "test-path",
        "INFRASURE_ADDITIONAL_TARGETS": "4",
    }

    monkeypatch.setattr(
        WORKLOAD.VirtualBoxControl,
        "run_vbox",
        lambda arguments: type("Result", (), {
            "stdout": (
                f'UUID="{expected_uuid}"\n'
                'VMState="running"\n'
            )
        })(),
    )
    WORKLOAD.verify_registered_vm(target)


def test_managed_target_identity_mismatch_stops_before_guest_access(
    monkeypatch,
):
    target = type("Target", (), {
        "managed": True,
        "virtualbox_name": "InfraSecure-target05",
        "expected_vm_uuid": "5b512176-360f-4e7b-b0f1-800f1310bc01",
    })()
    monkeypatch.setattr(
        WORKLOAD.VirtualBoxControl,
        "run_vbox",
        lambda arguments: type("Result", (), {
            "stdout": (
                'UUID="00000000-0000-0000-0000-000000000001"\n'
                'VMState="running"\n'
            )
        })(),
    )

    with pytest.raises(WORKLOAD.WorkloadError, match="UUID must match"):
        WORKLOAD.verify_registered_vm(target)


def test_managed_target_must_already_be_running(monkeypatch):
    expected_uuid = "5b512176-360f-4e7b-b0f1-800f1310bc01"
    target = type("Target", (), {
        "managed": True,
        "virtualbox_name": "InfraSecure-target05",
        "expected_vm_uuid": expected_uuid,
    })()
    monkeypatch.setattr(
        WORKLOAD.VirtualBoxControl,
        "run_vbox",
        lambda arguments: type("Result", (), {
            "stdout": (
                f'UUID="{expected_uuid}"\n'
                'VMState="poweroff"\n'
            )
        })(),
    )

    with pytest.raises(WORKLOAD.WorkloadError, match="must be running"):
        WORKLOAD.verify_registered_vm(target)


def test_managed_target_guest_verification_requires_expected_ssh_guest(
    monkeypatch,
    tmp_path,
):
    target = type("Target", (), {
        "managed": True,
        "machine_name": "target05",
        "hostname": "infrasecure-target05",
        "ip_address": "192.168.56.34",
        "lab_directory": tmp_path,
    })()
    calls = []

    def fake_run_vagrant(executable, selected_target, environment, command,
                         timeout):
        calls.append((selected_target, environment, command, timeout))
        return "2: eth0 inet 192.168.56.34/24 scope global eth0\n"

    monkeypatch.setattr(WORKLOAD, "run_vagrant", fake_run_vagrant)
    WORKLOAD.verify_target("vagrant", target, {"PATH": "test-path"})

    assert len(calls) == 1
    assert calls[0][0] is target
    assert "hostname -s" in calls[0][2]
    assert "ssh.service" in calls[0][2]
    assert "auditd" not in calls[0][2]


def test_parses_cursor_and_filters_only_benign_native_events():
    audit_event = make_audit_event(
        "audit-cursor",
        datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc),
    )
    unrelated_event = {
        **audit_event,
        "__CURSOR": "other-cursor",
        "MESSAGE": "unrelated event",
    }
    output = "\n".join([
        json.dumps(audit_event),
        json.dumps(unrelated_event),
        "journalctl noise",
    ])

    assert WORKLOAD.parse_journal_cursor("entry\n-- cursor: abc123\n") == (
        "abc123"
    )
    events, malformed = WORKLOAD.parse_journal_events(output)
    assert events == [audit_event]
    assert malformed == 1
