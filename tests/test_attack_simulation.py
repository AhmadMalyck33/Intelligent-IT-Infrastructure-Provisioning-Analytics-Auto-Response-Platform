import json
import re
import shlex
import subprocess

from app.extensions import db
from app.models import AttackRun, LogSample
from app.services.attack_simulation_service import AttackSimulationService
from app.services.splunk_hec_service import (
    SplunkHecError,
    SplunkHecService,
)


def create_lab_target(client, ip_address="192.168.56.30"):
    response = client.post("/api/systems/", json={
        "name": "Simulation-Test-Target",
        "hostname": "fyp-linux-target",
        "ip_address": ip_address,
        "os_type": "Ubuntu Linux",
        "environment": "lab",
        "status": "active",
    })

    assert response.status_code == 201
    return response.get_json()["system"]["id"]


def install_vagrant_mock(monkeypatch, app, tmp_path, with_event=True):
    app.config["VAGRANT_EXECUTABLE"] = "vagrant"
    app.config["VAGRANT_LAB_DIR"] = str(tmp_path)
    calls = []
    marker_data = {}

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        remote_command = command[-1]

        if remote_command.startswith("logger "):
            parts = shlex.split(remote_command)
            marker_data["tag"] = parts[2]
            marker_data["marker"] = parts[-1]
            return subprocess.CompletedProcess(
                command,
                0,
                stdout="",
                stderr="",
            )

        if "PreferredAuthentications=none" in remote_command:
            username_match = re.search(
                r"username=([^\s]+)",
                remote_command,
            )
            marker_data["username"] = username_match.group(1)
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=marker_data["username"] + "\n",
                stderr="",
            )

        if "--unit=ssh" in remote_command:
            event = {
                "MESSAGE": (
                    "Invalid user "
                    + marker_data["username"]
                    + " from 127.0.0.1 port 41111"
                ),
                "SYSLOG_IDENTIFIER": "sshd",
                "__REALTIME_TIMESTAMP": "1796250000000000",
                "_HOSTNAME": "fyp-linux-target",
                "PRIORITY": "4",
            }
            output = json.dumps(event) + "\n" if with_event else ""
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=output,
                stderr="",
            )

        event = {
            "MESSAGE": marker_data["marker"],
            "SYSLOG_IDENTIFIER": marker_data["tag"],
            "__REALTIME_TIMESTAMP": "1796250000000000",
            "_HOSTNAME": "fyp-linux-target",
            "PRIORITY": "6",
        }
        output = json.dumps(event) + "\n" if with_event else ""
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=output,
            stderr="",
        )

    monkeypatch.setattr(
        "app.services.attack_simulation_service.subprocess.run",
        fake_run,
    )
    return calls


def test_safe_shell_simulation_records_verified_run_logs_and_splunk_ack(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    calls = install_vagrant_mock(monkeypatch, app, tmp_path)
    forwarded_events = []

    def acknowledge_event(event, host, timestamp):
        forwarded_events.append((event, host, timestamp))
        return {"status": "acknowledged"}

    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        acknowledge_event,
    )

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 201
    result = response.get_json()
    run = result["attack_run"]
    assert run["execution_status"] == "completed"
    assert run["technique_id"] == "T1059.004"
    assert run["started_at"] is not None
    assert run["completed_at"] is not None
    assert result["logs_collected"] == 1
    assert result["splunk_delivery"]["status"] == "acknowledged"
    assert result["splunk_delivery"]["acknowledged"] == 1
    assert len(calls) == 2
    assert all(call[1]["check"] is True for call in calls)
    assert "logger " in calls[0][0][-1]
    assert "journalctl" in calls[1][0][-1]
    assert "SYSTEMD_COLORS=0" in calls[1][0][-1]
    assert len(forwarded_events) == 1
    forwarded_event = forwarded_events[0][0]
    assert forwarded_event["event_origin"] == "controlled_lab_simulation"
    assert forwarded_event["test_only"] is False

    stored_log = LogSample.query.filter_by(
        attack_run_id=run["id"]
    ).one()
    assert stored_log.parsed_data["simulation_type"] == "safe_shell_telemetry"
    assert stored_log.parsed_data["journal_event"]["MESSAGE"].startswith(
        "InfraSecure safe shell telemetry"
    )
    event_id = stored_log.parsed_data["_splunk_event_id"]
    assert len(event_id) == 64
    assert forwarded_event["_infrasecure_event_id"] == event_id
    assert db.session.get(AttackRun, run["id"]).execution_status == "completed"


def test_safe_shell_simulation_fails_without_matching_journal_evidence(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    install_vagrant_mock(
        monkeypatch,
        app,
        tmp_path,
        with_event=False,
    )

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 502
    run = response.get_json()["attack_run"]
    assert run["execution_status"] == "failed"
    assert run["started_at"] is not None
    assert run["completed_at"] is not None
    assert LogSample.query.filter_by(attack_run_id=run["id"]).count() == 0


def test_journal_parser_ignores_noise_but_keeps_valid_evidence(app, caplog):
    event = {
        "MESSAGE": "InfraSecure safe shell telemetry",
        "_HOSTNAME": "fyp-linux-target",
    }

    with app.app_context():
        events = AttackSimulationService._parse_journal_events(
            "SSH login banner\n" + json.dumps(event)
        )

    assert events == [event]
    assert "Skipped 1 non-JSON journal output line" in caplog.text


def test_single_ssh_auth_failure_is_recorded_without_false_mitre_mapping(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    calls = install_vagrant_mock(monkeypatch, app, tmp_path)
    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        lambda *args, **kwargs: {"status": "acknowledged"},
    )

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "single_ssh_auth_failure",
    })

    assert response.status_code == 201
    result = response.get_json()
    run = result["attack_run"]
    assert run["execution_status"] == "completed"
    assert run["technique_id"] == "UNMAPPED"
    assert run["source_ip"] == "127.0.0.1"
    assert run["started_at"] is not None
    assert run["completed_at"] is not None
    assert result["logs_collected"] == 1
    assert result["splunk_delivery"]["status"] == "acknowledged"
    assert "PasswordAuthentication=no" in calls[0][0][-1]
    assert "NumberOfPasswordPrompts=0" in calls[0][0][-1]
    assert "PreferredAuthentications=none" in calls[0][0][-1]
    assert "SYSTEMD_COLORS=0" in calls[-1][0][-1]

    stored_log = LogSample.query.filter_by(
        attack_run_id=run["id"]
    ).one()
    assert stored_log.event_type == "authentication_failure"
    assert stored_log.parsed_data["technique_id"] == "UNMAPPED"
    assert stored_log.parsed_data["journal_event"]["MESSAGE"].startswith(
        "Invalid user infra-"
    )


def test_single_ssh_auth_failure_fails_without_target_auth_log_evidence(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    install_vagrant_mock(
        monkeypatch,
        app,
        tmp_path,
        with_event=False,
    )

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "single_ssh_auth_failure",
    })

    assert response.status_code == 502
    run = response.get_json()["attack_run"]
    assert run["execution_status"] == "failed"
    assert run["started_at"] is not None
    assert run["completed_at"] is not None
    assert LogSample.query.filter_by(attack_run_id=run["id"]).count() == 0


def test_hec_failure_does_not_undo_verified_simulation(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    install_vagrant_mock(monkeypatch, app, tmp_path)

    def reject_event(*args, **kwargs):
        raise SplunkHecError("HEC is unavailable.")

    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        reject_event,
    )

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 201
    result = response.get_json()
    assert result["attack_run"]["execution_status"] == "completed"
    assert result["logs_collected"] == 1
    assert result["splunk_delivery"]["status"] == "failed"
    assert LogSample.query.filter_by(
        attack_run_id=result["attack_run"]["id"]
    ).count() == 1


def test_simulation_rejects_non_loopback_request(client):
    response = client.post(
        "/api/attack-runs/simulate",
        json={
            "system_id": 1,
            "scenario": "safe_shell_telemetry",
        },
        environ_base={"REMOTE_ADDR": "192.168.56.1"},
    )

    assert response.status_code == 403


def test_simulation_rejects_target_outside_first_supported_lab_ip(client):
    system_id = create_lab_target(client, ip_address="192.168.56.31")

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 403


def test_simulation_rejects_unknown_scenario(client):
    system_id = create_lab_target(client)

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "arbitrary_command",
    })

    assert response.status_code == 400
