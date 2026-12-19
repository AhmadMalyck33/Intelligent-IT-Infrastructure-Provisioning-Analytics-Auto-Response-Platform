import json
import re
import shlex
import subprocess
import time
from datetime import datetime, timezone
from threading import Event

import pytest
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import AttackRun, LogSample, RecoveryLog, System
from app.services.attack_run_snapshot_service import AttackRunSnapshotService
from app.services.attack_run_snapshot_service import AttackSnapshotError
from app.services.attack_simulation_service import (
    AttackSimulationError,
    AttackSimulationService,
)
from app.services.splunk_hec_service import (
    SplunkHecError,
    SplunkHecService,
)

SCENARIO_START = "2026-12-04T12:00:00.123456Z"
SCENARIO_END = "2026-12-04T12:00:01.654321Z"
SCENARIO_START_DATETIME = datetime.strptime(
    SCENARIO_START,
    "%Y-%m-%dT%H:%M:%S.%fZ",
).replace(tzinfo=timezone.utc)
SCENARIO_EVENT_TIMESTAMP = str(
    int(SCENARIO_START_DATETIME.timestamp() * 1_000_000)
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


def create_managed_lab_target(
    client,
    machine_name="target03",
    virtual_machine_state="running",
):
    machine_number = int(machine_name.removeprefix("target"))
    hostname = f"infrasecure-{machine_name}"
    ip_address = f"192.168.56.{29 + machine_number}"
    response = client.post("/api/systems/", json={
        "name": f"InfraSecure-{machine_name}",
        "hostname": hostname,
        "ip_address": ip_address,
        "os_type": "Ubuntu 24.04",
        "environment": "lab",
        "status": (
            "inactive"
            if virtual_machine_state == "destroyed"
            else "active"
        ),
        "configuration_state": {
            "managed_by": "infrasecure-provisioner",
            "vagrant_machine": machine_name,
            "virtual_machine_state": virtual_machine_state,
            "provider": "virtualbox",
            "vm_uuid": "5b512176-360f-4e7b-b0f1-800f1310bc01",
            "guest_hostname": hostname,
            "guest_ip_address": ip_address,
            "guest_verified": True,
        },
    })

    assert response.status_code == 201
    return response.get_json()["system"]["id"]


def install_vagrant_mock(
    monkeypatch,
    app,
    tmp_path,
    with_event=True,
    audit_events=None,
    action_exit_code=0,
    cleanup_exit_code=0,
):
    app.config["VAGRANT_EXECUTABLE"] = "vagrant"
    app.config["VAGRANT_LAB_DIR"] = str(tmp_path)
    app.config["MULTI_MACHINE_VAGRANT_LAB_DIR"] = str(tmp_path)
    calls = []
    marker_data = {}

    def fake_begin(system, attack_run, target):
        recovery = RecoveryLog(
            system_id=system.id,
            attack_run_id=attack_run.id,
            recovery_type="ATTACK_SIMULATION_SNAPSHOT",
            snapshot_identifier=f"InfraSecure-Attack-Run-{attack_run.id}",
            recovery_method="Mocked per-run snapshot restore",
            recovery_status="running",
            recovery_details={"snapshot_retained": True},
        )
        db.session.add(recovery)
        db.session.commit()
        return {
            "target": target,
            "recovery": recovery,
            "snapshot_created": True,
            "restoration_executed": False,
        }

    def fake_restore(context, splunk_delivery):
        recovery = context["recovery"]
        retained = (
            splunk_delivery["status"] != "acknowledged"
            or splunk_delivery.get("evidence_verified") is False
        )
        recovery.recovery_status = "completed"
        recovery.recovery_details = {
            "snapshot_retained": retained,
            "post_restore_verified": True,
            "splunk_delivery_status": splunk_delivery["status"],
            "evidence_verified": splunk_delivery.get(
                "evidence_verified",
                True,
            ),
        }
        db.session.commit()
        return recovery

    monkeypatch.setattr(
        AttackRunSnapshotService,
        "begin_for_attack",
        staticmethod(fake_begin),
    )
    monkeypatch.setattr(
        AttackRunSnapshotService,
        "restore_after_attack",
        staticmethod(fake_restore),
    )

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        remote_command = command[-1]
        hostname = (
            "infrasecure-target03"
            if "target03" in command
            else "fyp-linux-target"
        )

        if "test_name=" in remote_command and "run_tag=" in remote_command:
            for line in remote_command.splitlines():
                if line.startswith("run_tag="):
                    marker_data["tag"] = shlex.split(
                        line.split("=", 1)[1]
                    )[0]
                elif line.startswith("run_id="):
                    marker_data["execution_id"] = shlex.split(
                        line.split("=", 1)[1]
                    )[0]
                elif line.startswith("marker="):
                    marker_data["marker"] = shlex.split(
                        line.split("=", 1)[1]
                    )[0]
            marker_data["scenario_pid"] = "4711"
            return subprocess.CompletedProcess(
                command,
                action_exit_code or cleanup_exit_code,
                stdout=(
                    f"INFRASECURE_RUN_START={SCENARIO_START}\n"
                    f"INFRASECURE_RUN_END={SCENARIO_END}\n"
                    "INFRASECURE_RUN_PID=4711\n"
                    f"INFRASECURE_ACTION_EXIT={action_exit_code}\n"
                    f"INFRASECURE_CLEANUP_EXIT={cleanup_exit_code}\n"
                ),
                stderr="",
            )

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
                stdout=(
                    marker_data["username"] + "\n"
                    f"INFRASECURE_RUN_START={SCENARIO_START}\n"
                    f"INFRASECURE_RUN_END={SCENARIO_END}\n"
                ),
                stderr="",
            )

        if "SYSLOG_FACILITY=22" in remote_command:
            events = (
                audit_events(marker_data)
                if callable(audit_events)
                else audit_events or []
            )
            return subprocess.CompletedProcess(
                command,
                0,
                stdout="".join(
                    json.dumps(event) + "\n"
                    for event in events
                ),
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
                "__REALTIME_TIMESTAMP": SCENARIO_EVENT_TIMESTAMP,
                "_HOSTNAME": hostname,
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
            "__REALTIME_TIMESTAMP": SCENARIO_EVENT_TIMESTAMP,
            "_HOSTNAME": hostname,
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

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 201
    result = response.get_json()
    run = result["attack_run"]
    assert run["execution_status"] == "completed"
    assert len(run["execution_id"]) == 32
    assert run["evidence_status"] == "marker_only"
    assert result["evidence"]["execution"]["status"] == "verified"
    assert result["evidence"]["journal_evidence"]["status"] == "marker_collected"
    assert result["evidence"]["auditd_evidence"]["status"] == "not_required"
    assert (
        "generic_marker_is_not_independent_action_evidence"
        in result["evidence"]["missing_evidence_reasons"]
    )
    assert run["technique_id"] == "T1059.004"
    assert run["test_name"] == "test_safe_shell_telemetry"
    assert run["started_at"].startswith("2026-12-04T12:00:00.123456")
    assert run["completed_at"].startswith("2026-12-04T12:00:01.654321")
    assert result["logs_collected"] == 1
    assert result["splunk_delivery"]["status"] == "acknowledged"
    assert result["splunk_delivery"]["acknowledged"] == 1
    assert len(calls) == 2
    assert all(call[1]["check"] is True for call in calls)
    assert "logger --tag" in calls[0][0][-1]
    assert "trap cleanup EXIT HUP INT TERM" in calls[0][0][-1]
    assert "journalctl" in calls[1][0][-1]
    assert "--grep" in calls[1][0][-1]
    assert "InfraSecure execution_id=" in calls[1][0][-1]
    assert "--identifier" not in calls[1][0][-1]
    assert "SYSTEMD_COLORS=0" in calls[1][0][-1]
    assert len(forwarded_events) == 1
    forwarded_event = forwarded_events[0][0]
    assert forwarded_event["event_origin"] == "controlled_lab_simulation"
    assert forwarded_event["test_only"] is False
    recovery = result["recovery"]
    assert recovery["recovery_status"] == "completed"
    assert recovery["recovery_details"]["snapshot_retained"] is True
    assert recovery["recovery_details"]["evidence_verified"] is False
    assert recovery["recovery_details"]["post_restore_verified"] is True

    stored_log = LogSample.query.filter_by(
        attack_run_id=run["id"]
    ).one()
    assert stored_log.parsed_data["simulation_type"] == "safe_shell_telemetry"
    assert "scenario=safe_shell_telemetry" in (
        stored_log.parsed_data["journal_event"]["MESSAGE"]
    )
    event_id = stored_log.parsed_data["_splunk_event_id"]
    assert len(event_id) == 64
    assert forwarded_event["_infrasecure_event_id"] == event_id
    assert db.session.get(AttackRun, run["id"]).execution_status == "completed"


def test_shell_marker_match_allows_logger_trailing_whitespace():
    marker = "InfraSecure execution_id=abc123 scenario=safe_shell_telemetry"

    assert AttackSimulationService._matches_shell_marker(
        {"MESSAGE": marker + "   "},
        marker,
    )
    assert not AttackSimulationService._matches_shell_marker(
        {"MESSAGE": marker + " unrelated"},
        marker,
    )


def test_missing_marker_is_recorded_without_claiming_scenario_failure(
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

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 201
    result = response.get_json()
    run = result["attack_run"]
    assert run["execution_status"] == "completed"
    assert run["evidence_status"] == "missing"
    assert "journal_marker_evidence_missing" in (
        run["evidence_details"]["missing_evidence_reasons"]
    )
    assert run["started_at"] is not None
    assert run["completed_at"] is not None
    assert result["recovery"]["recovery_status"] == "completed"
    assert result["splunk_delivery"]["status"] == "not_attempted"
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


def test_scenario_timestamp_parser_rejects_missing_end_time():
    with pytest.raises(RuntimeError, match="both scenario timestamps"):
        AttackSimulationService._parse_scenario_timestamps(
            "INFRASECURE_RUN_START=2026-12-04T12:00:00.123456Z\n"
        )


def test_scenario_timestamp_parser_rejects_end_before_start():
    with pytest.raises(ValueError, match="precedes its start"):
        AttackSimulationService._parse_scenario_timestamps(
            "INFRASECURE_RUN_START=2026-12-04T12:00:02.000000Z\n"
            "INFRASECURE_RUN_END=2026-12-04T12:00:01.000000Z\n"
        )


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

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "single_ssh_auth_failure",
    })

    assert response.status_code == 201
    result = response.get_json()
    run = result["attack_run"]
    assert run["execution_status"] == "completed"
    assert run["technique_id"] == "UNMAPPED"
    assert run["source_ip"] == "127.0.0.1"
    assert run["test_name"] == "single_ssh_auth_failure"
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
    assert stored_log.event_type == "authentication_failure_journal"
    assert stored_log.parsed_data["technique_id"] == "UNMAPPED"
    assert stored_log.parsed_data["journal_event"]["MESSAGE"].startswith(
        "Invalid user infra-"
    )


def test_missing_ssh_auth_log_does_not_claim_telemetry_verification(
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

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "single_ssh_auth_failure",
    })

    assert response.status_code == 201
    result = response.get_json()
    run = result["attack_run"]
    assert run["execution_status"] == "completed"
    assert run["evidence_status"] == "missing"
    assert "ssh_authentication_journal_evidence_missing" in (
        run["evidence_details"]["missing_evidence_reasons"]
    )
    assert result["recovery"]["recovery_status"] == "completed"
    assert run["started_at"] is not None
    assert run["completed_at"] is not None
    assert LogSample.query.filter_by(attack_run_id=run["id"]).count() == 0


def test_action_specific_auditd_evidence_is_correlated_and_deduplicated(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)

    def audit_events(marker_data):
        event = {
            "MESSAGE": (
                "type=EXECVE msg=audit(1796385600.123456:810): argc=3 "
                'a0="getent" a1="passwd" a2="root" pid=4812 '
                'ppid=' + marker_data["scenario_pid"] +
                ' comm="getent" exe="/usr/bin/getent" '
                'key="infrasecure_execve"'
            ),
            "SYSLOG_FACILITY": "22",
            "_HOSTNAME": "fyp-linux-target",
            "__REALTIME_TIMESTAMP": SCENARIO_EVENT_TIMESTAMP,
            "__CURSOR": "audit-cursor-810",
        }
        assert marker_data["execution_id"]
        return [event, dict(event)]

    install_vagrant_mock(
        monkeypatch,
        app,
        tmp_path,
        audit_events=audit_events,
    )
    forwarded = []
    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        lambda event, host, timestamp: (
            forwarded.append(event) or {"status": "acknowledged"}
        ),
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "account_discovery",
    })

    assert response.status_code == 201
    result = response.get_json()
    run = result["attack_run"]
    assert run["execution_status"] == "completed"
    assert run["evidence_status"] == "verified"
    assert len(run["execution_id"]) == 32
    assert result["evidence"]["execution"]["status"] == "verified"
    assert result["evidence"]["auditd_evidence"]["status"] == "action_verified"
    assert result["evidence"]["auditd_evidence"]["matched_event_groups"] == 1
    assert result["evidence"]["auditd_evidence"]["audit_event_ids"] == ["810"]
    audit_log = LogSample.query.filter_by(
        attack_run_id=run["id"],
        event_type="controlled_simulation_auditd",
    ).one()
    assert audit_log.parsed_data["execution_id"] == run["execution_id"]
    assert audit_log.parsed_data["evidence_source"] == "auditd"
    assert audit_log.parsed_data["audit_metadata"]["audit_event_id"] == "810"
    assert audit_log.parsed_data["audit_metadata"]["process_metadata"] == {
        "pid": "4812",
        "ppid": "4711",
        "comm": "getent",
        "exe": "/usr/bin/getent",
    }
    assert result["evidence"]["auditd_evidence"]["correlation_basis"] == [
        "execution_pid_host_timestamp_process_metadata"
    ]
    forwarded_audit = next(
        event for event in forwarded
        if event["evidence_source"] == "auditd"
    )
    assert forwarded_audit["execution_id"] == run["execution_id"]
    assert forwarded_audit["audit_metadata"]["audit_event_id"] == "810"
    assert result["evidence"]["splunk_delivery"]["status"] == "acknowledged"


def test_action_audit_evidence_is_partial_when_signature_does_not_match(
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
        audit_events=[{
            "MESSAGE": (
                "type=EXECVE msg=audit(1796385600.123456:811): argc=2 "
                'a0="uname" a1="--all"'
            ),
            "SYSLOG_FACILITY": "22",
            "_HOSTNAME": "fyp-linux-target",
            "__REALTIME_TIMESTAMP": SCENARIO_EVENT_TIMESTAMP,
        }],
    )
    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        lambda *args, **kwargs: {"status": "acknowledged"},
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "account_discovery",
    })

    assert response.status_code == 201
    result = response.get_json()
    assert result["attack_run"]["execution_status"] == "completed"
    assert result["attack_run"]["evidence_status"] == "partial"
    assert result["evidence"]["auditd_evidence"]["candidate_event_count"] == 1
    assert (
        "scenario_specific_audit_signature_not_matched"
        in result["evidence"]["missing_evidence_reasons"]
    )


def test_unrelated_host_audit_event_does_not_verify_scenario(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)

    def audit_events(marker_data):
        return [{
            "MESSAGE": (
                "type=EXECVE msg=audit(1796385600.123456:812): argc=3 "
                'a0="getent" a1="passwd" a2="root"'
            ),
            "SYSLOG_FACILITY": "22",
            "_HOSTNAME": "other-lab-host",
            "__REALTIME_TIMESTAMP": SCENARIO_EVENT_TIMESTAMP,
        }]

    install_vagrant_mock(
        monkeypatch,
        app,
        tmp_path,
        audit_events=audit_events,
    )
    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        lambda *args, **kwargs: {"status": "acknowledged"},
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "account_discovery",
    })

    assert response.status_code == 201
    evidence = response.get_json()["evidence"]
    assert evidence["verification_status"] == "marker_only"
    assert evidence["rejected_events"]["host_mismatch"] == 1
    assert (
        "unrelated_host_or_out_of_window_events_rejected"
        in evidence["missing_evidence_reasons"]
    )


def test_unrelated_process_audit_event_does_not_verify_scenario(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)

    def audit_events(marker_data):
        return [{
            "MESSAGE": (
                "type=EXECVE msg=audit(1796385600.123456:816): argc=3 "
                'a0="getent" a1="passwd" a2="root" ppid=9999'
            ),
            "SYSLOG_FACILITY": "22",
            "_HOSTNAME": "fyp-linux-target",
            "__REALTIME_TIMESTAMP": SCENARIO_EVENT_TIMESTAMP,
        }]

    install_vagrant_mock(
        monkeypatch,
        app,
        tmp_path,
        audit_events=audit_events,
    )
    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        lambda *args, **kwargs: {"status": "acknowledged"},
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "account_discovery",
    })

    assert response.status_code == 201
    evidence = response.get_json()["evidence"]
    assert evidence["verification_status"] == "partial"
    assert evidence["auditd_evidence"]["matched_event_groups"] == 0
    assert (
        "scenario_specific_audit_signature_not_matched"
        in evidence["missing_evidence_reasons"]
    )


@pytest.mark.parametrize(
    ("timestamp", "expected_status"),
    [
        (SCENARIO_EVENT_TIMESTAMP, "verified"),
        (
            str(int(datetime.strptime(
                SCENARIO_END,
                "%Y-%m-%dT%H:%M:%S.%fZ",
            ).replace(tzinfo=timezone.utc).timestamp() * 1_000_000)),
            "verified",
        ),
        (
            str(int(SCENARIO_START_DATETIME.timestamp() * 1_000_000) - 1),
            "missing",
        ),
        (
            str(int(datetime.strptime(
                SCENARIO_END,
                "%Y-%m-%dT%H:%M:%S.%fZ",
            ).replace(tzinfo=timezone.utc).timestamp() * 1_000_000) + 1),
            "missing",
        ),
        ("not-a-timestamp", "missing"),
    ],
)
def test_audit_timestamp_window_is_inclusive_and_rejects_outside_events(
    app,
    timestamp,
    expected_status,
):
    started_at = SCENARIO_START_DATETIME
    completed_at = datetime.strptime(
        SCENARIO_END,
        "%Y-%m-%dT%H:%M:%S.%fZ",
    ).replace(tzinfo=timezone.utc)
    event = {
        "MESSAGE": (
            "type=EXECVE msg=audit(1796385600.123456:813): argc=3 "
            'a0="getent" a1="passwd" a2="root" ppid=4711'
        ),
        "SYSLOG_FACILITY": "22",
        "_HOSTNAME": "fyp-linux-target",
        "__REALTIME_TIMESTAMP": timestamp,
    }
    collection = {
        "execution": {
            "status": "verified",
            "provenance": "mock target command exit and timestamps",
        },
        "started_at": started_at,
        "completed_at": completed_at,
        "evidence_key": "marker",
        "scenario_pid": 4711,
        "journal_events": [],
        "audit_events": [event],
        "collection_errors": [],
    }

    with app.app_context():
        details, _ = AttackSimulationService._assess_evidence(
            scenario="account_discovery",
            execution_id="a" * 32,
            expected_host="fyp-linux-target",
            started_at=started_at,
            completed_at=completed_at,
            collection=collection,
        )

    assert details["verification_status"] == expected_status
    if timestamp == "not-a-timestamp":
        assert details["rejected_events"]["timestamp_invalid"] == 1
        assert "event_timestamp_missing_or_invalid" in (
            details["missing_evidence_reasons"]
        )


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

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 201
    result = response.get_json()
    assert result["attack_run"]["execution_status"] == "completed"
    assert result["logs_collected"] == 1
    assert result["splunk_delivery"]["status"] == "failed"
    assert result["recovery"]["recovery_status"] == "completed"
    assert result["recovery"]["recovery_details"]["snapshot_retained"] is True
    assert result["evidence"]["splunk_delivery"]["status"] == "failed"
    assert result["attack_run"]["evidence_status"] == "marker_only"
    assert LogSample.query.filter_by(
        attack_run_id=result["attack_run"]["id"]
    ).count() == 1


def test_partial_hec_delivery_attempts_every_evidence_event(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)

    def audit_events(marker_data):
        return [
            {
                "MESSAGE": (
                    "type=SYSCALL msg=audit(1796385600.123456:815): "
                    "syscall=59 ppid=" + marker_data["scenario_pid"]
                ),
                "SYSLOG_FACILITY": "22",
                "_HOSTNAME": "fyp-linux-target",
                "__REALTIME_TIMESTAMP": SCENARIO_EVENT_TIMESTAMP,
            },
            {
                "MESSAGE": (
                    "type=EXECVE msg=audit(1796385600.123456:815): argc=2 "
                    'a0="uname" a1="--all" ppid='
                    + marker_data["scenario_pid"]
                ),
                "SYSLOG_FACILITY": "22",
                "_HOSTNAME": "fyp-linux-target",
                "__REALTIME_TIMESTAMP": SCENARIO_EVENT_TIMESTAMP,
            },
        ]

    install_vagrant_mock(
        monkeypatch,
        app,
        tmp_path,
        audit_events=audit_events,
    )
    deliveries = []

    def acknowledge_first_then_fail(event, host, timestamp):
        deliveries.append(event)
        if len(deliveries) == 1:
            return {"status": "acknowledged"}
        raise SplunkHecError("Splunk HEC did not accept the event.")

    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        acknowledge_first_then_fail,
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "system_information_discovery",
    })

    assert response.status_code == 201
    delivery = response.get_json()["splunk_delivery"]
    assert delivery["status"] == "partial"
    assert delivery["acknowledged"] == 1
    assert delivery["attempted"] == 3
    assert delivery["failed"] == 2
    assert delivery["total"] == 3
    assert len(delivery["failures"]) == 2
    assert delivery["failures"][0]["error_type"] == "SplunkHecError"
    assert len(deliveries) == 3
    assert response.get_json()["recovery"]["recovery_details"][
        "snapshot_retained"
    ] is True


def test_cleanup_failure_is_recorded_after_evidence_collection_and_restore(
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
        cleanup_exit_code=7,
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 502
    run = response.get_json()["attack_run"]
    assert run["execution_status"] == "failed"
    assert run["failure_reason"] == "scenario_cleanup_failed"
    assert run["evidence_status"] == "marker_only"
    assert run["evidence_details"]["execution"]["cleanup_exit_code"] == 7
    assert run["evidence_details"]["journal_evidence"]["status"] == (
        "marker_collected"
    )
    assert response.get_json()["recovery"]["recovery_status"] == "completed"


def test_failed_scenario_action_still_runs_cleanup_and_restoration(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    calls = install_vagrant_mock(
        monkeypatch,
        app,
        tmp_path,
        with_event=False,
        action_exit_code=9,
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 502
    run = response.get_json()["attack_run"]
    assert run["execution_status"] == "failed"
    assert run["failure_reason"] == "scenario_action_failed"
    assert run["evidence_status"] == "missing"
    assert run["evidence_details"]["execution"]["action_exit_code"] == 9
    assert run["evidence_details"]["execution"]["cleanup_exit_code"] == 0
    assert "trap cleanup EXIT HUP INT TERM" in calls[0][0][-1]
    assert response.get_json()["recovery"]["recovery_status"] == "completed"


def test_worker_interruption_still_attempts_vm_restoration(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    install_vagrant_mock(monkeypatch, app, tmp_path)
    restored = []
    original_restore = AttackRunSnapshotService.restore_after_attack

    def track_restore(context, delivery):
        restored.append(True)
        return original_restore(context, delivery)

    def interrupt_scenario(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(
        AttackRunSnapshotService,
        "restore_after_attack",
        staticmethod(track_restore),
    )
    monkeypatch.setattr(
        AttackSimulationService,
        "_execute_scenario_and_collect",
        staticmethod(interrupt_scenario),
    )

    with app.app_context():
        system = db.session.get(System, system_id)
        with pytest.raises(KeyboardInterrupt):
            AttackSimulationService.run_technique_scenario(
                system,
                "safe_shell_telemetry",
            )

        run = AttackRun.query.filter_by(system_id=system_id).one()
        assert run.execution_status == "failed"
        assert run.failure_reason == "worker_interrupted"
        assert run.evidence_details["missing_evidence_reasons"] == [
            "worker_interrupted"
        ]
    assert restored == [True]


def test_evidence_persistence_error_does_not_skip_restoration(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    install_vagrant_mock(monkeypatch, app, tmp_path)
    original_commit = db.session.commit
    commit_count = 0
    restored = []
    original_restore = AttackRunSnapshotService.restore_after_attack

    def fail_evidence_commit_once():
        nonlocal commit_count
        commit_count += 1
        if commit_count == 3:
            raise SQLAlchemyError("simulated evidence persistence failure")
        return original_commit()

    def track_restore(context, delivery):
        restored.append(True)
        return original_restore(context, delivery)

    monkeypatch.setattr(db.session, "commit", fail_evidence_commit_once)
    monkeypatch.setattr(
        AttackRunSnapshotService,
        "restore_after_attack",
        staticmethod(track_restore),
    )

    with app.app_context():
        system = db.session.get(System, system_id)
        with pytest.raises(AttackSimulationError) as raised:
            AttackSimulationService.run_technique_scenario(
                system,
                "safe_shell_telemetry",
            )

        run = db.session.get(AttackRun, raised.value.attack_run.id)
        assert run.execution_status == "failed"
        assert run.failure_reason == "database_error"
        assert run.evidence_details["execution"]["status"] == "verified"
        assert run.evidence_status == "marker_only"
        assert "evidence_persistence_failed" in (
            run.evidence_details["missing_evidence_reasons"]
        )
    assert restored == [True]


def test_managed_target_uses_its_vagrant_machine_and_environment(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_managed_lab_target(client)
    calls = install_vagrant_mock(monkeypatch, app, tmp_path)
    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        lambda *args, **kwargs: {"status": "acknowledged"},
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 201
    assert len(calls) == 2
    assert all(call[0][2] == "target03" for call in calls)
    assert all(call[1]["cwd"] == str(tmp_path) for call in calls)
    assert all(
        call[1]["env"]["INFRASURE_ADDITIONAL_TARGETS"] == "2"
        for call in calls
    )


def test_destroyed_managed_target_is_not_simulation_eligible(client):
    system_id = create_managed_lab_target(
        client,
        virtual_machine_state="destroyed",
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 403


def test_simulation_rejects_non_loopback_request(client):
    response = client.post(
        "/api/attack-runs/simulate?wait=true",
        json={
            "system_id": 1,
            "scenario": "safe_shell_telemetry",
        },
        environ_base={"REMOTE_ADDR": "192.168.56.1"},
    )

    assert response.status_code == 403


def test_simulation_rejects_target_outside_first_supported_lab_ip(client):
    system_id = create_lab_target(client, ip_address="192.168.56.31")

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 403


def test_simulation_rejects_unknown_scenario(client):
    system_id = create_lab_target(client)

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "arbitrary_command",
    })

    assert response.status_code == 400


@pytest.mark.parametrize(
    ("scenario", "technique_id", "test_name", "cleanup_evidence"),
    [
        (
            "safe_shell_telemetry",
            "T1059.004",
            "test_safe_shell_telemetry",
            "  :",
        ),
        (
            "cron_comment_file",
            "T1053.003",
            "test_cron_comment_file_cleanup",
            'sudo rm -f -- "$artifact"',
        ),
        (
            "log_removal_canary",
            "T1070.002",
            "test_log_canary_cleanup",
            'sudo rmdir -- "$artifact_dir"',
        ),
        (
            "temporary_local_account",
            "T1136.001",
            "test_temporary_local_account_cleanup",
            'sudo userdel -- "$account"',
        ),
        (
            "account_discovery",
            "T1087.001",
            "test_local_account_discovery_cleanup",
            "  :",
        ),
        (
            "system_information_discovery",
            "T1082",
            "test_system_information_discovery_cleanup",
            "  :",
        ),
        (
            "network_configuration_discovery",
            "T1016",
            "test_network_configuration_discovery_cleanup",
            "  :",
        ),
        (
            "process_discovery",
            "T1057",
            "test_process_discovery_cleanup",
            "  :",
        ),
        (
            "authorized_keys_sidecar",
            "T1098.004",
            "test_authorized_keys_sidecar_cleanup",
            'sudo rm -f -- "$artifact"',
        ),
        (
            "sudo_timestamp_lifecycle",
            "T1548.003",
            "test_sudo_timestamp_cleanup",
            "sudo -K || cleanup_status=$?",
        ),
    ],
)
def test_technique_scenario_records_metadata_and_cleanup(
    app,
    client,
    monkeypatch,
    tmp_path,
    scenario,
    technique_id,
    test_name,
    cleanup_evidence,
):
    system_id = create_lab_target(client)
    calls = install_vagrant_mock(monkeypatch, app, tmp_path)
    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        lambda *args, **kwargs: {"status": "acknowledged"},
    )

    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": scenario,
    })

    assert response.status_code == 201
    run = response.get_json()["attack_run"]
    assert run["execution_status"] == "completed"
    assert run["technique_id"] == technique_id
    assert run["test_name"] == test_name
    assert run["started_at"].startswith("2026-12-04T12:00:00.123456")
    assert run["completed_at"].startswith("2026-12-04T12:00:01.654321")
    expected_audit_query = scenario != "safe_shell_telemetry"
    assert len(calls) == (5 if expected_audit_query else 2)
    remote_script = calls[0][0][-1]
    assert "trap cleanup EXIT HUP INT TERM" in remote_script
    assert cleanup_evidence in remote_script
    assert "logger --tag \"$run_tag\" -- \"$marker\"" in remote_script

    stored_run = db.session.get(AttackRun, run["id"])
    assert stored_run.test_name == test_name
    assert stored_run.evidence_status == "marker_only"
    assert stored_run.evidence_details["execution"]["status"] == "verified"
    if expected_audit_query:
        assert "scenario_specific_audit_evidence_missing" in (
            stored_run.evidence_details["missing_evidence_reasons"]
        )


def test_temporary_account_scenario_uses_supported_username_length():
    run_id = "a" * 32
    historical_account = f"infra_sim_{run_id}"
    legacy_useradd_error = (
        f"useradd: invalid user name: '{historical_account}'"
        if len(historical_account) > 32
        else None
    )

    script = AttackSimulationService._build_scenario_command(
        "temporary_local_account",
        run_id,
        "test-run",
        "test marker",
    )

    assert len(historical_account) == 42
    assert "useradd: invalid user name" in legacy_useradd_error
    assert "account_id=" + ("a" * 22) in script
    assert 'account="infra_sim_$account_id"' in script
    assert len("infra_sim_" + ("a" * 22)) == 32


def test_failure_reason_classifies_snapshot_timeout_and_lock():
    timeout = RuntimeError("snapshot operation failed")
    timeout.__cause__ = subprocess.TimeoutExpired("VBoxManage", 1)

    assert AttackSimulationService._failure_reason(
        timeout,
        "snapshot",
    ) == "snapshot_timeout"
    assert AttackSimulationService._failure_reason(
        timeout,
        "scenario",
    ) == "ssh_timeout"
    assert AttackSimulationService._failure_reason(
        timeout,
        "scenario_execution",
    ) == "ssh_timeout"
    assert AttackSimulationService._failure_reason(
        KeyboardInterrupt(),
        "scenario_execution",
    ) == "worker_interrupted"
    assert AttackSimulationService._failure_reason(
        AttackSnapshotError(
            "A snapshot or recovery operation is already running for this VM."
        ),
        "snapshot",
    ) == "recovery_lock"


def test_recovery_lock_failure_reason_is_persisted(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    install_vagrant_mock(monkeypatch, app, tmp_path)

    def reject_lock(system, attack_run, target):
        raise AttackSnapshotError(
            "A snapshot or recovery operation is already running for this VM."
        )

    monkeypatch.setattr(
        AttackRunSnapshotService,
        "begin_for_attack",
        staticmethod(reject_lock),
    )
    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 502
    run = response.get_json()["attack_run"]
    assert run["execution_status"] == "failed"
    assert run["failure_reason"] == "recovery_lock"
    assert db.session.get(AttackRun, run["id"]).failure_reason == (
        "recovery_lock"
    )
    assert client.get(
        f"/api/attack-runs/{run['id']}"
    ).get_json()["attack_run"]["failure_reason"] == "recovery_lock"


def test_restoration_failure_reason_is_persisted(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    install_vagrant_mock(monkeypatch, app, tmp_path)

    def fail_restoration(context, splunk_delivery):
        recovery = context["recovery"]
        recovery.recovery_status = "failed"
        recovery.completed_at = datetime.now(timezone.utc)
        db.session.commit()
        raise AttackSnapshotError("Automatic VM restoration failed.")

    monkeypatch.setattr(
        AttackRunSnapshotService,
        "restore_after_attack",
        staticmethod(fail_restoration),
    )
    response = client.post("/api/attack-runs/simulate?wait=true", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })

    assert response.status_code == 502
    run = response.get_json()["attack_run"]
    assert run["execution_status"] == "failed"
    assert run["failure_reason"] == "recovery_error"
    assert run["evidence_details"]["restoration"]["status"] == "failed"
    assert db.session.get(AttackRun, run["id"]).failure_reason == (
        "recovery_error"
    )


def test_database_error_during_restoration_rolls_back_before_marking_run_failed(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    install_vagrant_mock(monkeypatch, app, tmp_path)
    monkeypatch.setattr(
        SplunkHecService,
        "send_event",
        lambda event, host, timestamp: {"status": "acknowledged"},
    )

    def fail_restoration(context, splunk_delivery):
        try:
            db.session.execute(
                text("SELECT * FROM _infrasecure_missing_restore_table")
            )
        except SQLAlchemyError as error:
            raise SQLAlchemyError(
                "Simulated database error during restoration"
            ) from error

    monkeypatch.setattr(
        AttackRunSnapshotService,
        "restore_after_attack",
        staticmethod(fail_restoration),
    )

    with app.app_context():
        system = db.session.get(System, system_id)
        with pytest.raises(AttackSimulationError) as raised:
            AttackSimulationService.run_technique_scenario(
                system,
                "safe_shell_telemetry",
            )

        run = db.session.get(AttackRun, raised.value.attack_run.id)
        assert run.execution_status == "failed"
        assert "database_error" in run.failure_reason


def test_vagrant_failure_includes_bounded_command_output(
    monkeypatch,
    tmp_path,
):
    target = type(
        "Target",
        (),
        {
            "additional_targets": None,
            "lab_directory": tmp_path,
        },
    )()

    def fail_command(*args, **kwargs):
        raise subprocess.CalledProcessError(
            3,
            args[0],
            output="",
            stderr="useradd: invalid user name",
        )

    monkeypatch.setattr(subprocess, "run", fail_command)

    with pytest.raises(RuntimeError, match="useradd: invalid user name"):
        AttackSimulationService._run_vagrant(
            "vagrant",
            ["ssh", "target03"],
            target,
            20,
        )


def test_attack_status_stays_running_until_snapshot_recovery_finishes(
    app,
    client,
    monkeypatch,
    tmp_path,
):
    system_id = create_lab_target(client)
    install_vagrant_mock(monkeypatch, app, tmp_path)
    original_restore = AttackRunSnapshotService.restore_after_attack
    restoration_started = Event()
    release_restoration = Event()

    def wait_during_restoration(context, splunk_delivery):
        restoration_started.set()
        assert release_restoration.wait(5)
        return original_restore(context, splunk_delivery)

    monkeypatch.setattr(
        AttackRunSnapshotService,
        "restore_after_attack",
        staticmethod(wait_during_restoration),
    )

    response = client.post("/api/attack-runs/simulate", json={
        "system_id": system_id,
        "scenario": "safe_shell_telemetry",
    })
    assert response.status_code == 202
    attack_run_id = response.get_json()["attack_run"]["id"]

    try:
        assert restoration_started.wait(5)
        progress = client.get(
            f"/api/attack-runs/{attack_run_id}/status"
        ).get_json()
        assert progress["status"] == "running"
        assert progress["recovery"]["recovery_status"] == "running"
    finally:
        release_restoration.set()

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        progress = client.get(
            f"/api/attack-runs/{attack_run_id}/status"
        ).get_json()
        if progress["status"] == "completed":
            break
        time.sleep(0.02)
    assert progress["status"] == "completed"
    assert progress["recovery"]["recovery_status"] == "completed"
