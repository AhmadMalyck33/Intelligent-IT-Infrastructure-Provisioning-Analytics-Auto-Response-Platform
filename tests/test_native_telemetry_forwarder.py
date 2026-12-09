import importlib.util
from pathlib import Path

import pytest


FORWARDER_PATH = (
    Path(__file__).parent.parent
    / "infrastructure"
    / "ansible"
    / "roles"
    / "linux_baseline"
    / "files"
    / "journal_forwarder.py"
)
SPEC = importlib.util.spec_from_file_location(
    "infrasecure_journal_forwarder",
    FORWARDER_PATH,
)
FORWARDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORWARDER)


def test_build_hec_payload_preserves_native_event_provenance():
    payload = FORWARDER.build_hec_payload(
        {
            "__CURSOR": "cursor-123",
            "__REALTIME_TIMESTAMP": "1796237884007379",
            "_HOSTNAME": "fyp-linux-target",
            "_SYSTEMD_UNIT": "ssh.service",
            "SYSLOG_IDENTIFIER": "sshd",
            "MESSAGE": "Failed password for invalid user demo from 192.168.56.101",
            "PRIORITY": "4",
            "_PID": "1234",
        },
        "fyp_security",
    )

    assert payload["host"] == "fyp-linux-target"
    assert payload["source"] == "systemd:journal:ssh"
    assert payload["index"] == "fyp_security"
    assert payload["time"] == 1796237884.007379
    assert payload["event"]["event_origin"] == "native_systemd_journal"
    assert payload["event"]["test_only"] is False
    assert payload["event"]["message"].startswith("Failed password")
    assert len(payload["event"]["event_id"]) == 64


def test_build_hec_payload_labels_audit_events_separately():
    payload = FORWARDER.build_hec_payload(
        {
            "__CURSOR": "audit-cursor-456",
            "__REALTIME_TIMESTAMP": "1796237884007379",
            "_HOSTNAME": "fyp-linux-target",
            "SYSLOG_FACILITY": "22",
            "SYSLOG_IDENTIFIER": "audispd",
            "MESSAGE": (
                'type=EXECVE msg=audit(1796237884.007:42): argc=2 '
                'a0="useradd" a1="infra_sim_abc" pid=4812 ppid=4700 '
                'comm="useradd" exe="/usr/sbin/useradd" '
                'key="infrasecure_execve"'
            ),
            "_PID": "4812",
            "PRIORITY": "6",
        },
        "fyp_security",
    )

    assert payload["source"] == "systemd:journal:auditd"
    assert payload["event"]["event_origin"] == "native_auditd"
    assert payload["event"]["systemd_unit"] == "auditd"
    assert payload["event"]["syslog_facility"] == "22"
    assert payload["event"]["audit_event_id"] == "42"
    assert payload["event"]["audit_type"] == "EXECVE"
    assert payload["event"]["audit_process"] == {
        "pid": "4812",
        "ppid": "4700",
        "comm": "useradd",
        "exe": "/usr/sbin/useradd",
    }
    assert payload["event"]["audit_key"] == "infrasecure_execve"


def test_build_hec_payload_rejects_journal_entries_without_cursor():
    with pytest.raises(ValueError, match="missing required fields"):
        FORWARDER.build_hec_payload(
            {
                "__REALTIME_TIMESTAMP": "1796237884007379",
                "_HOSTNAME": "fyp-linux-target",
                "MESSAGE": "SSH event",
            },
            "fyp_security",
        )


def test_new_forwarder_starts_without_replaying_old_journal_entries():
    command = FORWARDER.journalctl_command(None)

    assert "--lines=0" in command
    assert "--no-tail" not in command
    assert "_SYSTEMD_UNIT=ssh.service" in command
    assert "+" in command
    assert "SYSLOG_FACILITY=22" in command


def test_forwarder_resumes_after_last_acknowledged_cursor():
    command = FORWARDER.journalctl_command("cursor-123")

    assert command[-2:] == ["--after-cursor", "cursor-123"]


def test_role_deploys_forwarder_without_requiring_hec_credentials():
    role_tasks = (
        Path(__file__).parent.parent
        / "infrastructure"
        / "ansible"
        / "roles"
        / "linux_baseline"
        / "tasks"
        / "main.yml"
    ).read_text(encoding="utf-8-sig")
    forwarder_task, telemetry_setup = role_tasks.split(
        "- name: Configure independent Splunk telemetry when credentials are supplied",
        maxsplit=1,
    )

    assert 'src: "{{ role_path }}/files/journal_forwarder.py"' in forwarder_task
    assert "Update native journal forwarder independently of HEC credentials" in forwarder_task
    assert "splunk_hec_token" not in forwarder_task
    assert "splunk_hec_token is defined" in telemetry_setup


def test_forwarder_configuration_restricts_hec_to_the_lab(monkeypatch, tmp_path):
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("test certificate", encoding="utf-8")
    monkeypatch.setenv(
        "SPLUNK_HEC_URL",
        "https://192.168.56.1:8088/services/collector/event",
    )
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", "test-token")
    monkeypatch.setenv("SPLUNK_INDEX", "fyp_security")
    monkeypatch.setenv("SPLUNK_HEC_CA_FILE", str(ca_file))

    assert FORWARDER.load_settings()[2:] == ("fyp_security", str(ca_file))

    monkeypatch.setenv(
        "SPLUNK_HEC_URL",
        "https://collector.example.invalid/services/collector/event",
    )
    with pytest.raises(ValueError, match="isolated lab collector"):
        FORWARDER.load_settings()
