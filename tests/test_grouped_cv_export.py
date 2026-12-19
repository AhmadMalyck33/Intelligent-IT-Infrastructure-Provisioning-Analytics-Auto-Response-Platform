import importlib.util
import hashlib
import json
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
EXPORT_PATH = (
    ROOT / "backend" / "scripts" / "export_grouped_cv_events.py"
)
SPEC = importlib.util.spec_from_file_location(
    "infrasecure_grouped_cv_export",
    EXPORT_PATH,
)
EXPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORT)


def make_run(**overrides):
    values = {
        "id": 41,
        "system_id": 4,
        "technique_id": "T1059.004",
        "technique_name": "Unix Shell",
        "attack_name": "Safe shell command telemetry",
        "test_name": "test_safe_shell_telemetry",
        "execution_status": "completed",
        "execution_id": f"{41:032x}",
        "evidence_status": "verified",
        "evidence_details": {"verification_status": "verified"},
        "log_samples": [],
        "started_at": datetime(2026, 12, 8, 10, 0, tzinfo=timezone.utc),
        "completed_at": datetime(2026, 12, 8, 10, 1, tzinfo=timezone.utc),
    }
    values.update(overrides)
    run = SimpleNamespace(**values)
    is_benign = str(run.technique_id).upper() == "BENIGN"
    event = {
        "__CURSOR": f"cursor-{run.id}",
        "_HOSTNAME": "fyp-linux-target",
        "_SYSTEMD_UNIT": "ssh.service",
        "MESSAGE": (
            "Accepted publickey for vagrant from 192.168.56.1"
            if is_benign
            else "verified controlled action"
        ),
    }
    if is_benign:
        workload_id = str(run.attack_name).split(":", 1)[-1]
        parsed_data = {
            "label": "benign",
            "sample_type": "benign_admin_workload",
            "workload_id": workload_id,
            "session_id": f"{run.id:032x}",
            "event_origin": "native_systemd_journal",
            "_splunk_event_id": hashlib.sha256(
                event["__CURSOR"].encode("utf-8")
            ).hexdigest(),
            "journal_event": event,
        }
    else:
        event_identity = json.dumps(
            {
                "execution_id": run.execution_id,
                "evidence_source": "journal",
                "event": event,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        parsed_data = {
            "technique_id": run.technique_id,
            "execution_id": run.execution_id,
            "system_id": run.system_id,
            "event_origin": "controlled_lab_simulation",
            "evidence_source": "journal",
            "evidence_verification": "action_specific",
            "_splunk_event_id": hashlib.sha256(
                event_identity.encode("utf-8")
            ).hexdigest(),
            "journal_event": event,
        }
    run.log_samples = [
        SimpleNamespace(
            id=run.id,
            parsed_data=parsed_data,
        ),
    ]
    return run


def make_system(**overrides):
    values = {
        "id": 4,
        "hostname": "fyp-linux-target",
        "ip_address": "192.168.56.30",
        "environment": "lab",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def make_window(run=None):
    run = run or make_run()
    return EXPORT.make_run_window(
        run,
        make_system(),
        SimpleNamespace(machine_name="default", lab_directory=Path(".")),
    )


def test_provenance_label_ignores_model_or_sample_label_fields():
    attack = make_run(parsed_label="benign", predicted_detected=False)
    benign = make_run(
        id=42,
        technique_id="BENIGN",
        technique_name="Benign administrative activity",
        attack_name=f"benign_admin_workload:{'a' * 32}",
        test_name="benign_admin_workload",
        parsed_label="attack",
        predicted_detected=True,
    )

    assert EXPORT.provenance_label(attack) == "attack"
    assert EXPORT.provenance_label(benign) == "benign"
    assert EXPORT.provenance_label(
        make_run(execution_status="running")
    ) is None


def test_run_window_requires_completed_timestamped_lab_run():
    with pytest.raises(EXPORT.ExportError, match="start"):
        EXPORT.make_run_window(
            make_run(started_at=None),
            make_system(),
            SimpleNamespace(),
        )

    with pytest.raises(EXPORT.ExportError, match="non-positive"):
        EXPORT.make_run_window(
            make_run(
                completed_at=datetime(
                    2026, 12, 8, 10, 0, tzinfo=timezone.utc
                ),
            ),
            make_system(),
            SimpleNamespace(),
        )


def test_attack_provenance_requires_verified_action_specific_evidence():
    with pytest.raises(EXPORT.ExportError, match="verified event samples"):
        EXPORT.make_run_window(
            make_run(evidence_status="execution_unverified"),
            make_system(),
            SimpleNamespace(),
        )


def test_journal_command_applies_documented_grace_in_utc():
    window = make_window()

    command = EXPORT.build_journal_command(window, grace_seconds=5)

    assert "--output=json" in command
    assert "--since" in command
    assert "2026-12-08T09:59:55.000000Z" in command
    assert "2026-12-08T10:01:05.000000Z" in command


def test_jsonl_parser_preserves_events_and_rejects_malformed_lines():
    events = [
        {"MESSAGE": "first", "__REALTIME_TIMESTAMP": "1796724000000000"},
        {"MESSAGE": "second", "__REALTIME_TIMESTAMP": "1796724001000000"},
    ]
    parsed = EXPORT.parse_journal_events(
        "\n".join(json.dumps(event) for event in events)
    )

    assert parsed == events
    with pytest.raises(EXPORT.ExportError, match="not JSON"):
        EXPORT.parse_journal_events('{"MESSAGE":"ok"}\nnot-json\n')


def test_journal_timestamp_preserves_microsecond_precision():
    timestamp = EXPORT.event_timestamp({
        "__REALTIME_TIMESTAMP": "1796724000123456",
    })

    assert timestamp.microsecond == 123456


def test_window_includes_exact_grace_boundaries_only():
    window = make_window()
    lower = window.started_at - timedelta(seconds=5)
    upper = window.completed_at + timedelta(seconds=5)
    before = lower - timedelta(microseconds=1)
    after = upper + timedelta(microseconds=1)

    def event_at(timestamp):
        return {
            "__REALTIME_TIMESTAMP": str(
                int(timestamp.timestamp() * 1_000_000)
            ),
        }

    selected = EXPORT.events_in_window(
        [
            event_at(before),
            event_at(lower),
            event_at(upper),
            event_at(after),
        ],
        window,
        grace_seconds=5,
    )

    assert selected == [event_at(lower), event_at(upper)]


def test_export_records_keep_raw_text_and_provenance_label():
    window = make_window()
    event = {
        "__CURSOR": "cursor-41",
        "__REALTIME_TIMESTAMP": "1796724000000000",
        "_HOSTNAME": "fyp-linux-target",
        "_SYSTEMD_UNIT": "ssh.service",
        "MESSAGE": (
            "InfraSecure scenario=safe_shell_telemetry "
            "test_safe_shell_telemetry run_id=abc"
        ),
    }

    record = EXPORT.build_export_record(window, event)

    assert record == {
        "window_id": "window-41",
        "group_id": 41,
        "run_id": 41,
        "host": "fyp-linux-target",
        "event_host": "fyp-linux-target",
        "source": "systemd:journal:ssh",
        "journal_unit": "ssh.service",
        "journal_facility": "",
        "event_id": "cursor-41",
        "raw_event_text": event["MESSAGE"],
        "label": "attack",
        "category": "T1059.004",
        "technique_id": "T1059.004",
        "provenance": "attack_run",
        "ground_truth_provenance": {
            "kind": "verified_attack_run",
            "execution_status": "completed",
            "evidence_status": "verified",
            "technique_id": "T1059.004",
            "execution_id": f"{41:032x}",
            "evidence_verification": "action_specific",
            "evidence_sample_ids": [41],
        },
        "scenario_markers": [
            "safe shell command telemetry",
            "t1059.004",
            "test_safe_shell_telemetry",
            "unix shell",
        ],
        "host_catalog": ["fyp-linux-target"],
        "scenario_marker_catalog": [
            "safe shell command telemetry",
            "t1059.004",
            "test_safe_shell_telemetry",
            "unix shell",
        ],
        "window_started_at": "2026-12-08T10:00:00.000000Z",
        "window_completed_at": "2026-12-08T10:01:00.000000Z",
        "leakage_flags": [
            "marker_word",
            "run_id",
            "technique_or_scenario",
        ],
    }


def test_leak_check_reports_each_marker_class_without_editing_text():
    window = make_window()
    text = (
        "InfraSecure scenario=safe_shell_telemetry "
        "test_name=test_safe_shell_telemetry run_id=41 "
        "host=fyp-linux-target at 2026-12-08T10:00:01Z"
    )
    records = [{
        "group_id": 41,
        "label": "attack",
        "raw_event_text": text,
    }]

    counts, comparison = EXPORT.summarize_leaks(
        records,
        [window],
        {"fyp-linux-target"},
    )

    assert counts["attack"]["events_with_flags"] == 1
    assert set(counts["attack"]["flag_counts"]) == {
        "technique_or_scenario",
        "marker_word",
        "run_id",
        "hostname",
        "timestamp",
    }
    assert counts["benign"]["events"] == 0
    assert comparison.startswith("inconclusive")
    assert records[0]["raw_event_text"] == text


def test_leak_check_identifies_attack_only_markers():
    attack_window = make_window()
    benign_window = make_window(make_run(
        id=42,
        technique_id="BENIGN",
        technique_name="Benign administrative activity",
        attack_name=f"benign_admin_workload:{'a' * 32}",
        test_name="benign_admin_workload",
    ))
    counts, comparison = EXPORT.summarize_leaks(
        [
            {
                "group_id": attack_window.run_id,
                "label": "attack",
                "raw_event_text": "InfraSecure scenario=safe_shell_command",
            },
            {
                "group_id": benign_window.run_id,
                "label": "benign",
                "raw_event_text": "normal scheduled package check",
            },
        ],
        [attack_window, benign_window],
        {"fyp-linux-target"},
    )

    assert counts["attack"]["events_with_flags"] == 1
    assert counts["benign"]["events_with_flags"] == 0
    assert comparison == "markers appear only in attack event text"


def test_leak_check_detects_other_run_markers_and_syslog_timestamps():
    attack_window = make_window()
    other_window = make_window(make_run(
        id=42,
        technique_id="T1548.003",
        technique_name="Setuid and Setgid",
        attack_name="Privilege Escalation",
        test_name="test_privilege_escalation",
    ))
    counts, _ = EXPORT.summarize_leaks(
        [{
            "group_id": attack_window.run_id,
            "label": "attack",
            "raw_event_text": (
                "T1548.003 run 42 at Dec  8 10:01:00"
            ),
        }],
        [attack_window, other_window],
        {"fyp-linux-target"},
    )

    assert set(counts["attack"]["flag_counts"]) == {
        "technique_or_scenario",
        "run_id",
        "timestamp",
    }


def test_source_check_reports_missing_fields_and_missing_class_data():
    event = {
        "__CURSOR": "cursor",
        "__REALTIME_TIMESTAMP": "1796724000000000",
        "_HOSTNAME": "fyp-linux-target",
        "_SYSTEMD_UNIT": "ssh.service",
    }

    report = EXPORT.source_check(
        {"attack": [event], "benign": []},
        [],
    )

    assert report["same_collector_by_export_implementation"] is True
    assert report["same_log_format_by_export_implementation"] is True
    assert report["per_label"]["attack"]["missing_required_field_counts"] == {
        "MESSAGE": 1,
    }
    assert report["empirical_status"] == (
        "not_verifiable_without_events_from_both_labels"
    )


def test_source_check_reports_field_mismatch_when_both_labels_are_present():
    complete_event = {
        "__CURSOR": "cursor",
        "__REALTIME_TIMESTAMP": "1796724000000000",
        "_HOSTNAME": "fyp-linux-target",
        "MESSAGE": "event",
        "_SYSTEMD_UNIT": "ssh.service",
    }
    benign_event = dict(complete_event)
    benign_event.pop("MESSAGE")

    report = EXPORT.source_check(
        {"attack": [complete_event], "benign": [benign_event]},
        [],
    )

    assert report["empirical_status"] == "mismatch"
    assert report["mismatches"] == [
        "attack and benign events have different observed journald fields",
        "benign events are missing one or more required journald fields",
    ]
    assert report["fields_only_in_attack"] == ["MESSAGE"]
    assert report["fields_only_in_benign"] == []


def test_source_check_reports_optional_field_parity_mismatch():
    attack_event = {
        "__CURSOR": "attack-cursor",
        "__REALTIME_TIMESTAMP": "1796724000000000",
        "_HOSTNAME": "fyp-linux-target",
        "MESSAGE": "attack",
        "SYSLOG_IDENTIFIER": "audit",
        "_SYSTEMD_UNIT": "ssh.service",
    }
    benign_event = {
        "__CURSOR": "benign-cursor",
        "__REALTIME_TIMESTAMP": "1796724000000000",
        "_HOSTNAME": "fyp-linux-target",
        "MESSAGE": "benign",
        "_SYSTEMD_UNIT": "ssh.service",
    }

    report = EXPORT.source_check(
        {"attack": [attack_event], "benign": [benign_event]},
        [],
    )

    assert report["empirical_status"] == "mismatch"
    assert report["fields_only_in_attack"] == ["SYSLOG_IDENTIFIER"]
    assert report["fields_only_in_benign"] == []


def test_overlapping_windows_are_rejected_after_grace():
    first = make_window()
    second = make_window(make_run(
        id=42,
        started_at=first.completed_at + timedelta(seconds=8),
        completed_at=first.completed_at + timedelta(minutes=1),
    ))

    with pytest.raises(EXPORT.ExportError, match="overlap"):
        EXPORT.validate_non_overlapping_windows(
            [first, second],
            grace_seconds=5,
        )


def test_output_refuses_to_overwrite_and_does_not_create_directories(tmp_path):
    existing = tmp_path / "existing.jsonl"
    existing.write_text('{"keep":true}\n', encoding="utf-8")

    with pytest.raises(EXPORT.ExportError, match="Refusing to overwrite"):
        EXPORT.write_jsonl_exclusive(existing, [])

    missing_parent = tmp_path / "missing" / "output.jsonl"
    with pytest.raises(EXPORT.ExportError, match="does not exist"):
        EXPORT.write_jsonl_exclusive(missing_parent, [])

    assert existing.read_text(encoding="utf-8") == '{"keep":true}\n'


def test_pilot_mode_reports_both_labels_without_writing_an_export(
    monkeypatch,
    tmp_path,
    capsys,
):
    attack = make_run()
    benign = make_run(
        id=42,
        technique_id="BENIGN",
        technique_name="Benign administrative activity",
        attack_name=f"benign_admin_workload:{'a' * 32}",
        test_name="benign_admin_workload",
        started_at=datetime(
            2026, 12, 8, 10, 2, tzinfo=timezone.utc
        ),
        completed_at=datetime(
            2026, 12, 8, 10, 3, tzinfo=timezone.utc
        ),
    )
    system = make_system()
    target = SimpleNamespace(
        machine_name="target03",
        lab_directory=tmp_path,
        additional_targets=2,
    )
    system_model = EXPORT.System

    class RunQuery:
        def join(self, *args, **kwargs):
            return self

        def filter(self, *args, **kwargs):
            return self

        def order_by(self, *args, **kwargs):
            return self

        def all(self):
            return [(attack, system), (benign, system)]

    class FakeSession:
        def query(self, *args, **kwargs):
            return RunQuery()

    monkeypatch.setattr(
        EXPORT,
        "create_app",
        lambda _config=None: SimpleNamespace(app_context=nullcontext),
    )
    monkeypatch.setattr(
        EXPORT,
        "db",
        SimpleNamespace(session=FakeSession()),
    )
    monkeypatch.setattr(
        EXPORT,
        "System",
        SimpleNamespace(
            id=system_model.id,
            query=SimpleNamespace(all=lambda: [system]),
        ),
    )
    monkeypatch.setattr(
        EXPORT,
        "resolve_simulation_target",
        lambda registered_system: target,
    )
    monkeypatch.setattr(
        EXPORT,
        "_verify_machine_running",
        lambda *args, **kwargs: None,
    )

    def fake_fetch(executable, window, grace_seconds, timeout):
        message = (
            "InfraSecure scenario=safe_shell_telemetry run_id=41"
            if window.label == "attack"
            else "session opened for user vagrant"
        )
        return [{
            "__CURSOR": f"cursor-{window.run_id}",
            "__REALTIME_TIMESTAMP": str(int(
                (window.started_at + timedelta(seconds=30)).timestamp()
                * 1_000_000
            )),
            "_HOSTNAME": window.host,
            "MESSAGE": message,
            "_SYSTEMD_UNIT": (
                "ssh.service"
            ),
        }]

    monkeypatch.setattr(EXPORT, "_fetch_window_events", fake_fetch)
    monkeypatch.setattr(
        EXPORT,
        "write_jsonl_exclusive",
        lambda *args, **kwargs: pytest.fail(
            "Pilot mode must not write an export file"
        ),
    )
    monkeypatch.setenv("VAGRANT_EXECUTABLE", "fake-vagrant")

    assert EXPORT.main(["--pilot"]) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["mode"] == "pilot"
    assert report["export_file_written"] is False
    assert [
        window["event_count"]
        for window in report["events_per_window"]
    ] == [1, 1]
    assert report["source_field_parity"]["empirical_status"] == "matched"
    assert report["leak_check"]["comparison"] == (
        "markers appear only in attack event text"
    )
