
import json

import pytest
from sqlalchemy import text
from sqlalchemy.dialects import postgresql

from app.extensions import db
from app.models import LogSample
from app.services.splunk_service import SplunkService
from app.services.splunk_ingestion_service import (
    SplunkIngestionService
)


def create_test_attack_run(client):
    """Create an isolated system and attack run through the test API."""

    system_response = client.post(
        "/api/systems/",
        json={
            "name": "Splunk-Ingestion-Test-System",
            "hostname": "splunk-test-01",
            "os_type": "Ubuntu Linux",
            "environment": "testing",
            "status": "active"
        }
    )

    assert system_response.status_code == 201

    system_id = system_response.get_json()["system"]["id"]

    attack_response = client.post(
        "/api/attack-runs/",
        json={
            "system_id": system_id,
            "technique_id": "T1059",
            "technique_name": "Command and Scripting Interpreter",
            "attack_name": "Splunk Ingestion Automated Test",
            "execution_status": "pending",
            "description": "Automated test only. No attack executed."
        }
    )

    assert attack_response.status_code == 201

    return attack_response.get_json()["attack_run"]["id"]


def create_splunk_event(
    event_id="event-001",
    test_only=False,
    timestamp="2026-11-11T06:30:00+00:00",
    event_payload=None,
):
    """Create a synthetic Splunk event for testing."""

    payload = {
        "event_type": "Authentication Event",
        "log_level": "WARNING",
        "message": "Synthetic authentication event",
    }

    if test_only:
        payload["test_only"] = True

    if event_payload:
        payload.update(event_payload)

    return {
        "_raw": json.dumps(payload),
        "_time": timestamp,
        "source": "Ubuntu-auth.log",
        "sourcetype": "linux_secure",
        "host": "fyp-linux-target",
        "index": "fyp_security",
        "_bkt": "test-bucket",
        "_cd": event_id
    }


def mock_completed_search(monkeypatch, events):
    """Mock Splunk job status and search-result retrieval."""

    monkeypatch.setattr(
        SplunkService,
        "get_search_job",
        lambda sid: {
            "sid": sid,
            "is_done": True,
            "result_count": len(events)
        }
    )

    monkeypatch.setattr(
        SplunkService,
        "get_search_results",
        lambda sid, count=100: events
    )


class FakeScalars:
    def __init__(self, values):
        self.values = values

    def all(self):
        return self.values


class FakeResult:
    def __init__(self, values):
        self.values = values

    def scalars(self):
        return FakeScalars(self.values)



def mock_database_insert(monkeypatch, returned_ids):
    """Mock insertion through Flask-SQLAlchemy's scoped session."""

    captured = {}

    def fake_execute(statement, *args, **kwargs):
        captured["statement"] = statement
        captured["args"] = args
        captured["kwargs"] = kwargs

        return FakeResult(returned_ids)

    # Patch the scoped session proxy itself, not a session instance.
    # The service may resolve a different session inside app context.
    monkeypatch.setattr(
        db.session,
        "execute",
        fake_execute
    )

    return captured



def test_successful_splunk_event_ingestion(
    client,
    app,
    monkeypatch
):
    attack_run_id = create_test_attack_run(client)

    events = [
        create_splunk_event()
    ]

    mock_completed_search(monkeypatch, events)

    captured = mock_database_insert(
        monkeypatch,
        [101]
    )

    with app.app_context():
        result = SplunkIngestionService.ingest_search_results(
            sid="test-search-001",
            attack_run_id=attack_run_id
        )

    assert result["total_events_received"] == 1
    assert result["imported"] == 1
    assert result["skipped_duplicates"] == 0
    assert result["skipped_test_events"] == 0
    assert result["log_sample_ids"] == [101]

    statement = captured["statement"]

    generated_sql = str(
        statement.compile(
            dialect=postgresql.dialect()
        )
    )

    assert "ON CONFLICT" in generated_sql
    assert "DO NOTHING" in generated_sql
    assert "RETURNING log_samples.id" in generated_sql


def test_duplicate_splunk_event_is_skipped(
    client,
    app,
    monkeypatch
):
    attack_run_id = create_test_attack_run(client)

    events = [
        create_splunk_event()
    ]

    mock_completed_search(monkeypatch, events)

    mock_database_insert(
        monkeypatch,
        []
    )

    with app.app_context():
        result = SplunkIngestionService.ingest_search_results(
            sid="test-search-002",
            attack_run_id=attack_run_id
        )

    assert result["imported"] == 0
    assert result["skipped_duplicates"] == 1
    assert result["log_sample_ids"] == []


def test_test_only_splunk_event_is_excluded(
    client,
    app,
    monkeypatch
):
    attack_run_id = create_test_attack_run(client)

    events = [
        create_splunk_event(test_only=True)
    ]

    mock_completed_search(monkeypatch, events)

    captured = {}

    def unexpected_execute(*args, **kwargs):
        captured["called"] = True
        raise AssertionError(
            "Database insertion should not run for test-only events."
        )

    monkeypatch.setattr(
        db.session(),
        "execute",
        unexpected_execute
    )

    with app.app_context():
        result = SplunkIngestionService.ingest_search_results(
            sid="test-search-003",
            attack_run_id=attack_run_id
        )

    assert result["imported"] == 0
    assert result["skipped_test_events"] == 1
    assert result["skipped_duplicates"] == 0
    assert "called" not in captured


def test_invalid_splunk_timestamp_is_rejected(
    client,
    app,
    monkeypatch
):
    attack_run_id = create_test_attack_run(client)

    events = [
        create_splunk_event(
            timestamp="not-a-valid-timestamp"
        )
    ]

    mock_completed_search(monkeypatch, events)

    with app.app_context():
        with pytest.raises(
            ValueError,
            match="invalid event timestamp"
        ):
            SplunkIngestionService.ingest_search_results(
                sid="test-search-004",
                attack_run_id=attack_run_id
            )


def test_incomplete_splunk_search_is_rejected(
    client,
    app,
    monkeypatch
):
    attack_run_id = create_test_attack_run(client)

    monkeypatch.setattr(
        SplunkService,
        "get_search_job",
        lambda sid: {
            "sid": sid,
            "is_done": False
        }
    )

    def unexpected_results(sid, count=100):
        raise AssertionError(
            "Search results should not be retrieved before completion."
        )

    monkeypatch.setattr(
        SplunkService,
        "get_search_results",
        unexpected_results
    )

    with app.app_context():
        with pytest.raises(
            RuntimeError,
            match="has not completed"
        ):
            SplunkIngestionService.ingest_search_results(
                sid="test-search-005",
                attack_run_id=attack_run_id
            )


def test_nonexistent_attack_run_is_rejected(
    app,
    monkeypatch
):
    monkeypatch.setattr(
        SplunkService,
        "get_search_job",
        lambda sid: {
            "sid": sid,
            "is_done": True
        }
    )

    with app.app_context():
        with pytest.raises(
            LookupError,
            match="Attack run not found"
        ):
            SplunkIngestionService.ingest_search_results(
                sid="test-search-006",
                attack_run_id=999999
            )


def test_existing_target_journal_log_is_not_imported_twice(
    app,
    client,
    monkeypatch,
):
    attack_run_id = create_test_attack_run(client)
    journal_event = {
        "MESSAGE": "InfraSecure controlled lab event",
        "SYSLOG_IDENTIFIER": "infrasecure-test",
        "__REALTIME_TIMESTAMP": "1796250000000000",
        "_HOSTNAME": "fyp-linux-target",
    }
    db.session.add(LogSample(
        attack_run_id=attack_run_id,
        source="journald:fyp-linux-target",
        event_type="controlled_simulation",
        raw_log=json.dumps(journal_event, sort_keys=True),
        parsed_data={
            "event_origin": "controlled_lab_simulation",
            "journal_event": journal_event,
        },
    ))
    db.session.commit()

    mock_completed_search(monkeypatch, [
        create_splunk_event(
            event_payload={
                "attack_run_id": attack_run_id,
                "journal_event": journal_event,
                "_infrasecure_event_id": "a" * 64,
            },
        )
    ])

    result = SplunkIngestionService.ingest_search_results(
        sid="test-search-local-duplicate",
        attack_run_id=attack_run_id,
    )

    assert result["total_events_received"] == 1
    assert result["imported"] == 0
    assert result["skipped_duplicates"] == 1
    assert result["skipped_unrelated_events"] == 0
    assert LogSample.query.filter_by(
        attack_run_id=attack_run_id
    ).count() == 1


def test_splunk_ingestion_route_processes_completed_search(
    client,
    monkeypatch,
):
    attack_run_id = create_test_attack_run(client)
    calls = []

    def fake_ingest(sid, attack_run_id, count):
        calls.append((sid, attack_run_id, count))
        return {
            "attack_run_id": attack_run_id,
            "search_id": sid,
            "total_events_received": 1,
            "imported": 1,
            "skipped_duplicates": 0,
            "skipped_test_events": 0,
            "skipped_unrelated_events": 0,
            "log_sample_ids": [123],
        }

    monkeypatch.setattr(
        SplunkIngestionService,
        "ingest_search_results",
        fake_ingest,
    )

    response = client.post(
        "/api/splunk/search/jobs/test-sid/ingest",
        json={"attack_run_id": attack_run_id, "count": 25},
    )

    assert response.status_code == 200
    assert response.get_json()["ingestion"]["imported"] == 1
    assert calls == [("test-sid", attack_run_id, 25)]
