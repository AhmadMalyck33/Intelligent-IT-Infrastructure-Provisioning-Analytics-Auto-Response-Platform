
import hashlib
import json
from datetime import datetime

from flask import current_app
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert

from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import AttackRun, LogSample
from app.services.splunk_service import SplunkService


class SplunkIngestionService:
    """
    Retrieves Splunk search results and stores normalized
    security events in PostgreSQL.

    PostgreSQL handles duplicate prevention atomically
    through the unique Splunk event index.
    """

    @staticmethod
    def _get_event_id(
        event,
        raw_log,
        source,
        timestamp,
        event_payload=None,
    ):
        """
        Generate a stable identifier for a Splunk event.

        Prefer InfraSecure's event identifier, then Splunk's bucket and event
        identifiers. Use a content-based fallback when neither is available.
        """

        infrasecure_id = (
            event_payload.get("_infrasecure_event_id")
            if isinstance(event_payload, dict)
            else None
        )
        if isinstance(infrasecure_id, str) and infrasecure_id.strip():
            return infrasecure_id.strip()

        bucket = event.get("_bkt")
        event_cd = event.get("_cd")

        if bucket and event_cd:
            identity = f"{bucket}|{event_cd}"
        else:
            identity = json.dumps(
                {
                    "index": event.get("index"),
                    "sourcetype": event.get("sourcetype"),
                    "source": source,
                    "host": event.get("host"),
                    "timestamp": timestamp,
                    "raw_log": raw_log
                },
                sort_keys=True
            )

        return hashlib.sha256(
            identity.encode("utf-8")
        ).hexdigest()

    @staticmethod
    def _parse_timestamp(value):
        """Convert a Splunk ISO 8601 timestamp into a timezone-aware datetime."""

        if not value:
            return None

        if not isinstance(value, str):
            raise ValueError(
                "Splunk event timestamp must be a string."
            )

        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError as error:
            raise ValueError(
                "Splunk returned an invalid event timestamp."
            ) from error

        if parsed.tzinfo is None:
            raise ValueError(
                "Splunk event timestamp must include a timezone."
            )

        return parsed

    @classmethod
    def ingest_search_results(
        cls,
        sid,
        attack_run_id,
        count=100
    ):
        """
        Import completed Splunk search results into PostgreSQL.

        Test-only events are skipped.
        Duplicate events are rejected by PostgreSQL.
        """

        if not isinstance(sid, str) or not sid.strip():
            raise ValueError(
                "A valid Splunk search ID is required."
            )

        if (
            isinstance(attack_run_id, bool)
            or not isinstance(attack_run_id, int)
            or attack_run_id <= 0
        ):
            raise ValueError(
                "A valid attack_run_id is required."
            )

        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or not 1 <= count <= 1000
        ):
            raise ValueError(
                "Result count must be between 1 and 1000."
            )

        attack_run = db.session.get(
            AttackRun,
            attack_run_id
        )

        if attack_run is None:
            raise LookupError("Attack run not found.")

        # Do not import results while Splunk is processing.
        job_status = SplunkService.get_search_job(sid)

        if not job_status.get("is_done"):
            raise RuntimeError(
                "Splunk search job has not completed yet."
            )

        events = SplunkService.get_search_results(
            sid,
            count=count
        )

        rows_to_insert = []
        skipped_test_events = 0
        skipped_duplicates = 0
        skipped_unrelated_events = 0
        expected_index = current_app.config.get(
            "SPLUNK_INDEX",
            "fyp_security",
        )
        existing_raw_logs = {
            row[0]
            for row in db.session.query(LogSample.raw_log)
            .filter_by(attack_run_id=attack_run_id)
            .all()
        }

        for event in events:

            raw_log = event.get("_raw")

            if not isinstance(raw_log, str) or not raw_log.strip():
                continue

            # Decode original event JSON when possible.
            try:
                event_payload = json.loads(raw_log)
            except (json.JSONDecodeError, TypeError):
                event_payload = {}

            if not isinstance(event_payload, dict):
                event_payload = {
                    "event": event_payload
                }

            # Never import connectivity-test events as real activity.
            if event_payload.get("test_only") is True:
                skipped_test_events += 1
                continue

            if event.get("index") != expected_index:
                skipped_unrelated_events += 1
                continue

            event_attack_run_id = event_payload.get("attack_run_id")
            if (
                event_attack_run_id is not None
                and str(event_attack_run_id) != str(attack_run_id)
            ):
                skipped_unrelated_events += 1
                continue

            journal_event = event_payload.get("journal_event")
            if isinstance(journal_event, dict):
                journal_raw_log = json.dumps(
                    journal_event,
                    sort_keys=True,
                )
                if journal_raw_log in existing_raw_logs:
                    skipped_duplicates += 1
                    continue

            source = (
                event.get("source")
                or event.get("sourcetype")
                or "splunk"
            )

            source = str(source)[:100]

            timestamp_value = event.get("_time")

            event_timestamp = cls._parse_timestamp(
                timestamp_value
            )

            event_id = cls._get_event_id(
                event,
                raw_log,
                source,
                timestamp_value,
                event_payload,
            )

            # Preserve original event fields and Splunk metadata.
            parsed_data = dict(event_payload)

            parsed_data["_splunk_event_id"] = event_id
            parsed_data["_splunk_fields"] = event

            event_type = event_payload.get(
                "event_type",
                event.get("event_type")
            )

            log_level = event_payload.get(
                "log_level",
                event.get("log_level")
            )

            log_record = {
                "attack_run_id": attack_run_id,
                "source": source,
                "event_type": (
                    str(event_type)[:100]
                    if event_type is not None
                    else None
                ),
                "log_level": (
                    str(log_level)[:30]
                    if log_level is not None
                    else None
                ),
                "raw_log": raw_log,
                "parsed_data": parsed_data
            }

            if event_timestamp is not None:
                log_record["timestamp"] = event_timestamp

            rows_to_insert.append(log_record)

        inserted_ids = []

        try:
            if rows_to_insert:

                statement = insert(LogSample).values(
                    rows_to_insert
                )

                statement = statement.on_conflict_do_nothing(
                    index_elements=[
                        LogSample.attack_run_id,
                        text(
                            "(parsed_data ->> '_splunk_event_id')"
                        )
                    ],
                    index_where=text(
                        "parsed_data ->> '_splunk_event_id' IS NOT NULL"
                    )
                ).returning(LogSample.id)

                result = db.session.execute(statement)

                inserted_ids = result.scalars().all()

            db.session.commit()

        except SQLAlchemyError as error:
            db.session.rollback()

            raise RuntimeError(
                "Unable to save Splunk events to PostgreSQL."
            ) from error

        imported_count = len(inserted_ids)

        skipped_duplicates = (
            skipped_duplicates
            + len(rows_to_insert)
            - imported_count
        )

        return {
            "attack_run_id": attack_run_id,
            "search_id": sid,
            "total_events_received": len(events),
            "imported": imported_count,
            "skipped_duplicates": skipped_duplicates,
            "skipped_test_events": skipped_test_events,
            "skipped_unrelated_events": skipped_unrelated_events,
            "log_sample_ids": inserted_ids
        }
