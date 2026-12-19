import hashlib
import json
import re
import uuid
from datetime import datetime, timezone

from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import AttackRun, LogSample
from app.services.simulation_target_service import (
    UnsupportedSimulationTarget,
    resolve_simulation_target,
)


class BenignWorkloadError(ValueError):
    """Raised when a benign workload batch is invalid or cannot be stored."""


class BenignWorkloadService:
    LEGACY_TARGET_IP = "192.168.56.30"
    MANAGED_TARGET_MACHINE = "target05"
    MANAGED_TARGET_IP = "192.168.56.34"
    MIN_SESSIONS = 3
    MAX_SESSIONS = 50
    MAX_EVENTS = 10_000
    MAX_RAW_EVENT_BYTES = 64_000
    PRIORITY_NAMES = {
        "0": "EMERGENCY",
        "1": "ALERT",
        "2": "CRITICAL",
        "3": "ERROR",
        "4": "WARNING",
        "5": "NOTICE",
        "6": "INFO",
        "7": "DEBUG",
    }

    @classmethod
    def resolve_target(cls, system):
        if system is None:
            raise BenignWorkloadError(
                "A registered lab system is required."
            )
        try:
            target = resolve_simulation_target(system)
        except UnsupportedSimulationTarget as error:
            raise BenignWorkloadError(
                "Benign workload collection supports only the registered "
                f"legacy lab target at {cls.LEGACY_TARGET_IP} or verified "
                f"managed target05 at {cls.MANAGED_TARGET_IP}."
            ) from error

        if target.managed and (
            target.machine_name != cls.MANAGED_TARGET_MACHINE
            or target.ip_address != cls.MANAGED_TARGET_IP
        ):
            raise BenignWorkloadError(
                "Benign workload collection supports managed target05 at "
                "192.168.56.34 only."
            )
        return target

    @classmethod
    def store_workload(cls, system, workload_id, sessions):
        cls.resolve_target(system)

        try:
            normalized_workload_id = uuid.UUID(str(workload_id)).hex
        except (ValueError, AttributeError) as error:
            raise BenignWorkloadError("workload_id must be a UUID.") from error

        if not isinstance(sessions, list) or not (
            cls.MIN_SESSIONS <= len(sessions) <= cls.MAX_SESSIONS
        ):
            raise BenignWorkloadError(
                f"A workload must contain between {cls.MIN_SESSIONS} "
                f"and {cls.MAX_SESSIONS} sessions."
            )

        attack_name = f"benign_admin_workload:{normalized_workload_id}"
        if AttackRun.query.filter_by(
            system_id=system.id,
            attack_name=attack_name,
        ).first():
            raise BenignWorkloadError(
                "This workload_id has already been stored; existing samples "
                "were left unchanged."
            )

        normalized_sessions = []
        seen_session_ids = set()
        seen_cursors = set()
        event_count = 0

        for session_number, session in enumerate(sessions, start=1):
            if not isinstance(session, dict):
                raise BenignWorkloadError("Each session must be an object.")

            try:
                session_id = uuid.UUID(
                    str(session.get("session_id"))
                ).hex
            except (ValueError, AttributeError) as error:
                raise BenignWorkloadError(
                    "Each session_id must be a UUID."
                ) from error

            if session_id in seen_session_ids:
                raise BenignWorkloadError("Session IDs must be unique.")
            seen_session_ids.add(session_id)

            started_at = cls._parse_aware_datetime(
                session.get("started_at"),
                "started_at",
            )
            completed_at = cls._parse_aware_datetime(
                session.get("completed_at"),
                "completed_at",
            )
            if completed_at < started_at:
                raise BenignWorkloadError(
                    "A session end timestamp cannot precede its start."
                )

            events = session.get("events")
            if not isinstance(events, list) or not events:
                raise BenignWorkloadError(
                    "Each session must contain native journal events."
                )

            normalized_events = []
            for event in events:
                normalized_event = cls._validate_event(event)
                cursor = normalized_event["__CURSOR"]
                if cursor in seen_cursors:
                    continue
                seen_cursors.add(cursor)
                normalized_events.append(normalized_event)
                event_count += 1
                if event_count > cls.MAX_EVENTS:
                    raise BenignWorkloadError(
                        f"A workload cannot exceed {cls.MAX_EVENTS} events."
                    )

            if not normalized_events:
                raise BenignWorkloadError(
                    "Each session must contribute at least one unique event."
                )

            normalized_sessions.append({
                "session_id": session_id,
                "session_number": session_number,
                "started_at": started_at,
                "completed_at": completed_at,
                "events": normalized_events,
            })

        run_started_at = min(
            session["started_at"] for session in normalized_sessions
        )
        run_completed_at = max(
            session["completed_at"] for session in normalized_sessions
        )
        attack_run = AttackRun(
            system_id=system.id,
            technique_id="BENIGN",
            technique_name="Benign administrative activity",
            attack_name=attack_name,
            test_name="benign_admin_workload",
            execution_status="completed",
            started_at=run_started_at,
            completed_at=run_completed_at,
            description=(
                "Benign Linux administration workload collected for labeled "
                "training samples; not a MITRE ATT&CK execution."
            ),
        )

        log_samples = []
        try:
            db.session.add(attack_run)
            db.session.flush()

            for session in normalized_sessions:
                for event in session["events"]:
                    hostname = event["_HOSTNAME"]
                    is_audit_event = (
                        str(event.get("SYSLOG_FACILITY", "")) == "22"
                    )
                    event_timestamp = cls._event_timestamp(event)
                    parsed_data = {
                        "label": "benign",
                        "sample_type": "benign_admin_workload",
                        "workload_id": normalized_workload_id,
                        "session_id": session["session_id"],
                        "session_number": session["session_number"],
                        "event_timestamp": event_timestamp.isoformat(),
                        "event_origin": (
                            "native_auditd"
                            if is_audit_event
                            else "native_systemd_journal"
                        ),
                        "test_only": False,
                        "journal_event": event,
                        "_splunk_event_id": hashlib.sha256(
                            event["__CURSOR"].encode("utf-8")
                        ).hexdigest(),
                    }
                    log_samples.append(LogSample(
                        attack_run_id=attack_run.id,
                        source=f"journald:{hostname}"[:100],
                        event_type="benign_admin_activity",
                        log_level=cls.PRIORITY_NAMES.get(
                            str(event.get("PRIORITY")),
                            "INFO",
                        ),
                        raw_log=json.dumps(event, sort_keys=True),
                        parsed_data=parsed_data,
                        timestamp=event_timestamp,
                    ))

            db.session.add_all(log_samples)
            db.session.commit()
        except SQLAlchemyError as error:
            db.session.rollback()
            raise BenignWorkloadError(
                "Unable to store benign workload samples."
            ) from error

        return {
            "attack_run": attack_run,
            "log_samples": log_samples,
            "sessions": len(normalized_sessions),
            "events": len(log_samples),
            "duplicates_skipped": sum(
                len(session.get("events", []))
                for session in sessions
            ) - len(log_samples),
        }

    @staticmethod
    def _parse_aware_datetime(value, field_name):
        if isinstance(value, datetime):
            parsed = value
        elif isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(
                    value.replace("Z", "+00:00")
                )
            except ValueError as error:
                raise BenignWorkloadError(
                    f"{field_name} must be a valid ISO 8601 timestamp."
                ) from error
        else:
            raise BenignWorkloadError(
                f"{field_name} must be a timezone-aware timestamp."
            )

        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise BenignWorkloadError(
                f"{field_name} must include a timezone."
            )
        return parsed.astimezone(timezone.utc)

    @classmethod
    def _validate_event(cls, event):
        if not isinstance(event, dict):
            raise BenignWorkloadError("Journal events must be JSON objects.")

        cursor = event.get("__CURSOR")
        hostname = event.get("_HOSTNAME")
        message = event.get("MESSAGE")
        if (
            not isinstance(cursor, str)
            or not cursor
            or len(cursor) > 2048
            or not isinstance(hostname, str)
            or re.fullmatch(r"[A-Za-z0-9._-]{1,253}", hostname) is None
            or not isinstance(message, str)
            or not message
        ):
            raise BenignWorkloadError(
                "A journal event is missing valid cursor, host, or message fields."
            )

        if not cls.is_benign_event(event):
            raise BenignWorkloadError(
                "Only vagrant SSH logins and matching interactive-user "
                "auditd execve events can be labeled benign."
            )

        if len(json.dumps(event, separators=(",", ":")).encode("utf-8")) > (
            cls.MAX_RAW_EVENT_BYTES
        ):
            raise BenignWorkloadError("A journal event exceeds the size limit.")
        cls._event_timestamp(event)
        return event

    @staticmethod
    def is_benign_event(event):
        if not isinstance(event, dict):
            return False
        message = event.get("MESSAGE")
        if not isinstance(message, str):
            return False

        is_audit_event = (
            str(event.get("SYSLOG_FACILITY", "")) == "22"
            and re.search(
                r'\bkey="?infrasecure_execve"?\b',
                message,
            ) is not None
            and re.search(r"\bauid=1000\b", message) is not None
        )
        is_vagrant_ssh_event = (
            event.get("_SYSTEMD_UNIT") in {"ssh.service", "sshd.service"}
            and (
                "Accepted publickey for vagrant " in message
                or "session opened for user vagrant" in message
            )
        )
        return is_audit_event or is_vagrant_ssh_event

    @staticmethod
    def _event_timestamp(event):
        value = event.get("__REALTIME_TIMESTAMP")
        if isinstance(value, bool):
            raise BenignWorkloadError("Journal event timestamp is invalid.")
        if isinstance(value, str):
            if not value.isdecimal():
                raise BenignWorkloadError("Journal event timestamp is invalid.")
            microseconds = int(value)
        elif isinstance(value, int) and value >= 0:
            microseconds = value
        else:
            raise BenignWorkloadError("Journal event timestamp is invalid.")

        try:
            return datetime.fromtimestamp(
                microseconds // 1_000_000,
                tz=timezone.utc,
            ).replace(microsecond=microseconds % 1_000_000)
        except (OverflowError, OSError, ValueError) as error:
            raise BenignWorkloadError(
                "Journal event timestamp is out of range."
            ) from error
