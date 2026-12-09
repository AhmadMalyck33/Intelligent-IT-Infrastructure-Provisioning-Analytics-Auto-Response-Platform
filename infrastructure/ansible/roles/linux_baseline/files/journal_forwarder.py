#!/usr/bin/env python3
"""Forward native SSH and audit journal events to the local InfraSecure Splunk HEC."""

import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


JOURNALCTL = "/usr/bin/journalctl"
CURSOR_FILE = os.getenv(
    "INFRASECURE_CURSOR_FILE",
    "/var/lib/infrasecure-telemetry/journal.cursor",
)
AUDIT_EVENT_ID_PATTERN = re.compile(
    r"\bmsg=audit\((?P<timestamp>\d+(?:\.\d+)?):(?P<serial>\d+)\)"
)
AUDIT_TYPE_PATTERN = re.compile(r"\btype=(?P<type>[A-Z_]+)\b")
AUDIT_FIELD_PATTERN = re.compile(
    r'\b(?P<name>pid|ppid|comm|exe|key)=(?:"(?P<quoted>[^"]*)"|(?P<plain>\S+))'
)


def parse_audit_metadata(message):
    if not isinstance(message, str):
        return {}
    event_id = AUDIT_EVENT_ID_PATTERN.search(message)
    event_type = AUDIT_TYPE_PATTERN.search(message)
    fields = {
        match.group("name"): (
            match.group("quoted")
            if match.group("quoted") is not None
            else match.group("plain")
        )
        for match in AUDIT_FIELD_PATTERN.finditer(message)
    }
    metadata = {}
    if event_id:
        metadata["audit_event_id"] = event_id.group("serial")
        metadata["audit_timestamp"] = event_id.group("timestamp")
    if event_type:
        metadata["audit_type"] = event_type.group("type")
    process = {
        name: fields[name]
        for name in ("pid", "ppid", "comm", "exe")
        if name in fields
    }
    if process:
        metadata["audit_process"] = process
    if "key" in fields:
        metadata["audit_key"] = fields["key"]
    return metadata


def build_hec_payload(journal_entry, index):
    cursor = journal_entry.get("__CURSOR")
    timestamp = journal_entry.get("__REALTIME_TIMESTAMP")
    hostname = journal_entry.get("_HOSTNAME")
    message = journal_entry.get("MESSAGE")

    if not cursor or not timestamp or not hostname or message is None:
        raise ValueError("Journal entry is missing required fields")

    try:
        event_time = int(timestamp) / 1_000_000
    except (TypeError, ValueError) as error:
        raise ValueError("Journal timestamp is invalid") from error

    event_id = hashlib.sha256(cursor.encode("utf-8")).hexdigest()
    is_audit_event = str(journal_entry.get("SYSLOG_FACILITY", "")) == "22"
    event = {
        "event_id": event_id,
        "event_origin": (
            "native_auditd" if is_audit_event else "native_systemd_journal"
        ),
        "test_only": False,
        "systemd_unit": journal_entry.get(
            "_SYSTEMD_UNIT",
            "auditd" if is_audit_event else "ssh.service",
        ),
        "syslog_identifier": journal_entry.get("SYSLOG_IDENTIFIER"),
        "syslog_facility": journal_entry.get("SYSLOG_FACILITY"),
        "message": message,
        "priority": journal_entry.get("PRIORITY"),
        "pid": journal_entry.get("_PID"),
    }
    if is_audit_event:
        event.update(parse_audit_metadata(message))

    return {
        "time": event_time,
        "host": hostname,
        "source": (
            "systemd:journal:auditd"
            if is_audit_event
            else "systemd:journal:ssh"
        ),
        "sourcetype": "_json",
        "index": index,
        "event": event,
    }


def write_cursor(cursor):
    directory = os.path.dirname(CURSOR_FILE)
    os.makedirs(directory, mode=0o750, exist_ok=True)
    temporary_path = CURSOR_FILE + ".tmp"
    descriptor = os.open(
        temporary_path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as cursor_file:
            cursor_file.write(cursor)
            cursor_file.flush()
            os.fsync(cursor_file.fileno())
        os.replace(temporary_path, CURSOR_FILE)
    except BaseException:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass
        raise


def read_cursor():
    try:
        with open(CURSOR_FILE, encoding="utf-8") as cursor_file:
            return cursor_file.read().strip() or None
    except FileNotFoundError:
        return None


def load_settings():
    url = os.getenv("SPLUNK_HEC_URL", "")
    token = os.getenv("SPLUNK_HEC_TOKEN", "")
    index = os.getenv("SPLUNK_INDEX", "")
    ca_file = os.getenv("SPLUNK_HEC_CA_FILE", "")

    parsed_url = urlparse(url)
    if (
        parsed_url.scheme != "https"
        or parsed_url.hostname != "192.168.56.1"
        or parsed_url.port != 8088
        or parsed_url.path != "/services/collector/event"
        or parsed_url.username
        or parsed_url.password
    ):
        raise ValueError("HEC URL must target the isolated lab collector")
    if not token or "\n" in token or "\r" in token:
        raise ValueError("A valid HEC token is required")
    if index != "fyp_security":
        raise ValueError("The telemetry index must be fyp_security")
    if not ca_file or not os.path.isfile(ca_file):
        raise ValueError("A readable HEC CA bundle is required")

    return url, token, index, ca_file


def send_payload(url, token, ca_file, payload):
    context = ssl.create_default_context(cafile=ca_file)
    request = Request(
        url,
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers={
            "Authorization": "Splunk " + token,
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urlopen(request, context=context, timeout=10) as response:
        acknowledgement = json.loads(response.read().decode("utf-8"))
    if not isinstance(acknowledgement, dict) or acknowledgement.get("code") != 0:
        raise RuntimeError("Splunk HEC did not acknowledge the event")


def journalctl_command(cursor):
    command = [
        JOURNALCTL,
        "--follow",
        "--output=json",
        "--no-pager",
        "_SYSTEMD_UNIT=ssh.service",
        "+",
        "SYSLOG_FACILITY=22",
    ]
    if cursor:
        command.extend(["--after-cursor", cursor])
    else:
        command.extend(["--lines=0"])
    return command


def run():
    url, token, index, ca_file = load_settings()
    cursor = read_cursor()
    process = subprocess.Popen(
        journalctl_command(cursor),
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    if process.stdout is None:
        raise RuntimeError("journalctl did not provide an output stream")

    try:
        for line in process.stdout:
            try:
                journal_entry = json.loads(line)
                payload = build_hec_payload(journal_entry, index)
                event_cursor = journal_entry["__CURSOR"]
            except (json.JSONDecodeError, KeyError, ValueError) as error:
                print(
                    "Skipping invalid native journal entry: "
                    + type(error).__name__,
                    file=sys.stderr,
                    flush=True,
                )
                continue

            delay = 1
            while True:
                try:
                    send_payload(url, token, ca_file, payload)
                    write_cursor(event_cursor)
                    break
                except HTTPError as error:
                    if error.code < 500:
                        raise RuntimeError(
                            "Splunk HEC rejected the event"
                        ) from error
                    print(
                        "HEC delivery failed; retrying: "
                        + type(error).__name__,
                        file=sys.stderr,
                        flush=True,
                    )
                    time.sleep(delay)
                    delay = min(delay * 2, 60)
                except (URLError, TimeoutError, OSError) as error:
                    print(
                        "HEC delivery failed; retrying: "
                        + type(error).__name__,
                        file=sys.stderr,
                        flush=True,
                    )
                    time.sleep(delay)
                    delay = min(delay * 2, 60)
    finally:
        process.terminate()
        process.wait(timeout=10)

    raise RuntimeError("journalctl stopped unexpectedly")


if __name__ == "__main__":
    run()
