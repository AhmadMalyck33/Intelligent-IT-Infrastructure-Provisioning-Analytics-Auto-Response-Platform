#!/usr/bin/env python3
"""Collect labeled benign Linux admin activity from allowlisted lab VMs."""

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import inspect


ROOT = Path(__file__).resolve().parents[2]
BACKEND_PATH = ROOT / "backend"
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))

from app import create_app
from app.extensions import db
from app.models import System
from app.services.benign_workload_service import (
    BenignWorkloadError,
    BenignWorkloadService,
)
from app.services.vm_control import VMControlError, VirtualBoxControl


LEGACY_TARGET_IP = "192.168.56.30"
MINIMUM_EVENTS = 200
MINIMUM_SESSIONS = 3


class WorkloadError(RuntimeError):
    """Raised when the bounded lab workload cannot safely continue."""


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Run bounded, benign admin activity on the registered Ubuntu "
            "lab target and store matching native events as benign samples."
        )
    )
    parser.add_argument(
        "--system-id",
        type=int,
        required=True,
        help=(
            f"Registered system ID for {LEGACY_TARGET_IP} or verified "
            "managed target05 at 192.168.56.34."
        ),
    )
    parser.add_argument(
        "--duration-seconds",
        type=int,
        default=1800,
        help="Total active workload time distributed across sessions (default: 1800).",
    )
    parser.add_argument(
        "--sessions",
        type=int,
        default=5,
        help="Number of separate Vagrant SSH sessions; minimum 3 (default: 5).",
    )
    parser.add_argument(
        "--minimum-events",
        type=int,
        default=MINIMUM_EVENTS,
        help="Event target reported after storage (default: 200).",
    )
    parser.add_argument(
        "--interval-seconds",
        type=int,
        default=15,
        help="Pause between normal admin activity cycles (default: 15).",
    )
    parser.add_argument(
        "--vagrant-dir",
        type=Path,
        default=None,
        help=(
            "Vagrant project directory override; by default the registered "
            "target's lab directory is used."
        ),
    )
    parser.add_argument(
        "--vagrant-executable",
        default=None,
        help="Vagrant executable path; otherwise resolved from PATH.",
    )
    return parser


def build_session_command(workload_id, session_id, duration, interval, apt_update):
    workload_id = uuid.UUID(str(workload_id)).hex
    session_id = uuid.UUID(str(session_id)).hex
    if not isinstance(duration, int) or duration < 1:
        raise ValueError("Session duration must be a positive integer.")
    if not isinstance(interval, int) or interval < 1:
        raise ValueError("Activity interval must be a positive integer.")

    work_dir_template = (
        f"infrasecure-benign-{workload_id}-session-{session_id}."
        "XXXXXXXXXX"
    )
    lines = [
        "set -euo pipefail",
        f'work_dir=$(mktemp -d -- "$HOME/{work_dir_template}")',
        "cleanup() {",
        "  result=$?",
        "  trap - EXIT HUP INT TERM",
        "  cleanup_status=0",
        '  rm -f -- "$work_dir/admin-notes.txt" || cleanup_status=$?',
        '  rmdir -- "$work_dir" || cleanup_status=$?',
        '  if [ "$result" -eq 0 ]; then result="$cleanup_status"; fi',
        '  exit "$result"',
        "}",
        "trap cleanup EXIT HUP INT TERM",
    ]

    if apt_update:
        lines.extend([
            "apt_hooks=$(sudo -n grep -RhoE "
            "'^[[:space:]]*[^#].*(Pre-Invoke|Post-Invoke)' "
            "/etc/apt/apt.conf /etc/apt/apt.conf.d "
            "2>/dev/null || true)",
            "apt_uris=$(sudo -n grep -RhoE "
            "'https?://[^/[:space:]]+' "
            "/etc/apt/sources.list /etc/apt/sources.list.d "
            "2>/dev/null || true)",
            "apt_hosts=$(printf '%s\\n' \"$apt_uris\" "
            "| sed -nE "
            "'s#^https?://([^/:]+)(:[0-9]+)?(/.*)?$#\\1#p' "
            "| sort -u)",
            'if [ -n "$apt_hooks" ]; then',
            '  printf "%s\\n" "APT_UPDATE_SKIPPED=custom-hooks-configured"',
            'elif [ -z "$apt_hosts" ]; then',
            '  printf "%s\\n" "APT_UPDATE_SKIPPED=no-http-mirror"',
            "else",
            '  outside_lab=$(printf "%s\\n" "$apt_hosts" '
            "| grep -Ev '^192\\.168\\.56\\.1$' || true)",
            '  if [ -n "$outside_lab" ]; then',
            '    printf "%s\\n" "APT_UPDATE_SKIPPED=non-allowlisted-mirror"',
            "  else",
            "    sudo -n apt "
            "-o Acquire::http::Proxy=DIRECT "
            "-o Acquire::https::Proxy=DIRECT update >/dev/null",
            "  fi",
            "fi",
        ])

    lines.extend([
        f"deadline=$(( $(date +%s) + {duration} ))",
        "cycle=0",
        'while [ "$(date +%s)" -lt "$deadline" ] || [ "$cycle" -eq 0 ]; do',
        '  ls -la -- "$work_dir" >/dev/null',
        "  ps -eo pid,comm --sort=pid | sed -n '1,10p' >/dev/null",
        "  getent passwd >/dev/null",
        "  for cron_dir in /etc/cron.d /etc/cron.daily "
        "/etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do",
        '    if [ -d "$cron_dir" ]; then',
        '      find "$cron_dir" -maxdepth 1 -type f -print',
        "    fi",
        "  done | sed -n '1,25p' >/dev/null",
        '  printf "Routine admin note %s\\n" '
        '"$(date -u +%Y-%m-%dT%H:%M:%SZ)" '
        '>> "$work_dir/admin-notes.txt"',
        '  sed -n \'1,20p\' "$work_dir/admin-notes.txt" >/dev/null',
        "  cycle=$((cycle + 1))",
        f"  sleep {interval}",
        "done",
    ])
    return "\n".join(lines)


def run_vagrant(executable, target, environment, remote_command, timeout):
    result = subprocess.run(
        [
            str(executable),
            "ssh",
            target.machine_name,
            "-c",
            remote_command,
        ],
        cwd=str(target.lab_directory),
        env=environment,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    return result.stdout


def parse_journal_cursor(output):
    for line in output.splitlines():
        match = re.search(r"\bcursor:\s*(\S+)", line)
        if match:
            return match.group(1)
    raise WorkloadError("The target journal did not return a cursor.")


def parse_journal_events(output):
    events = []
    malformed = 0
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if isinstance(event, dict) and BenignWorkloadService.is_benign_event(
            event
        ):
            events.append(event)
    return events, malformed


def build_vagrant_environment(target, base_environment=None):
    environment = dict(
        os.environ if base_environment is None else base_environment
    )
    if target.managed:
        if target.additional_targets is None:
            raise WorkloadError(
                "The registered managed target has no valid Vagrant slot."
            )
        environment["INFRASURE_ADDITIONAL_TARGETS"] = str(
            target.additional_targets
        )
    return environment


def verify_registered_vm(target):
    if not target.managed:
        return
    try:
        output = VirtualBoxControl.run_vbox((
            "showvminfo",
            target.virtualbox_name,
            "--machinereadable",
        )).stdout
    except VMControlError as error:
        raise WorkloadError(
            "VirtualBox could not verify the registered target05 VM."
        ) from error

    uuid_match = re.search(r'^UUID="([^"]+)"$', output, re.MULTILINE)
    state_match = re.search(r'^VMState="([^"]+)"$', output, re.MULTILINE)
    if (
        uuid_match is None
        or uuid_match.group(1).lower()
        != str(target.expected_vm_uuid).lower()
        or state_match is None
        or state_match.group(1).lower() != "running"
    ):
        raise WorkloadError(
            "The target05 VM must be running and its VirtualBox UUID must "
            "match the registered system; no workload was started."
        )


def verify_target(executable, target, environment):
    remote_checks = [
        "set -euo pipefail",
        "ip -o -4 addr show",
        '[ "$(id -u)" -eq 1000 ]',
        f'[ "$(hostname -s)" = {shlex.quote(target.hostname)} ]',
        "systemctl is-active --quiet ssh.service "
        "|| systemctl is-active --quiet sshd.service",
    ]
    if not target.managed:
        remote_checks.extend([
            "sudo -n systemctl is-active --quiet auditd",
            "sudo -n auditctl -l | grep -Eq 'infrasecure_execve'",
            "sudo -n grep -Eq "
            "'^active[[:space:]]*=[[:space:]]*yes' "
            "/etc/audit/plugins.d/syslog.conf",
            "sudo -n grep -Eq "
            "'^args[[:space:]]*=[[:space:]]*LOG_LOCAL6[[:space:]]+LOG_INFO[[:space:]]*$' "
            "/etc/audit/syslog.conf",
        ])
    output = run_vagrant(
        executable,
        target,
        environment,
        "\n".join(remote_checks),
        timeout=30,
    )
    guest_ips = set(re.findall(
        r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})/",
        output,
    ))
    if target.ip_address not in guest_ips:
        raise WorkloadError(
            "The registered Vagrant guest did not report its expected "
            f"address {target.ip_address}; no workload was started."
        )


def collect_session(executable, target, environment, workload_id, duration,
                    interval, apt_update):
    cursor_command = (
        "sudo -n env SYSTEMD_COLORS=0 journalctl --no-pager "
        "--output=json -n 1 --show-cursor"
    )
    cursor = parse_journal_cursor(
        run_vagrant(
            executable,
            target,
            environment,
            cursor_command,
            timeout=30,
        )
    )

    session_id = uuid.uuid4().hex
    started_at = datetime.now(timezone.utc)
    remote_command = build_session_command(
        workload_id,
        session_id,
        duration,
        interval,
        apt_update,
    )
    run_vagrant(
        executable,
        target,
        environment,
        remote_command,
        timeout=duration + 120,
    )
    completed_at = datetime.now(timezone.utc)

    journal_command = (
        "sudo -n env SYSTEMD_COLORS=0 journalctl --after-cursor "
        f"{shlex.quote(cursor)} --no-pager --output=json"
    )
    output = run_vagrant(
        executable,
        target,
        environment,
        journal_command,
        timeout=60,
    )
    events, malformed = parse_journal_events(output)
    return {
        "session_id": session_id,
        "started_at": started_at,
        "completed_at": completed_at,
        "events": events,
        "malformed_lines": malformed,
    }


def validate_arguments(parser, args):
    if args.system_id <= 0:
        parser.error("--system-id must be a positive integer.")
    if args.duration_seconds < args.sessions * 10:
        parser.error(
            "--duration-seconds must allow at least 10 seconds per session."
        )
    if args.duration_seconds > 86_400:
        parser.error("--duration-seconds cannot exceed 86400.")
    if not MINIMUM_SESSIONS <= args.sessions <= 50:
        parser.error("--sessions must be between 3 and 50.")
    if not 1 <= args.minimum_events <= BenignWorkloadService.MAX_EVENTS:
        parser.error(
            f"--minimum-events must be between 1 and "
            f"{BenignWorkloadService.MAX_EVENTS}."
        )
    if not 1 <= args.interval_seconds <= 120:
        parser.error("--interval-seconds must be between 1 and 120.")


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    validate_arguments(parser, args)

    api_key = os.getenv("INFRASECURE_API_KEY")
    if not api_key or not api_key.strip() or api_key != api_key.strip():
        raise WorkloadError("INFRASECURE_API_KEY is not configured.")

    executable = (
        args.vagrant_executable
        or os.getenv("VAGRANT_EXECUTABLE")
        or shutil.which("vagrant")
    )
    if not executable:
        raise WorkloadError("Vagrant executable was not found.")

    app = create_app({
        "INFRASECURE_API_KEY": api_key,
        "RECOVERY_RECONCILER_ON_STARTUP": False,
        "ATTACK_RUN_RECONCILER_ON_STARTUP": False,
    })
    with app.app_context():
        system = db.session.get(System, args.system_id)
        target = BenignWorkloadService.resolve_target(system)
        if args.vagrant_dir is not None:
            target = replace(
                target,
                lab_directory=args.vagrant_dir.resolve(),
            )
        if not (target.lab_directory / "Vagrantfile").is_file():
            raise WorkloadError(
                "The selected lab directory has no Vagrantfile."
            )
        environment = build_vagrant_environment(target)

        columns = {
            column["name"]
            for column in inspect(db.engine).get_columns("attack_runs")
        }
        if "test_name" not in columns:
            raise WorkloadError(
                "The database needs the additive attack-run test_name "
                "migration before benign samples can be stored."
            )

        verify_registered_vm(target)
        verify_target(executable, target, environment)
        workload_id = uuid.uuid4().hex
        per_session_seconds = args.duration_seconds // args.sessions
        sessions = []
        malformed_lines = 0

        for index in range(args.sessions):
            session = collect_session(
                executable,
                target,
                environment,
                workload_id,
                per_session_seconds,
                args.interval_seconds,
                apt_update=index == 0,
            )
            malformed_lines += session.pop("malformed_lines")
            if session["events"]:
                sessions.append(session)
            else:
                print(
                    f"Session {index + 1} produced no matching native "
                    "benign events; it will not be stored.",
                    file=sys.stderr,
                )

        if malformed_lines:
            print(
                f"Skipped {malformed_lines} non-JSON journal output line(s).",
                file=sys.stderr,
            )
        if len(sessions) < MINIMUM_SESSIONS:
            raise WorkloadError(
                f"Only {len(sessions)} sessions produced matching events; "
                f"at least {MINIMUM_SESSIONS} are required. No records were "
                "stored."
            )

        verify_registered_vm(target)
        result = BenignWorkloadService.store_workload(
            system,
            workload_id,
            sessions,
        )
        meets_target = result["events"] >= args.minimum_events
        print(
            f"Stored {result['events']} benign samples across "
            f"{result['sessions']} sessions in attack run "
            f"{result['attack_run'].id}."
        )
        if not meets_target:
            print(
                f"Target not met: collected {result['events']} of at least "
                f"{args.minimum_events} requested events.",
                file=sys.stderr,
            )
            return 2
        return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (BenignWorkloadError, WorkloadError, OSError,
            subprocess.SubprocessError) as error:
        print(f"Benign workload failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
