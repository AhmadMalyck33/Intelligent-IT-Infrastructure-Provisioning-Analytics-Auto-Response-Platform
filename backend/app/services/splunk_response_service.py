import ipaddress
import math
import re
import shlex
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import AutoResponseLog, Evaluation, System


class InvalidSplunkAlert(ValueError):
    """Raised when a Splunk webhook does not match the fixed lab alert."""


class SplunkSshResponseService:
    ALERT_NAME = "InfraSecure Lab SSH Invalid User Detection"
    TARGET_IP = "192.168.56.30"
    TARGET_HOST = "fyp-linux-target"
    ALLOWED_SOURCE_IPS = {"192.168.56.31"}
    BLOCK_DURATION_SECONDS = 60
    EVENT_ID_PATTERN = re.compile(r"^[0-9a-f]{64}$")

    @classmethod
    def process_alert(cls, payload):
        result = cls._validate_payload(payload)
        system = System.query.filter_by(ip_address=cls.TARGET_IP).first()
        if system is None:
            raise LookupError("The configured Ubuntu lab target is not registered")

        event_id = result["event_id"]
        existing = AutoResponseLog.query.filter_by(
            splunk_event_id=event_id
        ).first()
        if existing is not None:
            return existing, "duplicate"

        evaluation = cls._find_evaluation(
            result["evaluation_id"],
            system,
        )
        confidence_score = (
            evaluation.confidence_score
            if evaluation is not None
            else None
        )
        technique_id = (
            evaluation.attack_run.technique_id
            if evaluation is not None
            else None
        )
        threshold = cls._confidence_threshold()
        score_meets_threshold = (
            confidence_score is not None
            and confidence_score >= threshold
        )
        execution_enabled = bool(
            current_app.config.get("AUTO_RESPONSE_EXECUTION_ENABLED", False)
        )
        if confidence_score is None:
            reason = "No stored evaluation confidence score is available."
            decision = "not_triggered"
            execution_status = "suppressed"
            outcome = "suppressed"
        elif not score_meets_threshold:
            reason = (
                "The stored evaluation confidence score is below the "
                "configured threshold."
            )
            decision = "not_triggered"
            execution_status = "suppressed"
            outcome = "suppressed"
        elif not execution_enabled:
            reason = (
                "The stored evaluation confidence score meets the threshold, "
                "but response execution is disabled; dry-run only."
            )
            decision = "dry_run_eligible"
            execution_status = "pending"
            outcome = "pending"
        else:
            reason = (
                "The stored evaluation confidence score meets the "
                "configured threshold."
            )
            decision = "triggered"
            execution_status = "running"
            outcome = "executing"

        now = datetime.now(timezone.utc)
        response = AutoResponseLog(
            attack_run_id=evaluation.attack_run_id if evaluation else None,
            system_id=system.id,
            splunk_event_id=event_id,
            evaluation_id=evaluation.id if evaluation else None,
            response_type="TEMPORARY_SSH_BLOCK",
            target=f"{cls.TARGET_IP}:tcp/22 from {result['source_ip']}",
            action_description=(
                "Block SSH from the fixed lab source using an expiring "
                "nftables set entry."
            ),
            trigger_reason=reason,
            confidence_score=confidence_score,
            execution_status=execution_status,
            is_reversible=True,
            executed_at=now if outcome == "executing" else None,
            result_details={
                "event_origin": "native_systemd_journal",
                "test_only": False,
                "source_ip": result["source_ip"],
                "decision": decision,
                "confidence_score": confidence_score,
                "confidence_threshold": threshold,
                "technique_id": technique_id,
                "target": cls.TARGET_IP,
                "reason": reason,
                "dry_run": outcome != "executing",
                "duration_seconds": cls.BLOCK_DURATION_SECONDS,
                "approval_required": outcome == "pending",
                "action_executed": False,
            },
        )
        db.session.add(response)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            existing = AutoResponseLog.query.filter_by(
                splunk_event_id=event_id
            ).first()
            if existing is not None:
                return existing, "duplicate"
            raise

        if outcome != "executing":
            return response, outcome

        try:
            execution_details = cls._apply_temporary_ssh_block(
                result["source_ip"]
            )
        except (OSError, subprocess.SubprocessError, RuntimeError) as error:
            current_app.logger.exception(
                "Temporary SSH response failed for Splunk event %s",
                event_id,
            )
            response.execution_status = "failed"
            response.completed_at = datetime.now(timezone.utc)
            response.result_details = {
                **(response.result_details or {}),
                "error_type": type(error).__name__,
            }
            db.session.commit()
            return response, "failed"

        response.execution_status = "completed"
        response.completed_at = datetime.now(timezone.utc)
        response.result_details = {
            **(response.result_details or {}),
            **execution_details,
            "dry_run": False,
            "approval_required": False,
            "action_executed": True,
        }
        db.session.commit()
        return response, "executed"

    @classmethod
    def _find_evaluation(cls, evaluation_id, system):
        if evaluation_id is None:
            return None

        evaluation = db.session.get(Evaluation, evaluation_id)
        if (
            evaluation is None
            or evaluation.evaluation_status != "completed"
            or evaluation.attack_run is None
            or evaluation.attack_run.system_id != system.id
        ):
            raise InvalidSplunkAlert(
                "The alert does not reference a completed evaluation for "
                "the configured lab target"
            )

        score = evaluation.confidence_score
        if score is not None and (
            isinstance(score, bool)
            or not isinstance(score, (int, float))
            or not math.isfinite(score)
            or not 0 <= score <= 1
        ):
            raise RuntimeError(
                "The stored evaluation confidence score is invalid"
            )
        return evaluation

    @staticmethod
    def _confidence_threshold():
        threshold = current_app.config.get(
            "AUTO_RESPONSE_CONFIDENCE_THRESHOLD",
            0.8,
        )
        if (
            isinstance(threshold, bool)
            or not isinstance(threshold, (int, float))
            or not math.isfinite(threshold)
            or not 0 <= threshold <= 1
        ):
            raise RuntimeError(
                "AUTO_RESPONSE_CONFIDENCE_THRESHOLD must be between 0 and 1"
            )
        return float(threshold)

    @classmethod
    def _validate_payload(cls, payload):
        result = payload.get("result")
        if not isinstance(result, dict):
            raise InvalidSplunkAlert("The webhook result is missing")

        expected_fields = {
            "alert_name": cls.ALERT_NAME,
            "event_origin": "native_systemd_journal",
            "host": cls.TARGET_HOST,
            "source": "systemd:journal:ssh",
            "sourcetype": "_json",
        }
        for field, expected_value in expected_fields.items():
            if result.get(field) != expected_value:
                raise InvalidSplunkAlert(
                    f"The webhook result has an invalid {field}"
                )

        if str(result.get("test_only", "")).lower() != "false":
            raise InvalidSplunkAlert("Test-only events cannot trigger a response")

        event_id = result.get("event_id")
        if (
            not isinstance(event_id, str)
            or cls.EVENT_ID_PATTERN.fullmatch(event_id) is None
        ):
            raise InvalidSplunkAlert("The webhook event ID is invalid")

        source_ip = result.get("source_ip")
        try:
            parsed_source = ipaddress.ip_address(source_ip)
        except (TypeError, ValueError) as error:
            raise InvalidSplunkAlert("The webhook source IP is invalid") from error

        if (
            not isinstance(parsed_source, ipaddress.IPv4Address)
            or str(parsed_source) not in cls.ALLOWED_SOURCE_IPS
        ):
            raise InvalidSplunkAlert(
                "The webhook source IP is outside the approved lab allowlist"
            )

        evaluation_id = result.get("evaluation_id")
        if evaluation_id is not None and (
            isinstance(evaluation_id, bool)
            or not isinstance(evaluation_id, int)
            or evaluation_id < 1
        ):
            raise InvalidSplunkAlert("The evaluation ID is invalid")

        return {
            "event_id": event_id,
            "source_ip": str(parsed_source),
            "evaluation_id": evaluation_id,
        }

    @classmethod
    def _apply_temporary_ssh_block(cls, source_ip):
        if source_ip not in cls.ALLOWED_SOURCE_IPS:
            raise RuntimeError("The response source IP is not allowlisted")

        executable = (
            current_app.config.get("VAGRANT_EXECUTABLE")
            or shutil.which("vagrant")
        )
        if not executable:
            raise FileNotFoundError("Vagrant executable was not found")

        default_lab_dir = Path(__file__).resolve().parents[3] / "infrastructure"
        lab_dir = Path(
            current_app.config.get("VAGRANT_LAB_DIR", default_lab_dir)
        )
        script = cls._nftables_script(source_ip)
        remote_command = f"bash -lc {shlex.quote(script)}"
        result = subprocess.run(
            [
                str(executable),
                "ssh",
                "default",
                "-c",
                remote_command,
            ],
            cwd=str(lab_dir),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        if source_ip not in result.stdout:
            raise RuntimeError(
                "The target did not verify the temporary nftables entry"
            )

        return {
            "firewall": "nftables",
            "target_ip": cls.TARGET_IP,
            "source_ip": source_ip,
            "duration_seconds": cls.BLOCK_DURATION_SECONDS,
            "verification": "temporary_set_entry_active",
        }

    @classmethod
    def _nftables_script(cls, source_ip):
        duration = cls.BLOCK_DURATION_SECONDS
        return f"""set -eu
if ! ip -4 -o addr show | grep -Fq '{cls.TARGET_IP}/24'; then
    echo 'Unexpected response target address' >&2
    exit 70
fi
if sudo -n nft list table inet infrasecure >/dev/null 2>&1; then
    sudo -n nft list set inet infrasecure ssh_blocked_sources >/dev/null
    sudo -n nft list chain inet infrasecure input |
        grep -Fq 'ip saddr @ssh_blocked_sources tcp dport 22 counter drop'
else
    printf '%s\\n' \\
        'add table inet infrasecure' \\
        'add set inet infrasecure ssh_blocked_sources {{ type ipv4_addr; flags timeout; }}' \\
        'add chain inet infrasecure input {{ type filter hook input priority -10; policy accept; }}' \\
        'add rule inet infrasecure input ip saddr @ssh_blocked_sources tcp dport 22 counter drop' |
        sudo -n nft -f -
fi
if sudo -n nft get element inet infrasecure ssh_blocked_sources '{{ {source_ip} }}' >/dev/null 2>&1; then
    nft_action=replace
else
    nft_action=add
fi
printf '%s\\n' "$nft_action element inet infrasecure ssh_blocked_sources {{ {source_ip} timeout {duration}s }}" |
    sudo -n nft -f -
sudo -n nft get element inet infrasecure ssh_blocked_sources '{{ {source_ip} }}'
"""
