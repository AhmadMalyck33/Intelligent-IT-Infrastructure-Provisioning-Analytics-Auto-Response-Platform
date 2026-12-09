import ipaddress
import math
import re
import time

import requests
from flask import current_app
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.attributes import flag_modified

from app.core.config import get_journal_source_pair
from app.extensions import db
from app.models import AIRule, AttackRun, LogSample, System
from app.services.ollama_service import OllamaError, OllamaService
from app.services.smollm2_classifier_service import (
    ClassifierError,
    SmolLM2ClassifierService,
)
from app.services.splunk_service import SplunkService


class InvalidAnalysisEvent(ValueError):
    """Raised when a stored event is not eligible for local AI analysis."""


class SplunkRuleValidationError(RuntimeError):
    """Raised when Splunk cannot validate a generated search rule."""


class AIAnalysisService:
    ALLOWED_SEVERITIES = {
        "informational",
        "low",
        "medium",
        "high",
        "critical",
    }
    SAFE_RULE_TEXT = re.compile(r"^[A-Za-z _-]{4,32}$")
    SAFE_RULE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,149}$")
    SAFE_HOST = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
    DISRUPTIVE_REMEDIATION = re.compile(
        r"\b(block|ban|disable|delete|terminate|kill|revoke|isolate)\b",
        re.IGNORECASE,
    )

    @classmethod
    def _load_evidence(cls, sample_id):
        sample = db.session.get(LogSample, sample_id)
        if sample is None:
            raise LookupError("Log sample not found")

        attack_run = db.session.get(AttackRun, sample.attack_run_id)
        if attack_run is None:
            raise LookupError("The log sample's attack run was not found")

        system = db.session.get(System, attack_run.system_id)
        if system is None:
            raise LookupError("The log sample's system was not found")

        parsed = sample.parsed_data
        if (
            not isinstance(parsed, dict)
            or str(parsed.get("test_only", "")).lower()
            in {"true", "1", "yes"}
        ):
            raise InvalidAnalysisEvent(
                "Test-only or unstructured log samples cannot be analyzed"
            )

        if (
            not isinstance(sample.source, str)
            or not sample.source.startswith("journald:")
        ):
            raise InvalidAnalysisEvent(
                "AI analysis is currently limited to collected journald events"
            )

        journal_event = parsed.get("journal_event")
        if not isinstance(journal_event, dict):
            raise InvalidAnalysisEvent(
                "The log sample has no structured journal evidence"
            )

        message = journal_event.get("MESSAGE")
        source_pair = get_journal_source_pair(journal_event)
        if not isinstance(message, str) or not message.strip():
            raise InvalidAnalysisEvent("The journal event has no message")
        if source_pair is None:
            raise InvalidAnalysisEvent(
                "AI analysis is limited to supported SSH and audit journal events"
            )
        systemd_unit, splunk_source = source_pair

        if str(system.environment).lower() != "lab":
            raise InvalidAnalysisEvent("The system is not registered as a lab host")

        try:
            address = ipaddress.ip_address(system.ip_address)
        except (TypeError, ValueError) as error:
            raise InvalidAnalysisEvent(
                "The lab system has no valid private IP address"
            ) from error
        if not address.is_private:
            raise InvalidAnalysisEvent(
                "AI analysis is limited to private lab systems"
            )

        evidence = {
            "log_sample_id": sample.id,
            "attack_run_id": attack_run.id,
            "event_type": sample.event_type,
            "log_level": sample.log_level,
            "timestamp": (
                sample.timestamp.isoformat() if sample.timestamp else None
            ),
            "source": sample.source,
            "host": journal_event.get("_HOSTNAME") or system.hostname or system.name,
            "target_ip": system.ip_address,
            "simulation_type": parsed.get("simulation_type"),
            "event_origin": (
                parsed.get("event_origin") or "native_systemd_journal"
            ),
            "systemd_unit": systemd_unit,
            "splunk_source": splunk_source,
            "process": journal_event.get("_EXE"),
            "message": message[:2000],
        }
        return sample, evidence

    @classmethod
    def _validate_model_result(cls, model_result, evidence):
        required_fields = {
            "detected",
            "severity",
            "confidence",
            "title",
            "explanation",
            "remediation",
            "rule_name",
            "rule_message_contains",
        }
        if set(model_result) != required_fields:
            raise OllamaError("Ollama response fields did not match the schema")

        if not isinstance(model_result["detected"], bool):
            raise OllamaError("Ollama returned an invalid detected value")

        severity = model_result["severity"]
        if (
            not isinstance(severity, str)
            or severity not in cls.ALLOWED_SEVERITIES
        ):
            raise OllamaError("Ollama returned an unsupported severity")

        confidence = model_result["confidence"]
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not math.isfinite(confidence)
            or not 0 <= confidence <= 1
        ):
            raise OllamaError("Ollama returned an invalid confidence score")

        for field in ("title", "explanation", "remediation", "rule_name",
                      "rule_message_contains"):
            value = model_result[field]
            if not isinstance(value, str) or not value.strip():
                raise OllamaError(f"Ollama returned an empty {field}")
            if len(value) > (2000 if field in ("explanation", "remediation") else 150):
                raise OllamaError(f"Ollama returned an overlong {field}")
            if any(ord(character) < 32 and character not in "\t\n\r" for character in value):
                raise OllamaError(
                    f"Ollama returned control characters in {field}"
                )

        remediation = model_result["remediation"].strip()
        if cls.DISRUPTIVE_REMEDIATION.search(remediation):
            raise OllamaError(
                "Ollama suggested a disruptive remediation for a single event"
            )

        rule_name = model_result["rule_name"].strip()
        pattern = model_result["rule_message_contains"].strip()
        message = evidence["message"]
        if cls.SAFE_RULE_NAME.fullmatch(rule_name) is None:
            raise OllamaError("Ollama returned an invalid rule name")

        rule_errors = []
        if cls.SAFE_RULE_TEXT.fullmatch(pattern) is None:
            rule_errors.append(
                "Suggested match phrase contains unsupported characters or length"
            )
        elif pattern.casefold() not in message.casefold():
            rule_errors.append(
                "Suggested match phrase does not occur in the observed event"
            )

        index_name = current_app.config.get("SPLUNK_INDEX", "fyp_security")
        if (
            not isinstance(index_name, str)
            or re.fullmatch(r"[A-Za-z0-9_-]+", index_name) is None
        ):
            raise OllamaError("The configured Splunk index name is invalid")

        host = evidence["host"]
        if not isinstance(host, str) or cls.SAFE_HOST.fullmatch(host) is None:
            raise InvalidAnalysisEvent(
                "The journal event has an invalid host identifier"
            )

        query = None
        if not rule_errors:
            query = (
                f'search index={index_name} sourcetype=_json '
                f'source="{evidence["splunk_source"]}" host="{host}" '
                f'earliest=-7d '
                f'"{pattern}"'
            )
            if any(token in query for token in ("|", ";", "`", "\n", "\r")):
                rule_errors.append("Generated query contains a prohibited operator")
                query = None

        severity_guard = None
        if (
            evidence.get("simulation_type") == "single_ssh_auth_failure"
            and severity in {"medium", "high", "critical"}
        ):
            severity_guard = (
                f"Model severity {severity} capped to low because the evidence "
                "contains only one SSH authentication failure."
            )
            severity = "low"

        return {
            "detected": model_result["detected"],
            "severity": severity,
            "model_severity": model_result["severity"],
            "severity_guard": severity_guard,
            "confidence": float(confidence),
            "title": model_result["title"].strip(),
            "explanation": model_result["explanation"].strip(),
            "remediation": remediation,
            "mitre_technique": None,
            "mitre_mapping_reason": (
                "A single authentication failure does not establish a "
                "MITRE ATT&CK brute-force technique."
            ),
            "rule_validation": {
                "valid": not rule_errors,
                "status": "candidate" if not rule_errors else "rejected",
                "checks": [
                    "JSON response matched the required schema",
                    "rule is a single read-only SPL search filter",
                    "match phrase was checked against the source event",
                ],
                "errors": rule_errors,
                "query": query,
                "proposed_message_phrase": pattern,
                "message_phrase": pattern if not rule_errors else None,
                "splunk_syntax_verified": False,
                "sample_event_matched": None,
            },
        }, rule_name

    @classmethod
    def analyze_log_sample(cls, sample_id):
        sample, evidence = cls._load_evidence(sample_id)

        existing = AIRule.query.filter_by(
            source_log_sample_id=sample.id
        ).first()
        if existing is not None:
            return existing.analysis_result, False

        model_result, model_name = OllamaService.analyze_event(evidence)
        analysis, rule_name = cls._validate_model_result(model_result, evidence)
        analysis.update({
            "log_sample_id": sample.id,
            "attack_run_id": sample.attack_run_id,
            "model_name": model_name,
            "event_provenance": {
                "source": sample.source,
                "simulation_type": evidence["simulation_type"],
                "event_origin": evidence["event_origin"],
                "test_only": False,
            },
        })

        if not analysis["rule_validation"]["valid"]:
            return analysis, False

        try:
            analysis["classifier"] = SmolLM2ClassifierService.score_log_sample(
                sample,
                evidence["message"],
            )
        except ClassifierError as error:
            current_app.logger.exception(
                "Optional local classifier failed with code %s",
                error.code,
            )
            analysis["classifier"] = (
                SmolLM2ClassifierService.unavailable_result(error.code)
            )

        rule = AIRule(
            attack_run_id=sample.attack_run_id,
            source_log_sample_id=sample.id,
            rule_name=rule_name,
            rule_type="SPL",
            detection_query=analysis["rule_validation"]["query"],
            explanation=analysis["explanation"],
            remediation=analysis["remediation"],
            analysis_result=analysis,
            generated_by="Ollama",
            model_name=model_name,
            status="candidate",
        )
        db.session.add(rule)
        try:
            db.session.flush()
            analysis["ai_rule_id"] = rule.id
            rule.analysis_result = dict(analysis)
            flag_modified(rule, "analysis_result")
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            existing = AIRule.query.filter_by(
                source_log_sample_id=sample.id
            ).first()
            if existing is None:
                raise
            return existing.analysis_result, False

        return analysis, True

    @classmethod
    def validate_saved_rule(cls, rule_id):
        rule = db.session.get(AIRule, rule_id)
        if rule is None:
            raise LookupError("AI detection rule not found")
        if rule.source_log_sample_id is None:
            raise InvalidAnalysisEvent(
                "Only rules generated from a collected log can be validated"
            )

        analysis = rule.analysis_result
        if not isinstance(analysis, dict):
            raise InvalidAnalysisEvent(
                "The rule has no stored AI analysis to validate"
            )

        sample, evidence = cls._load_evidence(rule.source_log_sample_id)
        validation = analysis.get("rule_validation")
        if not isinstance(validation, dict) or not validation.get("valid"):
            raise InvalidAnalysisEvent("The generated rule did not pass local validation")

        phrase = validation.get("message_phrase")
        if (
            not isinstance(phrase, str)
            or cls.SAFE_RULE_TEXT.fullmatch(phrase) is None
            or phrase.casefold() not in evidence["message"].casefold()
        ):
            raise InvalidAnalysisEvent(
                "The stored rule phrase no longer matches its source event"
            )

        index_name = current_app.config.get("SPLUNK_INDEX", "fyp_security")
        if (
            not isinstance(index_name, str)
            or re.fullmatch(r"[A-Za-z0-9_-]+", index_name) is None
        ):
            raise InvalidAnalysisEvent(
                "The configured Splunk index name is invalid"
            )

        expected_query = (
            f'search index={index_name} '
            f'sourcetype=_json source="{evidence["splunk_source"]}" '
            f'host="{evidence["host"]}" earliest=-7d "{phrase}"'
        )
        if rule.detection_query != expected_query:
            raise InvalidAnalysisEvent(
                "The saved search differs from the validated generated rule"
            )

        try:
            job = SplunkService.create_search_job(expected_query)
            sid = job["sid"]
            timeout = current_app.config.get(
                "AI_RULE_VALIDATION_TIMEOUT_SECONDS",
                60,
            )
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, int)
                or timeout <= 0
            ):
                raise SplunkRuleValidationError(
                    "The rule validation timeout is invalid"
                )

            deadline = time.monotonic() + timeout
            status = None
            while time.monotonic() < deadline:
                status = SplunkService.get_search_job(sid)
                dispatch_state = str(
                    status.get("dispatch_state", "")
                ).upper()
                if dispatch_state in {"FAILED", "ERROR"}:
                    raise SplunkRuleValidationError(
                        "Splunk failed to execute the generated search"
                    )
                if status.get("is_done") is True or str(
                    status.get("is_done", "")
                ).lower() in {"1", "true"}:
                    break
                time.sleep(0.5)
            else:
                raise SplunkRuleValidationError(
                    "Splunk search validation timed out"
                )

            results = SplunkService.get_search_results(sid, count=1000)
        except SplunkRuleValidationError:
            raise
        except (
            KeyError,
            requests.RequestException,
            RuntimeError,
            ValueError,
        ) as error:
            raise SplunkRuleValidationError(
                "Splunk could not validate the generated search"
            ) from error

        matching_results = [
            result
            for result in results
            if isinstance(result, dict)
            and result.get("host") == evidence["host"]
            and phrase.casefold()
            in str(result.get("_raw", "")).casefold()
        ]
        sample_event_matched = any(
            evidence["message"].casefold()
            in str(result.get("_raw", "")).casefold()
            for result in matching_results
        )

        updated_analysis = dict(analysis)
        updated_validation = {
            **validation,
            "splunk_syntax_verified": True,
            "matching_event_count": len(matching_results),
            "sample_event_matched": sample_event_matched,
            "splunk_search_id": sid,
        }
        updated_analysis["rule_validation"] = updated_validation
        rule.analysis_result = updated_analysis
        flag_modified(rule, "analysis_result")
        db.session.commit()

        return {
            "ai_rule_id": rule.id,
            "status": rule.status,
            "rule_validation": updated_validation,
            "source_log_sample_id": sample.id,
        }
