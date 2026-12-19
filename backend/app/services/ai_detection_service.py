import json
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
    AUTHENTICATION_FAILURE_CLAIM = re.compile(
        r"\b(?:failed|unsuccessful)\s+"
        r"(?:ssh|sshd|secure shell|authentication|auth|login|password|publickey)\b|"
        r"\b(?:ssh|sshd|secure shell)\s+(?:authentication|auth|login)\s+failure\b|"
        r"\b(?:authentication|login)\s+failure\b|"
        r"\binvalid user\b",
        re.IGNORECASE,
    )
    SSH_FAILURE_EVIDENCE = re.compile(
        r"\b(?:invalid user|failed password|failed publickey|"
        r"failed keyboard-interactive|authentication failure)\b",
        re.IGNORECASE,
    )
    DISRUPTIVE_REMEDIATION = re.compile(
        r"\b(block|ban|disable|delete|terminate|kill|revoke|isolate)\b",
        re.IGNORECASE,
    )

    @classmethod
    def load_advisory_evidence(cls, sample_id):
        evidence = cls._load_evidence(sample_id)
        return evidence

    @staticmethod
    def _auditd_command_context(journal_event):
        message = journal_event.get("MESSAGE")
        if not isinstance(message, str):
            return None

        match = re.search(r"\bproctitle=([0-9a-fA-F]+)\b", message[:2000])
        if match is None or len(match.group(1)) % 2:
            return None

        try:
            decoded = bytes.fromhex(match.group(1)).decode(
                "utf-8",
                errors="replace",
            )
        except ValueError:
            return None

        arguments = [argument for argument in decoded.split("\0") if argument]
        if not arguments:
            return None

        command = re.split(r"[\\/]", arguments[0])[-1]
        if re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", command) is None:
            command = "[redacted-command]"
        safe_arguments = [command]
        for argument in arguments[1:]:
            if re.fullmatch(r"--?[A-Za-z][A-Za-z0-9-]*", argument):
                safe_arguments.append(argument)
            else:
                safe_arguments.append("[redacted]")
        return " ".join(safe_arguments)[:512]

    @classmethod
    def _unsupported_authentication_claim(cls, claims, evidence):
        claim_text = " ".join(
            value for value in claims if isinstance(value, str)
        )
        if not cls.AUTHENTICATION_FAILURE_CLAIM.search(claim_text):
            return None

        is_ssh_event = evidence.get("systemd_unit") in {
            "ssh.service",
            "sshd.service",
        }
        has_failure_evidence = (
            isinstance(evidence.get("message"), str)
            and cls.SSH_FAILURE_EVIDENCE.search(evidence["message"])
        )
        if is_ssh_event and has_failure_evidence:
            return None

        return (
            "Authentication claims require an SSH journal event with explicit "
            "authentication-failure evidence"
        )

    @classmethod
    def _load_evidence(cls, sample_id):
        sample = db.session.get(LogSample, sample_id)
        if sample is None:
            raise LookupError("Log sample not found")

        attack_run = db.session.get(AttackRun, sample.attack_run_id)
        if attack_run is None:
            raise LookupError("The log sample's attack run was not found")
        if (
            attack_run.execution_status != "completed"
            or attack_run.evidence_status not in {"verified", "marker_only"}
        ):
            raise InvalidAnalysisEvent(
                "AI analysis requires a completed run with verified evidence"
            )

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
        if parsed.get("event_origin") not in {
            "native_systemd_journal",
            "controlled_lab_simulation",
            "controlled_lab_auditd",
        }:
            raise InvalidAnalysisEvent(
                "The journal event has no supported collection provenance"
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
        event_origin = parsed.get("event_origin")
        if not isinstance(message, str) or not message.strip():
            raise InvalidAnalysisEvent("The journal event has no message")
        if source_pair is not None:
            systemd_unit, splunk_source = source_pair
        elif event_origin == "controlled_lab_simulation":
            systemd_unit = "infrasecure-simulation"
            splunk_source = "systemd:journal:simulation"
        elif event_origin == "controlled_lab_auditd":
            systemd_unit = "auditd"
            splunk_source = "systemd:journal:auditd"
        else:
            raise InvalidAnalysisEvent(
                "AI analysis is limited to supported SSH and audit journal events"
            )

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
            "technique_id": attack_run.technique_id,
            "technique_name": attack_run.technique_name,
            "attack_name": attack_run.attack_name,
            "scenario": attack_run.test_name,
            "splunk_event_id": parsed.get("_splunk_event_id"),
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
        if systemd_unit == "auditd":
            model_message = re.sub(
                r"(\bproctitle=)[0-9a-fA-F]+",
                r"\1[redacted]",
                message[:2000],
                flags=re.IGNORECASE,
            )
            if model_message != message[:2000]:
                evidence["model_message"] = model_message
        auditd_command = cls._auditd_command_context(journal_event)
        if auditd_command is not None:
            evidence["auditd_command"] = auditd_command
        return sample, evidence

    @staticmethod
    def _build_legacy_splunk_query(index_name, evidence, phrase):
        return (
            f'search index={index_name} sourcetype=_json '
            f'source="{evidence["splunk_source"]}" '
            f'host="{evidence["host"]}" earliest=-7d "{phrase}"'
        )

    @classmethod
    def _build_splunk_query(cls, index_name, evidence, phrase):
        event_id = evidence.get("splunk_event_id")
        if event_id is None:
            return cls._build_legacy_splunk_query(
                index_name,
                evidence,
                phrase,
            )
        if (
            not isinstance(event_id, str)
            or re.fullmatch(r"[a-f0-9]{64}", event_id) is None
            or isinstance(evidence.get("attack_run_id"), bool)
            or not isinstance(evidence.get("attack_run_id"), int)
            or evidence["attack_run_id"] <= 0
        ):
            raise InvalidAnalysisEvent(
                "The journal event has invalid Splunk provenance"
            )

        return (
            f'search index={index_name} sourcetype=_json '
            'source="infrasecure:journald" '
            f'host="{evidence["host"]}" earliest=-7d '
            f'attack_run_id={evidence["attack_run_id"]} '
            f'"{event_id}" "{phrase}"'
        )

    @classmethod
    def _result_matches_source_event(cls, result, evidence, phrase):
        if (
            not isinstance(result, dict)
            or result.get("host") != evidence["host"]
        ):
            return False

        raw_event = result.get("_raw")
        if not isinstance(raw_event, str):
            return False

        event_id = evidence.get("splunk_event_id")
        if event_id is None:
            return (
                phrase.casefold() in raw_event.casefold()
                and evidence["message"].casefold()
                in raw_event.casefold()
            )

        try:
            payload = json.loads(raw_event)
        except json.JSONDecodeError:
            return False
        if not isinstance(payload, dict):
            return False

        journal_event = payload.get("journal_event")
        return (
            payload.get("_infrasecure_event_id") == event_id
            and payload.get("attack_run_id") == evidence["attack_run_id"]
            and payload.get("test_only") is False
            and payload.get("event_origin") == evidence["event_origin"]
            and isinstance(journal_event, dict)
            and journal_event.get("MESSAGE") == evidence["message"]
            and phrase.casefold()
            in evidence["message"].casefold()
        )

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
        authentication_error = cls._unsupported_authentication_claim(
            (
                model_result["title"],
                model_result["explanation"],
                rule_name,
                remediation,
            ),
            evidence,
        )
        if authentication_error:
            rule_errors.append(authentication_error)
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
            query = cls._build_splunk_query(
                index_name,
                evidence,
                pattern,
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

        authentication_claim_rejected = authentication_error is not None
        return {
            "detected": (
                False
                if authentication_claim_rejected
                else model_result["detected"]
            ),
            "severity": severity,
            "model_severity": model_result["severity"],
            "severity_guard": severity_guard,
            "confidence": float(confidence),
            "title": (
                "Unverified event classification"
                if authentication_claim_rejected
                else model_result["title"].strip()
            ),
            "explanation": (
                "The model described this event as an authentication event, "
                "but its source is not an SSH journal event with explicit "
                "authentication-failure evidence. No candidate rule was saved."
                if authentication_claim_rejected
                else model_result["explanation"].strip()
            ),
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
                    "authentication claims require explicit SSH failure evidence",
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
            existing_analysis = existing.analysis_result
            if isinstance(existing_analysis, dict):
                authentication_error = cls._unsupported_authentication_claim(
                    (
                        existing_analysis.get("title"),
                        existing_analysis.get("explanation"),
                        existing_analysis.get("remediation"),
                        existing.rule_name,
                    ),
                    evidence,
                )
                if authentication_error:
                    existing_analysis = dict(existing_analysis)
                    validation = existing_analysis.get("rule_validation")
                    validation = (
                        dict(validation) if isinstance(validation, dict) else {}
                    )
                    errors = validation.get("errors")
                    errors = list(errors) if isinstance(errors, list) else []
                    if authentication_error not in errors:
                        errors.append(authentication_error)
                    validation.update({
                        "valid": False,
                        "status": "rejected",
                        "errors": errors,
                        "query": None,
                        "message_phrase": None,
                        "splunk_syntax_verified": False,
                        "sample_event_matched": None,
                    })
                    existing_analysis.update({
                        "detected": False,
                        "title": "Unverified event classification",
                        "explanation": (
                            "The model described this event as an "
                            "authentication event, but its source is not an "
                            "SSH journal event with explicit "
                            "authentication-failure evidence. No candidate "
                            "rule was saved."
                        ),
                        "rule_validation": validation,
                    })
                    existing_analysis.pop("ai_rule_id", None)
            return existing_analysis, False

        model_result, model_name = OllamaService.analyze_event(evidence)
        analysis, rule_name = cls._validate_model_result(model_result, evidence)
        analysis.update({
            "log_sample_id": sample.id,
            "attack_run_id": sample.attack_run_id,
            "technique_id": evidence.get("technique_id"),
            "technique_name": evidence.get("technique_name"),
            "attack_name": evidence.get("attack_name"),
            "scenario": evidence.get("scenario"),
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
        authentication_error = cls._unsupported_authentication_claim(
            (
                analysis.get("title"),
                analysis.get("explanation"),
                analysis.get("remediation"),
                rule.rule_name,
            ),
            evidence,
        )
        if authentication_error:
            raise InvalidAnalysisEvent(authentication_error)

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

        expected_query = cls._build_splunk_query(
            index_name,
            evidence,
            phrase,
        )
        legacy_query = cls._build_legacy_splunk_query(
            index_name,
            evidence,
            phrase,
        )
        query_updated = (
            evidence.get("splunk_event_id") is not None
            and rule.detection_query == legacy_query
            and validation.get("query") == legacy_query
            and rule.detection_query != expected_query
        )
        if rule.detection_query != expected_query and not query_updated:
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
            if cls._result_matches_source_event(
                result,
                evidence,
                phrase,
            )
        ]
        sample_event_matched = bool(matching_results)

        updated_analysis = dict(analysis)
        updated_validation = {
            **validation,
            "query": expected_query,
            "query_updated": query_updated,
            "splunk_syntax_verified": True,
            "matching_event_count": len(matching_results),
            "sample_event_matched": sample_event_matched,
            "splunk_search_id": sid,
        }
        updated_analysis["rule_validation"] = updated_validation
        rule.detection_query = expected_query
        rule.analysis_result = updated_analysis
        flag_modified(rule, "analysis_result")
        db.session.commit()

        return {
            "ai_rule_id": rule.id,
            "status": rule.status,
            "rule_validation": updated_validation,
            "source_log_sample_id": sample.id,
        }
