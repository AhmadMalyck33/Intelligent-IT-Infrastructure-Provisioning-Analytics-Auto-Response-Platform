import hashlib
import json
import ipaddress
import math
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from flask import current_app

from app.core.config import get_journal_source_pair
from app.extensions import db
from app.models import (
    AIRule,
    AttackRun,
    BaselineComparison,
    Evaluation,
    LogSample,
    System,
)
from app.services.splunk_service import SplunkService
from app.services.benign_workload_service import BenignWorkloadService


class InvalidEvaluationDataset(ValueError):
    """Raised when labeled evaluation evidence is invalid or insufficient."""


class SplunkEvaluationError(RuntimeError):
    """Raised when Splunk cannot execute or return an evaluation search."""


class BaselineRuleConfigurationError(RuntimeError):
    """Raised when a checked-in baseline rule catalog is invalid."""


BASELINE_RULE_DIRECTORY = Path(__file__).resolve().parents[1] / "data"
BASELINE_RULE_CATALOGS = {
    "splunk_style_rule": (
        BASELINE_RULE_DIRECTORY / "splunk_style_baseline_rules.json"
    ),
    "manual_rule": BASELINE_RULE_DIRECTORY / "manual_baseline_rules.json",
}
SAFE_BASELINE_TERM = re.compile(r"[A-Za-z0-9_./:= -]{1,120}\Z")


class EvaluationWorkflowService:
    SAFE_RULE_TEXT = re.compile(r"^[A-Za-z _-]{4,32}$")
    SAFE_HOST = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
    TRAIN_FRACTION = 0.7
    TEST_FRACTION = 0.3
    CONFIDENCE_RECALL_WEIGHT = 0.5
    CONFIDENCE_SPECIFICITY_WEIGHT = 0.3
    CONFIDENCE_SPEED_WEIGHT = 0.2
    SPEED_REFERENCE_SECONDS = 60.0
    MIN_RUNS_PER_LABEL = 5
    TECHNIQUE_ID_PATTERN = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?\Z")
    EVENT_ID_PATTERN = re.compile(r"[0-9a-f]{64}\Z")

    @classmethod
    def _metrics(cls, true_positive, false_positive, true_negative, false_negative):
        positive_predictions = true_positive + false_positive
        actual_positives = true_positive + false_negative
        actual_negatives = false_positive + true_negative
        total = actual_positives + actual_negatives

        precision = (
            true_positive / positive_predictions
            if positive_predictions
            else None
        )
        recall = true_positive / actual_positives if actual_positives else None
        f1_score = (
            2 * precision * recall / (precision + recall)
            if precision is not None
            and recall is not None
            and precision + recall
            else 0.0 if precision == 0 or recall == 0 else None
        )
        accuracy = (
            (true_positive + true_negative) / total
            if total
            else None
        )
        false_positive_rate = (
            false_positive / actual_negatives
            if actual_negatives
            else None
        )
        return {
            "precision": precision,
            "recall": recall,
            "f1_score": f1_score,
            "accuracy": accuracy,
            "false_positive_rate": false_positive_rate,
        }

    @staticmethod
    def _as_utc(value, description):
        if not isinstance(value, datetime):
            raise InvalidEvaluationDataset(
                f"{description} must be a timezone-aware timestamp"
            )
        if value.tzinfo is None or value.utcoffset() is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @classmethod
    def _load_lab_journal_sample(cls, sample_id):
        sample = db.session.get(LogSample, sample_id)
        if sample is None:
            raise LookupError(f"Log sample {sample_id} was not found")

        parsed = sample.parsed_data
        if not isinstance(parsed, dict):
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} has no structured evidence"
            )
        if str(parsed.get("test_only", "")).lower() in {"true", "1", "yes"}:
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} is test-only"
            )
        if (
            not isinstance(sample.source, str)
            or not sample.source.startswith("journald:")
        ):
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} is not a collected journald event"
            )

        journal = parsed.get("journal_event")
        if not isinstance(journal, dict):
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} has no journal event"
            )
        source_pair = get_journal_source_pair(journal)
        if source_pair is None:
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} has an unsupported journal unit/source pair"
            )

        run = db.session.get(AttackRun, sample.attack_run_id)
        if run is None:
            raise LookupError(f"Attack run for log sample {sample_id} was not found")
        system = db.session.get(System, run.system_id)
        if system is None:
            raise LookupError(f"System for log sample {sample_id} was not found")
        if str(system.environment).lower() != "lab":
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} is not from a registered lab system"
            )
        try:
            address = ipaddress.ip_address(system.ip_address)
            allowed_networks = [
                ipaddress.ip_network(network)
                for network in current_app.config.get(
                    "SYSTEM_MONITOR_ALLOWED_NETWORKS",
                    ("192.168.56.0/24",),
                )
            ]
        except (TypeError, ValueError) as error:
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} has invalid lab network evidence"
            ) from error
        if not any(address in network for network in allowed_networks):
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} is outside the allowlisted lab network"
            )

        message = journal.get("MESSAGE")
        host = journal.get("_HOSTNAME") or system.hostname or system.name
        if not isinstance(message, str) or not message.strip():
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} has no journal message"
            )
        if not isinstance(host, str) or cls.SAFE_HOST.fullmatch(host) is None:
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} has an invalid host identifier"
            )
        if sample.source != f"journald:{host}":
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} source does not match its journal host"
            )

        return {
            "sample": sample,
            "parsed": parsed,
            "journal": journal,
            "message": message,
            "host": host,
            "systemd_unit": source_pair[0],
            "splunk_source": source_pair[1],
            "timestamp": sample.timestamp,
            "run": run,
            "system": system,
        }

    @classmethod
    def _validated_ground_truth(cls, event):
        run = event["run"]
        parsed = event["parsed"]
        journal = event["journal"]
        technique_id = str(run.technique_id or "").upper()

        if technique_id == "BENIGN":
            workload_id = str(run.attack_name or "").removeprefix(
                "benign_admin_workload:"
            )
            sample_workload_id = parsed.get("workload_id")
            session_id = parsed.get("session_id")
            expected_origin = (
                "native_auditd"
                if str(journal.get("SYSLOG_FACILITY", "")) == "22"
                else "native_systemd_journal"
            )
            cursor = journal.get("__CURSOR")
            expected_event_id = (
                hashlib.sha256(cursor.encode("utf-8")).hexdigest()
                if isinstance(cursor, str) and cursor
                else None
            )
            if (
                run.test_name != "benign_admin_workload"
                or not re.fullmatch(r"[0-9a-f]{32}", workload_id)
                or sample_workload_id != workload_id
                or not isinstance(session_id, str)
                or re.fullmatch(r"[0-9a-f]{32}", session_id) is None
                or parsed.get("label") != "benign"
                or parsed.get("sample_type") != "benign_admin_workload"
                or parsed.get("event_origin") != expected_origin
                or not BenignWorkloadService.is_benign_event(journal)
                or parsed.get("_splunk_event_id") != expected_event_id
            ):
                raise InvalidEvaluationDataset(
                    f"Log sample {event['sample'].id} lacks verified benign "
                    "workload provenance"
                )
            return "benign_workload"

        verification = run.evidence_details
        expected_origin = (
            "controlled_lab_auditd"
            if str(journal.get("SYSLOG_FACILITY", "")) == "22"
            else "controlled_lab_simulation"
        )
        evidence_source = parsed.get("evidence_source")
        execution_id = parsed.get("execution_id")
        event_identity = json.dumps(
            {
                "execution_id": execution_id,
                "evidence_source": evidence_source,
                "event": journal,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        expected_event_id = hashlib.sha256(
            event_identity.encode("utf-8")
        ).hexdigest()
        if (
            cls.TECHNIQUE_ID_PATTERN.fullmatch(technique_id) is None
            or run.evidence_status != "verified"
            or not isinstance(verification, dict)
            or verification.get("verification_status") != "verified"
            or parsed.get("technique_id") != technique_id
            or parsed.get("event_origin") != expected_origin
            or parsed.get("evidence_verification") != "action_specific"
            or evidence_source not in {"journal", "auditd"}
            or (evidence_source == "auditd") != (expected_origin.endswith("auditd"))
            or not isinstance(execution_id, str)
            or execution_id != run.execution_id
            or parsed.get("system_id") != run.system_id
            or parsed.get("_splunk_event_id") != expected_event_id
        ):
            raise InvalidEvaluationDataset(
                f"Log sample {event['sample'].id} lacks verified "
                "action-specific attack provenance"
            )
        return "verified_attack_run"

    @classmethod
    def _event_identity(cls, event):
        journal = event["journal"]
        cursor = journal.get("__CURSOR")
        if isinstance(cursor, str) and cursor:
            identity = f"cursor:{cursor}"
        else:
            event_id = event["parsed"].get("_splunk_event_id")
            if (
                not isinstance(event_id, str)
                or cls.EVENT_ID_PATTERN.fullmatch(event_id) is None
            ):
                raise InvalidEvaluationDataset(
                    f"Log sample {event['sample'].id} has no stable event identity"
                )
            identity = f"splunk:{event_id}"
        return f'{event["host"]}|{event["splunk_source"]}|{identity}'

    @classmethod
    def _validate_rule(cls, rule):
        if rule.rule_type != "SPL" or rule.status not in {
            "candidate",
            "approved",
            "active",
        }:
            raise InvalidEvaluationDataset(
                "Only a saved SPL candidate, approved, or active rule can be evaluated"
            )
        analysis = rule.analysis_result
        if not isinstance(analysis, dict):
            raise InvalidEvaluationDataset(
                "The AI rule has no stored analysis evidence"
            )
        validation = analysis.get("rule_validation")
        if (
            not isinstance(validation, dict)
            or validation.get("valid") is not True
            or validation.get("splunk_syntax_verified") is not True
            or validation.get("sample_event_matched") is not True
        ):
            raise InvalidEvaluationDataset(
                "The AI rule must first pass Splunk syntax and source-event validation"
            )

        phrase = validation.get("message_phrase")
        if not isinstance(phrase, str) or cls.SAFE_RULE_TEXT.fullmatch(phrase) is None:
            raise InvalidEvaluationDataset(
                "The AI rule has no safe validated message phrase"
            )

        source_id = rule.source_log_sample_id
        if source_id is None:
            raise InvalidEvaluationDataset(
                "The AI rule has no source event to exclude from its test split"
            )
        source = cls._load_lab_journal_sample(source_id)
        source["event_identity"] = cls._event_identity(source)
        if source["sample"].attack_run_id != rule.attack_run_id:
            raise InvalidEvaluationDataset(
                "The AI rule and its source event belong to different runs"
            )
        if phrase.casefold() not in source["message"].casefold():
            raise InvalidEvaluationDataset(
                "The saved rule phrase no longer matches its source log"
            )

        index_name = current_app.config.get("SPLUNK_INDEX", "fyp_security")
        if (
            not isinstance(index_name, str)
            or re.fullmatch(r"[A-Za-z0-9_-]+", index_name) is None
        ):
            raise InvalidEvaluationDataset("The configured Splunk index is invalid")
        expected_query = (
            f'search index={index_name} sourcetype=_json '
            f'source="{source["splunk_source"]}" '
            f'host="{source["host"]}" earliest=-7d "{phrase}"'
        )
        if rule.detection_query != expected_query:
            raise InvalidEvaluationDataset(
                "The stored AI rule differs from its validated search"
            )

        return source, phrase, index_name

    @classmethod
    def _split_by_attack_run(cls, groups, source_run_id):
        run_ids_by_label = {
            label: sorted(
                run_id
                for run_id, group in groups.items()
                if group["is_positive"] is label
            )
            for label in (False, True)
        }
        if any(
            len(run_ids) < cls.MIN_RUNS_PER_LABEL
            for run_ids in run_ids_by_label.values()
        ):
            raise InvalidEvaluationDataset(
                "The grouped train/test split requires at least "
                f"{cls.MIN_RUNS_PER_LABEL} independent attack and benign "
                "runs each"
            )

        run_count = len(groups)
        target_test_count = max(2, math.ceil(run_count * cls.TEST_FRACTION))
        target_test_count = min(target_test_count, run_count - 2)
        quotas = {
            label: max(
                1,
                math.floor(len(run_ids) * cls.TEST_FRACTION),
            )
            for label, run_ids in run_ids_by_label.items()
        }
        capacities = {
            label: len(run_ids) - 1
            for label, run_ids in run_ids_by_label.items()
        }

        while sum(quotas.values()) > target_test_count:
            reducible = [
                label for label in (False, True) if quotas[label] > 1
            ]
            if not reducible:
                raise InvalidEvaluationDataset(
                    "Unable to preserve both classes in the test split"
                )
            label = max(
                reducible,
                key=lambda item: (
                    quotas[item] - len(run_ids_by_label[item])
                    * cls.TEST_FRACTION
                ),
            )
            quotas[label] -= 1

        while sum(quotas.values()) < target_test_count:
            expandable = [
                label
                for label in (False, True)
                if quotas[label] < capacities[label]
            ]
            if not expandable:
                break
            label = max(
                expandable,
                key=lambda item: (
                    len(run_ids_by_label[item]) * cls.TEST_FRACTION
                    - quotas[item],
                    -int(item),
                ),
            )
            quotas[label] += 1

        test_run_ids = set()
        for label, run_ids in run_ids_by_label.items():
            candidates = [
                run_id for run_id in run_ids if run_id != source_run_id
            ]
            if quotas[label] > len(candidates):
                raise InvalidEvaluationDataset(
                    "The rule source run cannot be kept in the training split"
                )
            test_run_ids.update(candidates[-quotas[label]:])

        if source_run_id in test_run_ids:
            raise InvalidEvaluationDataset(
                "The source attack run cannot be part of the test split"
            )
        train_run_ids = set(groups) - test_run_ids
        return sorted(train_run_ids), sorted(test_run_ids)

    @classmethod
    def _build_run_queries(
        cls,
        index_name,
        host,
        search_expression,
        run,
        splunk_source,
    ):
        started_at = cls._as_utc(run.started_at, "Attack run start")
        completed_at = cls._as_utc(run.completed_at, "Attack run end")
        if completed_at <= started_at:
            raise InvalidEvaluationDataset(
                "Attack run end must be later than its start"
            )

        start_epoch = started_at.timestamp()
        end_epoch = completed_at.timestamp()
        time_bounds = (
            f"| where _time >= {start_epoch:.6f} "
            f"AND _time <= {end_epoch:.6f}"
        )
        search_base = (
            f"search index={index_name} sourcetype=_json "
            f'source="{splunk_source}" '
            f'host="{host}" earliest={math.floor(start_epoch)} '
            f"latest={math.floor(end_epoch) + 1}"
        )
        total_query = (
            f"{search_base} {time_bounds} | stats count AS event_count"
        )
        detection_query = (
            f"{search_base} {search_expression} {time_bounds} "
            "| stats count AS hit_count"
        )
        time_to_detect_query = (
            f"{search_base} {search_expression} {time_bounds} "
            "| stats min(_time) AS first_detection_time"
        )
        return (
            started_at,
            completed_at,
            total_query,
            detection_query,
            time_to_detect_query,
        )

    @classmethod
    def _load_baseline_catalog(cls, baseline_kind):
        catalog_path = BASELINE_RULE_CATALOGS[baseline_kind]
        try:
            catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise BaselineRuleConfigurationError(
                "A baseline rule catalog could not be loaded"
            ) from error

        if (
            not isinstance(catalog, dict)
            or catalog.get("format_version") != 1
            or not isinstance(catalog.get("rules"), dict)
        ):
            raise BaselineRuleConfigurationError(
                "A baseline rule catalog has an unsupported format"
            )

        rules = {}
        for technique_id, rule in catalog["rules"].items():
            if (
                not isinstance(technique_id, str)
                or re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", technique_id)
                is None
                or not isinstance(rule, dict)
                or rule.get("technique_id") != technique_id
            ):
                raise BaselineRuleConfigurationError(
                    "A baseline rule has an invalid technique mapping"
                )

            rule_name = rule.get("rule_name")
            match_mode = rule.get("match_mode")
            terms = rule.get("terms")
            if (
                not isinstance(rule_name, str)
                or not rule_name.strip()
                or match_mode not in {"all", "any"}
                or not isinstance(terms, list)
                or not terms
                or any(
                    not isinstance(term, str)
                    or SAFE_BASELINE_TERM.fullmatch(term) is None
                    for term in terms
                )
            ):
                raise BaselineRuleConfigurationError(
                    "A baseline rule has invalid search terms"
                )

            authoring_time = rule.get("authoring_time_seconds")
            if baseline_kind == "manual_rule" and authoring_time is not None:
                if (
                    isinstance(authoring_time, bool)
                    or not isinstance(authoring_time, (int, float))
                    or not math.isfinite(authoring_time)
                    or authoring_time < 0
                ):
                    raise BaselineRuleConfigurationError(
                        "A manual rule has an invalid authoring duration"
                    )

            operator = " OR " if match_mode == "any" else " "
            search_expression = "(" + operator.join(
                f'"{term}"' for term in terms
            ) + ")"
            rules[technique_id] = {
                "rule_name": rule_name.strip(),
                "search_expression": search_expression,
                "authoring_time_seconds": authoring_time,
                "source_file": catalog_path.name,
            }

        return rules

    @classmethod
    def _load_baseline_rules(cls):
        catalogs = {
            baseline_kind: cls._load_baseline_catalog(baseline_kind)
            for baseline_kind in BASELINE_RULE_CATALOGS
        }
        if set(catalogs["splunk_style_rule"]) != set(catalogs["manual_rule"]):
            raise BaselineRuleConfigurationError(
                "Baseline catalogs must cover the same techniques"
            )
        return catalogs

    @staticmethod
    def _build_baseline_rule_text(
        index_name,
        host,
        splunk_source,
        search_expression,
    ):
        return (
            f'search index={index_name} sourcetype=_json '
            f'source="{splunk_source}" host="{host}" '
            f"{search_expression}"
        )

    @classmethod
    def _evaluate_baseline_rule(
        cls,
        *,
        baseline_kind,
        rule,
        source,
        index_name,
        test_windows,
        groups,
        train_test_split,
    ):
        rule_text = cls._build_baseline_rule_text(
            index_name,
            source["host"],
            source["splunk_source"],
            rule["search_expression"],
        )
        true_positive = false_positive = true_negative = false_negative = 0
        detection_delays = []
        unmeasured_attack_windows = []
        baseline_windows = []

        for evaluation_window in test_windows:
            run_id = evaluation_window["attack_run_id"]
            group = groups[run_id]
            (
                started_at,
                completed_at,
                _total_query,
                detection_query,
                time_to_detect_query,
            ) = cls._build_run_queries(
                index_name,
                source["host"],
                rule["search_expression"],
                group["run"],
                source["splunk_source"],
            )
            total_count = evaluation_window["event_count"]
            hit_count = cls._execute_count_query(
                detection_query,
                "hit_count",
            )
            if hit_count > total_count:
                raise SplunkEvaluationError(
                    "Splunk baseline hit count exceeded the window event count"
                )

            detected = hit_count > 0
            if group["is_positive"]:
                true_positive += int(detected)
                false_negative += int(not detected)
            else:
                false_positive += int(detected)
                true_negative += int(not detected)

            baseline_window = {
                "attack_run_id": run_id,
                "label": evaluation_window["label"],
                "started_at": started_at.isoformat(),
                "completed_at": completed_at.isoformat(),
                "event_count": total_count,
                "hit_count": hit_count,
                "miss_count": total_count - hit_count,
                "detected": detected,
                "detection_query": detection_query,
            }
            if group["is_positive"]:
                first_detection_epoch = cls._execute_min_time_query(
                    time_to_detect_query,
                )
                if first_detection_epoch is None:
                    reason = (
                        "No event matched the baseline rule in this "
                        "attack window."
                        if hit_count == 0
                        else (
                            "Splunk reported baseline hits but returned no "
                            "minimum event timestamp."
                        )
                    )
                    delay_seconds = None
                    first_detection_timestamp = None
                    unmeasured_attack_windows.append({
                        "attack_run_id": run_id,
                        "reason": reason,
                    })
                else:
                    if hit_count == 0:
                        raise SplunkEvaluationError(
                            "Splunk returned a baseline timestamp without "
                            "a matching event count"
                        )
                    start_epoch = started_at.timestamp()
                    end_epoch = completed_at.timestamp()
                    if not start_epoch <= first_detection_epoch <= end_epoch:
                        raise SplunkEvaluationError(
                            "Splunk returned a baseline detection timestamp "
                            "outside the attack-run window"
                        )
                    delay_seconds = first_detection_epoch - start_epoch
                    first_detection_timestamp = datetime.fromtimestamp(
                        first_detection_epoch,
                        tz=timezone.utc,
                    ).isoformat()
                    detection_delays.append(delay_seconds)

                baseline_window.update({
                    "time_to_detect_query": time_to_detect_query,
                    "first_detection_timestamp": first_detection_timestamp,
                    "time_to_detect_seconds": delay_seconds,
                    "time_to_detect_unavailable_reason": reason
                    if first_detection_epoch is None
                    else None,
                })
            baseline_windows.append(baseline_window)

        metrics = cls._metrics(
            true_positive,
            false_positive,
            true_negative,
            false_negative,
        )
        mean_delay = (
            sum(detection_delays) / len(detection_delays)
            if detection_delays
            else None
        )
        speed_score = (
            max(0.0, 1.0 - mean_delay / cls.SPEED_REFERENCE_SECONDS)
            if mean_delay is not None
            else None
        )
        confidence_score = None
        if (
            speed_score is not None
            and metrics["recall"] is not None
            and metrics["false_positive_rate"] is not None
        ):
            confidence_score = (
                cls.CONFIDENCE_RECALL_WEIGHT * metrics["recall"]
                + cls.CONFIDENCE_SPECIFICITY_WEIGHT
                * (1.0 - metrics["false_positive_rate"])
                + cls.CONFIDENCE_SPEED_WEIGHT * speed_score
            )
        confusion_matrix = {
            "true_positive": true_positive,
            "false_positive": false_positive,
            "true_negative": true_negative,
            "false_negative": false_negative,
        }
        comparison_details = {
            "baseline_kind": baseline_kind,
            "rule_source": rule["source_file"],
            "rule_text": rule_text,
            "technique_id": source["run"].technique_id,
            "evaluation_method": "splunk_rest_attack_run_window_holdout",
            "evaluation_scope": "attack_run_grouped_train_test",
            "generalization_claim": False,
            "windows": baseline_windows,
            "confusion_matrix": confusion_matrix,
            "metrics": metrics,
            "detection_delay": {
                "mean_seconds": mean_delay,
                "measured_attack_windows": len(detection_delays),
                "unmeasured_windows": unmeasured_attack_windows,
                "unavailable_reason": (
                    None
                    if mean_delay is not None
                    else (
                        "No attack test window returned a matching event "
                        "timestamp."
                    )
                ),
            },
            "confidence_score": {
                "value": confidence_score,
                "measured": confidence_score is not None,
                "unavailable_reason": (
                    None
                    if confidence_score is not None
                    else (
                        "A measured attack-window detection delay is required."
                    )
                ),
            },
            "train_test_split": train_test_split,
        }
        if baseline_kind == "manual_rule":
            comparison_details["manual_authoring_time_seconds"] = (
                rule["authoring_time_seconds"]
            )

        return {
            "baseline_rule_name": rule["rule_name"],
            "baseline_detection_query": rule_text,
            "baseline_detection_rate": metrics["recall"] or 0.0,
            "baseline_false_positive_rate": (
                metrics["false_positive_rate"] or 0.0
            ),
            "baseline_time_to_detect": mean_delay,
            "baseline_confidence_score": confidence_score,
            "comparison_details": comparison_details,
        }

    @classmethod
    def _execute_single_result_query(cls, query):
        try:
            job = SplunkService.create_search_job(query)
            sid = job.get("sid") if isinstance(job, dict) else None
            if not isinstance(sid, str) or not sid:
                raise SplunkEvaluationError(
                    "Splunk did not return an evaluation search ID"
                )

            timeout = current_app.config.get(
                "SPLUNK_EVALUATION_TIMEOUT_SECONDS",
                60,
            )
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, int)
                or timeout <= 0
            ):
                raise SplunkEvaluationError(
                    "The Splunk evaluation timeout is invalid"
                )

            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                status = SplunkService.get_search_job(sid)
                if not isinstance(status, dict):
                    raise SplunkEvaluationError(
                        "Splunk returned an invalid evaluation job status"
                    )
                dispatch_state = str(
                    status.get("dispatch_state", "")
                ).upper()
                if dispatch_state in {"FAILED", "ERROR", "CANCELED", "CANCELLED"}:
                    raise SplunkEvaluationError(
                        "Splunk failed to execute an evaluation search"
                    )
                is_done = status.get("is_done")
                if is_done is True or str(is_done).lower() in {"1", "true"}:
                    break
                time.sleep(0.25)
            else:
                raise SplunkEvaluationError(
                    "A Splunk evaluation search timed out"
                )

            results = SplunkService.get_search_results(sid, count=10)
        except SplunkEvaluationError:
            raise
        except (
            KeyError,
            requests.RequestException,
            RuntimeError,
            ValueError,
        ) as error:
            raise SplunkEvaluationError(
                "Splunk could not execute an evaluation search"
            ) from error

        if not isinstance(results, list):
            raise SplunkEvaluationError(
                "Splunk returned an invalid result for evaluation"
            )
        if not results:
            return None
        if len(results) != 1 or not isinstance(results[0], dict):
            raise SplunkEvaluationError(
                "Splunk returned an invalid result for evaluation"
            )
        return results[0]

    @classmethod
    def _execute_count_query(cls, query, result_field):
        result = cls._execute_single_result_query(query)
        if result is None:
            raise SplunkEvaluationError(
                "Splunk returned an invalid count result for evaluation"
            )
        value = result.get(result_field)
        if isinstance(value, bool):
            raise SplunkEvaluationError(
                "Splunk returned a non-integer evaluation count"
            )
        if isinstance(value, int):
            count = value
        elif isinstance(value, str) and value.isdecimal():
            count = int(value)
        else:
            raise SplunkEvaluationError(
                "Splunk returned a non-integer evaluation count"
            )
        if count < 0:
            raise SplunkEvaluationError(
                "Splunk returned a negative evaluation count"
            )
        return count

    @classmethod
    def _execute_min_time_query(cls, query):
        result = cls._execute_single_result_query(query)
        if result is None:
            return None

        value = result.get("first_detection_time")
        if value is None or (
            isinstance(value, str) and not value.strip()
        ):
            return None
        if isinstance(value, bool):
            raise SplunkEvaluationError(
                "Splunk returned an invalid first-detection timestamp"
            )
        try:
            timestamp = float(value)
        except (TypeError, ValueError) as error:
            raise SplunkEvaluationError(
                "Splunk returned an invalid first-detection timestamp"
            ) from error
        if not math.isfinite(timestamp):
            raise SplunkEvaluationError(
                "Splunk returned a non-finite first-detection timestamp"
            )
        return timestamp

    @classmethod
    def evaluate_labeled_rule(cls, rule_id, labeled_events):
        if (
            isinstance(rule_id, bool)
            or not isinstance(rule_id, int)
            or rule_id <= 0
        ):
            raise InvalidEvaluationDataset("ai_rule_id must be a positive integer")
        if not isinstance(labeled_events, list) or not labeled_events:
            raise InvalidEvaluationDataset(
                "At least one explicitly labeled lab journal sample is required"
            )

        rule = db.session.get(AIRule, rule_id)
        if rule is None:
            raise LookupError("AI rule not found")
        source, phrase, index_name = cls._validate_rule(rule)

        seen_ids = set()
        seen_event_identities = set()
        seen_event_hashes = set()
        groups = {}
        labels = []
        for item in labeled_events:
            if not isinstance(item, dict):
                raise InvalidEvaluationDataset(
                    "Each labeled event must be a JSON object"
                )
            sample_id = item.get("log_sample_id")
            label = item.get("is_positive")
            reason = item.get("label_reason")
            if (
                isinstance(sample_id, bool)
                or not isinstance(sample_id, int)
                or sample_id <= 0
            ):
                raise InvalidEvaluationDataset(
                    "Each log_sample_id must be a positive integer"
                )
            if sample_id in seen_ids:
                raise InvalidEvaluationDataset(
                    "A log sample may appear only once in the evaluation"
                )
            seen_ids.add(sample_id)
            if not isinstance(label, bool):
                raise InvalidEvaluationDataset(
                    "Each is_positive label must be a boolean"
                )
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
                raise InvalidEvaluationDataset(
                    "Each label_reason must contain 1 to 500 characters"
                )

            event = cls._load_lab_journal_sample(sample_id)
            provenance = cls._validated_ground_truth(event)
            if label != (provenance == "verified_attack_run"):
                raise InvalidEvaluationDataset(
                    f"Log sample {sample_id} label conflicts with its "
                    "verified run provenance"
                )
            if event["system"].id != source["system"].id:
                raise InvalidEvaluationDataset(
                    "All evaluation runs must belong to the rule's lab system"
                )
            if event["host"] != source["host"]:
                raise InvalidEvaluationDataset(
                    "All evaluation runs must use the rule's validated host"
                )
            if (
                event["systemd_unit"],
                event["splunk_source"],
            ) != (
                source["systemd_unit"],
                source["splunk_source"],
            ):
                raise InvalidEvaluationDataset(
                    "All evaluation samples must use the same supported "
                    "journal unit/source pair as the rule"
                )
            run = event["run"]
            if (
                run.execution_status != "completed"
                or run.started_at is None
                or run.completed_at is None
            ):
                raise InvalidEvaluationDataset(
                    f"Attack run {run.id} must be completed and timestamped"
                )
            started_at = cls._as_utc(run.started_at, "Attack run start")
            completed_at = cls._as_utc(run.completed_at, "Attack run end")
            event_timestamp = cls._as_utc(
                event["timestamp"],
                f"Log sample {sample_id} timestamp",
            )
            if (
                completed_at <= started_at
                or event_timestamp < started_at
                or event_timestamp > completed_at
            ):
                raise InvalidEvaluationDataset(
                    f"Log sample {sample_id} falls outside its attack-run window"
                )
            event_identity = cls._event_identity(event)
            if event_identity in seen_event_identities:
                raise InvalidEvaluationDataset(
                    f"Duplicate source event in labeled samples: {event_identity}"
                )
            seen_event_identities.add(event_identity)
            event_content = json.dumps(
                {
                    "host": event["host"],
                    "source": event["splunk_source"],
                    "timestamp": event_timestamp.isoformat(),
                    "journal_event": event["journal"],
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            event_sha256 = hashlib.sha256(
                event_content.encode("utf-8")
            ).hexdigest()
            if event_sha256 in seen_event_hashes:
                raise InvalidEvaluationDataset(
                    f"Duplicate journal event content in labeled samples: "
                    f"{event_sha256}"
                )
            seen_event_hashes.add(event_sha256)

            group = groups.setdefault(run.id, {
                "run": run,
                "is_positive": label,
                "events": [],
            })
            if group["is_positive"] is not label:
                raise InvalidEvaluationDataset(
                    "All samples in an attack run must have the same label"
                )
            group["events"].append({
                "sample_id": sample_id,
                "is_positive": label,
                "label_reason": reason.strip(),
                "event_identity": event_identity,
                "event_sha256": event_sha256,
                "ground_truth_provenance": provenance,
            })
            labels.append({
                "log_sample_id": sample_id,
                "attack_run_id": run.id,
                "is_positive": label,
                "label_reason": reason.strip(),
                "event_identity": event_identity,
                "event_sha256": event_sha256,
                "ground_truth_provenance": provenance,
            })

        source_group = groups.get(source["run"].id)
        if (
            source_group is None
            or not source_group["is_positive"]
            or source["sample"].id not in {
                event["sample_id"] for event in source_group["events"]
            }
        ):
            raise InvalidEvaluationDataset(
                "Include the rule's source event in the labeled training data; "
                "it will not be evaluated"
            )

        for group in groups.values():
            group["started_at"] = cls._as_utc(
                group["run"].started_at,
                "Attack run start",
            )
            group["completed_at"] = cls._as_utc(
                group["run"].completed_at,
                "Attack run end",
            )
        chronological_groups = sorted(
            groups.values(),
            key=lambda group: group["started_at"],
        )
        for previous, following in zip(
            chronological_groups,
            chronological_groups[1:],
        ):
            if previous["completed_at"] >= following["started_at"]:
                raise InvalidEvaluationDataset(
                    "Labeled attack-run time windows must not overlap"
                )

        train_run_ids, test_run_ids = cls._split_by_attack_run(
            groups,
            source["run"].id,
        )
        baseline_catalogs = cls._load_baseline_rules()
        source_technique_id = source["run"].technique_id
        if source_technique_id in baseline_catalogs["splunk_style_rule"]:
            positive_techniques = {
                groups[run_id]["run"].technique_id
                for run_id, group in groups.items()
                if group["is_positive"]
            }
            if positive_techniques != {source_technique_id}:
                raise InvalidEvaluationDataset(
                    "Per-technique baseline evaluation requires all "
                    "positive attack runs to use the source technique"
                )
        test_event_identities = {
            event["event_identity"]
            for run_id in test_run_ids
            for event in groups[run_id]["events"]
        }
        if (
            source["sample"].id in {
                event["sample_id"]
                for run_id in test_run_ids
                for event in groups[run_id]["events"]
            }
            or source["event_identity"] in test_event_identities
        ):
            raise InvalidEvaluationDataset(
                "The rule source event cannot be part of the test set"
            )

        true_positive = false_positive = true_negative = false_negative = 0
        time_to_detect_values = []
        time_to_detect_missing_windows = []
        test_windows = []
        for run_id in test_run_ids:
            group = groups[run_id]
            run = group["run"]
            (
                started_at,
                completed_at,
                total_query,
                detection_query,
                time_to_detect_query,
            ) = cls._build_run_queries(
                index_name,
                source["host"],
                f'"{phrase}"',
                run,
                source["splunk_source"],
            )
            total_count = cls._execute_count_query(
                total_query,
                "event_count",
            )
            hit_count = cls._execute_count_query(
                detection_query,
                "hit_count",
            )
            if total_count == 0:
                raise InvalidEvaluationDataset(
                    f"Splunk returned no journal events for test attack run {run_id}"
                )
            if hit_count > total_count:
                raise SplunkEvaluationError(
                    f"Splunk hit count exceeded event count for attack run {run_id}"
                )

            detected = hit_count > 0
            if group["is_positive"]:
                true_positive += int(detected)
                false_negative += int(not detected)
            else:
                false_positive += int(detected)
                true_negative += int(not detected)

            test_window = {
                "attack_run_id": run_id,
                "label": "attack" if group["is_positive"] else "benign",
                "started_at": started_at.isoformat(),
                "completed_at": completed_at.isoformat(),
                "total_query": total_query,
                "detection_query": detection_query,
                "event_count": total_count,
                "hit_count": hit_count,
                "miss_count": total_count - hit_count,
                "detected": detected,
            }
            if group["is_positive"]:
                first_detection_epoch = cls._execute_min_time_query(
                    time_to_detect_query,
                )
                if first_detection_epoch is None:
                    time_to_detect_seconds = None
                    if hit_count == 0:
                        reason = (
                            "No event matched the rule phrase in this "
                            "attack window."
                        )
                    else:
                        reason = (
                            "Splunk reported rule hits but returned no "
                            "minimum event timestamp."
                        )
                    time_to_detect_missing_windows.append({
                        "attack_run_id": run_id,
                        "reason": reason,
                    })
                    first_detection_timestamp = None
                else:
                    if hit_count == 0:
                        raise SplunkEvaluationError(
                            "Splunk returned a detection timestamp without "
                            "a matching event count"
                        )
                    start_epoch = started_at.timestamp()
                    end_epoch = completed_at.timestamp()
                    if not start_epoch <= first_detection_epoch <= end_epoch:
                        raise SplunkEvaluationError(
                            "Splunk returned a first-detection timestamp "
                            "outside the attack-run window"
                        )
                    time_to_detect_seconds = (
                        first_detection_epoch - start_epoch
                    )
                    time_to_detect_values.append(time_to_detect_seconds)
                    first_detection_timestamp = datetime.fromtimestamp(
                        first_detection_epoch,
                        tz=timezone.utc,
                    ).isoformat()

                test_window.update({
                    "time_to_detect_query": time_to_detect_query,
                    "first_detection_timestamp": first_detection_timestamp,
                    "time_to_detect_seconds": time_to_detect_seconds,
                    "time_to_detect_unavailable_reason": reason
                    if first_detection_epoch is None
                    else None,
                })
            test_windows.append(test_window)

        positive_count = true_positive + false_negative
        negative_count = false_positive + true_negative
        if positive_count == 0 or negative_count == 0:
            raise InvalidEvaluationDataset(
                "The held-out attack-run split must contain attack and benign runs"
            )

        attack_test_window_count = sum(
            1
            for run_id in test_run_ids
            if groups[run_id]["is_positive"]
        )
        mean_time_to_detect = (
            sum(time_to_detect_values) / len(time_to_detect_values)
            if time_to_detect_values
            else None
        )
        speed_score = (
            max(
                0.0,
                1.0 - mean_time_to_detect / cls.SPEED_REFERENCE_SECONDS,
            )
            if mean_time_to_detect is not None
            else None
        )
        metrics = cls._metrics(
            true_positive,
            false_positive,
            true_negative,
            false_negative,
        )
        confidence_score = None
        if (
            speed_score is not None
            and metrics["recall"] is not None
            and metrics["false_positive_rate"] is not None
        ):
            confidence_score = (
                cls.CONFIDENCE_RECALL_WEIGHT * metrics["recall"]
                + cls.CONFIDENCE_SPECIFICITY_WEIGHT
                * (1.0 - metrics["false_positive_rate"])
                + cls.CONFIDENCE_SPEED_WEIGHT * speed_score
            )
        time_to_detect_unavailable_reason = None
        if mean_time_to_detect is None:
            time_to_detect_unavailable_reason = (
                "No attack test window returned a matching event timestamp."
                if attack_test_window_count
                else "There were no attack test windows."
            )
        confidence_unavailable_reason = (
            None
            if confidence_score is not None
            else (
                "The weighted score requires recall, false-positive rate, "
                "and at least one attack-window detection timestamp."
            )
        )
        baseline_metrics = cls._metrics(
            0,
            0,
            negative_count,
            positive_count,
        )
        confusion_matrix = {
            "true_positive": true_positive,
            "false_positive": false_positive,
            "true_negative": true_negative,
            "false_negative": false_negative,
        }
        baseline_confusion = {
            "true_positive": 0,
            "false_positive": 0,
            "true_negative": negative_count,
            "false_negative": positive_count,
        }
        train_sample_ids = sorted(
            event["sample_id"]
            for run_id in train_run_ids
            for event in groups[run_id]["events"]
        )
        test_sample_ids = sorted(
            event["sample_id"]
            for run_id in test_run_ids
            for event in groups[run_id]["events"]
        )
        details = {
            "evaluation_method": "splunk_rest_attack_run_window_holdout",
            "evaluation_scope": "attack_run_grouped_train_test",
            "generalization_claim": False,
            "actual_lab_events": True,
            "test_only": False,
            "ground_truth": (
                "Explicit attack/benign labels assigned consistently per "
                "completed attack run"
            ),
            "train_test_split": {
                "strategy": "stratified_attack_run_group_split",
                "requested_train_fraction": cls.TRAIN_FRACTION,
                "requested_test_fraction": cls.TEST_FRACTION,
                "actual_train_fraction": (
                    len(train_run_ids) / len(groups)
                ),
                "actual_test_fraction": len(test_run_ids) / len(groups),
                "train_attack_run_ids": train_run_ids,
                "test_attack_run_ids": test_run_ids,
                "train_sample_ids": train_sample_ids,
                "test_sample_ids": test_sample_ids,
                "source_attack_run_id": source["run"].id,
                "source_log_sample_id": source["sample"].id,
                "source_event_in_test_set": False,
                "rule_model_retrained": False,
            },
            "rule_query": rule.detection_query,
            "windows": test_windows,
            "labels": labels,
            "dataset_manifest": {
                "format": "infrasecure.database_labeled_events.v1",
                "source": "database:log_samples",
                "event_count": len(labels),
                "attack_run_ids": sorted(groups),
                "sample_ids": sorted(seen_ids),
                "sha256": hashlib.sha256(
                    json.dumps(
                        sorted(
                            labels,
                            key=lambda item: item["log_sample_id"],
                        ),
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest(),
            },
            "confusion_matrix": confusion_matrix,
            "metrics": metrics,
            "time_to_detect": {
                "mean_seconds": mean_time_to_detect,
                "attack_test_windows": attack_test_window_count,
                "measured_attack_windows": len(time_to_detect_values),
                "unmeasured_windows": time_to_detect_missing_windows,
                "unavailable_reason": time_to_detect_unavailable_reason,
            },
            "time_to_detect_measured": mean_time_to_detect is not None,
            "confidence_score": {
                "value": confidence_score,
                "formula": (
                    "0.5 * recall + 0.3 * (1 - false_positive_rate) "
                    "+ 0.2 * speed_score"
                ),
                "weights": {
                    "recall": cls.CONFIDENCE_RECALL_WEIGHT,
                    "specificity": cls.CONFIDENCE_SPECIFICITY_WEIGHT,
                    "speed": cls.CONFIDENCE_SPEED_WEIGHT,
                },
                "speed_score": speed_score,
                "speed_reference_seconds": cls.SPEED_REFERENCE_SECONDS,
                "inputs": {
                    "recall": metrics["recall"],
                    "false_positive_rate": metrics["false_positive_rate"],
                    "mean_time_to_detect_seconds": mean_time_to_detect,
                },
                "unavailable_reason": confidence_unavailable_reason,
            },
            "confidence_score_measured": confidence_score is not None,
            "always_negative_sanity_check": {
                "name": "No-alert baseline (always negative)",
                "role": "sanity_check_only",
                "confusion_matrix": baseline_confusion,
                "metrics": baseline_metrics,
            },
        }

        baseline_results = []
        for baseline_kind, rules in baseline_catalogs.items():
            rule_config = rules.get(source_technique_id)
            if rule_config is None:
                continue
            baseline_results.append(cls._evaluate_baseline_rule(
                baseline_kind=baseline_kind,
                rule=rule_config,
                source=source,
                index_name=index_name,
                test_windows=test_windows,
                groups=groups,
                train_test_split=details["train_test_split"],
            ))
        details["baseline_comparison_status"] = (
            "completed"
            if len(baseline_results) == 2
            else "unavailable_for_source_technique"
        )
        if len(baseline_results) != 2:
            details["baseline_comparison_unavailable_reason"] = (
                "No paired per-technique baseline rules are configured "
                "for the source technique."
            )

        evaluated_at = datetime.now(timezone.utc)
        evaluation = Evaluation(
            attack_run_id=rule.attack_run_id,
            ai_rule_id=rule.id,
            detection_success=true_positive > 0,
            detection_rate=metrics["recall"] or 0.0,
            false_positive_rate=metrics["false_positive_rate"] or 0.0,
            time_to_detect=mean_time_to_detect,
            confidence_score=confidence_score,
            evaluation_status="completed",
            evaluation_details=details,
            evaluated_at=evaluated_at,
        )
        db.session.add(evaluation)
        db.session.flush()

        baseline_comparisons = []
        for baseline_result in baseline_results:
            comparison = BaselineComparison(
                evaluation_id=evaluation.id,
                **baseline_result,
                compared_at=evaluated_at,
            )
            comparison.detection_rate_difference = (
                evaluation.detection_rate
                - comparison.baseline_detection_rate
            )
            comparison.false_positive_rate_difference = (
                evaluation.false_positive_rate
                - comparison.baseline_false_positive_rate
            )
            comparison.time_to_detect_difference = (
                evaluation.time_to_detect
                - comparison.baseline_time_to_detect
                if evaluation.time_to_detect is not None
                and comparison.baseline_time_to_detect is not None
                else None
            )
            db.session.add(comparison)
            baseline_comparisons.append(comparison)

        db.session.commit()
        return evaluation, baseline_comparisons
