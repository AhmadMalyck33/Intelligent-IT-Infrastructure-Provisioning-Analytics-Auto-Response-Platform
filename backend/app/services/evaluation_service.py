import ipaddress
import re
from datetime import datetime, timedelta, timezone

from flask import current_app

from app.extensions import db
from app.models import (
    AIRule,
    AttackRun,
    BaselineComparison,
    Evaluation,
    LogSample,
    System,
)


class InvalidEvaluationDataset(ValueError):
    """Raised when labeled evaluation evidence is invalid or insufficient."""


class EvaluationWorkflowService:
    SAFE_RULE_TEXT = re.compile(r"^[A-Za-z _-]{4,32}$")
    SAFE_HOST = re.compile(r"^[A-Za-z0-9._-]{1,253}$")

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
        except (TypeError, ValueError) as error:
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} has no valid system IP"
            ) from error
        if not address.is_private:
            raise InvalidEvaluationDataset(
                f"Log sample {sample_id} is not from a private lab address"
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

        return {
            "sample": sample,
            "parsed": parsed,
            "journal": journal,
            "message": message,
            "host": host,
            "systemd_unit": journal.get("_SYSTEMD_UNIT"),
            "timestamp": sample.timestamp,
        }

    @classmethod
    def _validate_rule(cls, rule):
        if rule.rule_type != "SPL" or rule.status not in {"candidate", "active"}:
            raise InvalidEvaluationDataset(
                "Only a saved SPL candidate or active rule can be evaluated"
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
        source = cls._load_lab_journal_sample(source_id)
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
            'source="systemd:journal:ssh" '
            f'host="{source["host"]}" earliest=-7d "{phrase}"'
        )
        if rule.detection_query != expected_query:
            raise InvalidEvaluationDataset(
                "The stored AI rule differs from its validated search"
            )

        return source, phrase

    @classmethod
    def evaluate_labeled_rule(cls, rule_id, labeled_events):
        if (
            isinstance(rule_id, bool)
            or not isinstance(rule_id, int)
            or rule_id <= 0
        ):
            raise InvalidEvaluationDataset("ai_rule_id must be a positive integer")
        if not isinstance(labeled_events, list) or len(labeled_events) < 2:
            raise InvalidEvaluationDataset(
                "At least two explicitly labeled log samples are required"
            )

        rule = db.session.get(AIRule, rule_id)
        if rule is None:
            raise LookupError("AI rule not found")
        source, phrase = cls._validate_rule(rule)

        seen_ids = set()
        labels = []
        true_positive = false_positive = true_negative = false_negative = 0
        positive_count = negative_count = 0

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
            if label:
                positive_count += 1
            else:
                negative_count += 1

            event = cls._load_lab_journal_sample(sample_id)
            event_timestamp = event["timestamp"]
            if (
                event_timestamp is not None
                and event_timestamp.tzinfo is None
            ):
                event_timestamp = event_timestamp.replace(tzinfo=timezone.utc)
            within_search_window = (
                event_timestamp is not None
                and event_timestamp >= (
                    datetime.now(timezone.utc) - timedelta(days=7)
                )
            )
            predicted = (
                within_search_window
                and event["systemd_unit"] == "ssh.service"
                and event["host"] == source["host"]
                and phrase.casefold() in event["message"].casefold()
            )

            if label and predicted:
                true_positive += 1
            elif label:
                false_negative += 1
            elif predicted:
                false_positive += 1
            else:
                true_negative += 1

            labels.append({
                "log_sample_id": sample_id,
                "is_positive": label,
                "predicted_positive": predicted,
                "label_reason": reason.strip(),
                "event_type": event["sample"].event_type,
                "simulation_type": event["parsed"].get("simulation_type"),
            })

        if positive_count == 0 or negative_count == 0:
            raise InvalidEvaluationDataset(
                "The labeled dataset must include both positive and negative events"
            )

        metrics = cls._metrics(
            true_positive,
            false_positive,
            true_negative,
            false_negative,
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
        evaluation_scope = (
            "in_sample_smoke_test"
            if rule.source_log_sample_id in seen_ids
            else "labeled_holdout_smoke_test"
        )
        details = {
            "evaluation_method": "validated_spl_filter_replayed_on_labeled_journal_samples",
            "evaluation_scope": evaluation_scope,
            "generalization_claim": False,
            "actual_lab_events": True,
            "test_only": False,
            "ground_truth": "Explicit per-event labels and reasons supplied to this evaluation",
            "labels": labels,
            "confusion_matrix": confusion_matrix,
            "metrics": metrics,
            "confidence_score_measured": False,
            "time_to_detect_measured": False,
            "baseline": {
                "name": "No-alert baseline (always negative)",
                "confusion_matrix": baseline_confusion,
                "metrics": baseline_metrics,
            },
        }

        evaluated_at = datetime.now(timezone.utc)
        evaluation = Evaluation(
            attack_run_id=rule.attack_run_id,
            ai_rule_id=rule.id,
            detection_success=true_positive > 0,
            detection_rate=metrics["recall"] or 0.0,
            false_positive_rate=metrics["false_positive_rate"] or 0.0,
            time_to_detect=None,
            confidence_score=0.0,
            evaluation_status="completed",
            evaluation_details=details,
            evaluated_at=evaluated_at,
        )
        db.session.add(evaluation)
        db.session.flush()

        baseline_comparison = BaselineComparison(
            evaluation_id=evaluation.id,
            baseline_rule_name="No-alert baseline (always negative)",
            baseline_detection_query=None,
            baseline_detection_rate=baseline_metrics["recall"] or 0.0,
            baseline_false_positive_rate=(
                baseline_metrics["false_positive_rate"] or 0.0
            ),
            baseline_time_to_detect=None,
            baseline_confidence_score=0.0,
            detection_rate_difference=(
                metrics["recall"] or 0.0
            ) - (baseline_metrics["recall"] or 0.0),
            false_positive_rate_difference=(
                metrics["false_positive_rate"] or 0.0
            ) - (baseline_metrics["false_positive_rate"] or 0.0),
            time_to_detect_difference=None,
            comparison_details={
                "evaluation_scope": evaluation_scope,
                "generalization_claim": False,
                "evaluated_confusion_matrix": confusion_matrix,
                "evaluated_metrics": metrics,
                "baseline_confusion_matrix": baseline_confusion,
                "baseline_metrics": baseline_metrics,
                "confidence_score_measured": False,
            },
            compared_at=evaluated_at,
        )
        db.session.add(baseline_comparison)
        db.session.commit()
        return evaluation, baseline_comparison
