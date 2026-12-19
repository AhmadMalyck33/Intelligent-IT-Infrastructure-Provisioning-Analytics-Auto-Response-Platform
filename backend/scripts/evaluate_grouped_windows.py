#!/usr/bin/env python3
"""Evaluate saved SPL rules on held-out, run-grouped exported windows."""

import argparse
import csv
import json
import math
import random
import re
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace


BACKEND_PATH = Path(__file__).resolve().parents[1]
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from app import create_app
from app.models import AIRule
from app.services.evaluation_service import (
    EvaluationWorkflowService,
    InvalidEvaluationDataset,
    SplunkEvaluationError,
)
from training.dataset_provenance import (
    DEFAULT_MANIFEST_PATH,
    dataset_references,
    sha256_file,
)


MIN_RUNS_PER_LABEL = 5
DEFAULT_BOOTSTRAP_REPLICATES = 2000
REQUIRED_FIELDS = {
    "window_id",
    "group_id",
    "run_id",
    "host",
    "event_host",
    "source",
    "journal_unit",
    "journal_facility",
    "event_id",
    "raw_event_text",
    "label",
    "provenance",
    "ground_truth_provenance",
    "scenario_markers",
    "host_catalog",
    "scenario_marker_catalog",
    "window_started_at",
    "window_completed_at",
    "leakage_flags",
}
TECHNIQUE_PATTERN = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?\Z", re.IGNORECASE)
REPORT_FIELDS = (
    "scope",
    "technique_id",
    "detector",
    "status",
    "reason",
    "dataset_validation_status",
    "dataset_id",
    "dataset_source",
    "dataset_path",
    "dataset_sha256",
    "dataset_manifest_path",
    "dataset_manifest_sha256",
    "metric_unit",
    "rule_id",
    "rule_text",
    "manual_authoring_time_seconds",
    "host",
    "source",
    "minimum_runs_per_label",
    "attack_runs",
    "benign_runs",
    "train_runs",
    "train_attack_run_ids",
    "train_benign_run_ids",
    "test_attack_runs",
    "test_benign_runs",
    "test_attack_run_ids",
    "test_benign_run_ids",
    "test_windows_json",
    "source_run_id",
    "TP",
    "FP",
    "TN",
    "FN",
    "recall",
    "recall_ci_lower",
    "recall_ci_upper",
    "false_positive_rate",
    "fpr_ci_lower",
    "fpr_ci_upper",
    "mean_detection_delay_seconds",
    "delay_ci_lower",
    "delay_ci_upper",
    "measured_detection_delays",
    "unmeasured_detection_delay_windows",
)
DETECTORS = (
    "ai_rule",
    "splunk_style_rule",
    "manual_rule",
    "always_negative_sanity_check",
)


class GroupedEvaluationError(RuntimeError):
    """Raised when grouped windows or saved rules cannot be evaluated safely."""


def parse_positive_integer(value):
    try:
        parsed = int(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate validated AI, Splunk-style, and manual SPL rules on "
            "held-out AttackRun-grouped JSONL windows."
        )
    )
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
        help="dataset manifest containing the input JSONL file",
    )
    parser.add_argument(
        "--bootstrap-replicates",
        type=parse_positive_integer,
        default=DEFAULT_BOOTSTRAP_REPLICATES,
        help="run-group bootstrap replicates (minimum 100; default: 2000)",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="validate inputs and saved rules without querying Splunk",
    )
    return parser


def _parse_aware_timestamp(value, field, line_number):
    if not isinstance(value, str) or not value:
        raise GroupedEvaluationError(
            f"Missing {field} at export line {line_number}"
        )
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise GroupedEvaluationError(
            f"Invalid {field} at export line {line_number}"
        ) from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GroupedEvaluationError(
            f"{field} must include a timezone at export line {line_number}"
        )
    return parsed.astimezone(timezone.utc)


def _positive_run_id(value, field, line_number):
    if isinstance(value, bool):
        raise GroupedEvaluationError(
            f"Invalid {field} at export line {line_number}"
        )
    try:
        parsed = int(value)
    except (TypeError, ValueError) as error:
        raise GroupedEvaluationError(
            f"Invalid {field} at export line {line_number}"
        ) from error
    if parsed < 1 or str(parsed) != str(value):
        raise GroupedEvaluationError(
            f"Invalid {field} at export line {line_number}"
        )
    return parsed


def load_grouped_windows(path):
    if not path.is_file():
        raise GroupedEvaluationError(f"Grouped export not found: {path}")

    groups = {}
    seen_events = set()
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise GroupedEvaluationError(
                    f"Invalid export JSON at line {line_number}"
                ) from error
            if not isinstance(row, dict) or set(row) != REQUIRED_FIELDS:
                raise GroupedEvaluationError(
                    f"Unexpected grouped export schema at line {line_number}"
                )

            run_id = _positive_run_id(row["run_id"], "run_id", line_number)
            group_id = _positive_run_id(row["group_id"], "group_id", line_number)
            if run_id != group_id or row["window_id"] != f"window-{run_id}":
                raise GroupedEvaluationError(
                    f"Inconsistent run/window identifiers at export line {line_number}"
                )
            label = row["label"]
            expected_provenance = {
                "attack": "attack_run",
                "benign": "benign_workload_run",
            }.get(label)
            if expected_provenance is None or row["provenance"] != expected_provenance:
                raise GroupedEvaluationError(
                    f"Inconsistent label provenance at export line {line_number}"
                )
            ground_truth = row["ground_truth_provenance"]
            if not isinstance(ground_truth, dict):
                raise GroupedEvaluationError(
                    f"Missing ground-truth provenance at export line {line_number}"
                )
            evidence_sample_ids = ground_truth.get("evidence_sample_ids")
            valid_sample_ids = (
                isinstance(evidence_sample_ids, list)
                and bool(evidence_sample_ids)
                and all(
                    isinstance(sample_id, int)
                    and not isinstance(sample_id, bool)
                    and sample_id > 0
                    for sample_id in evidence_sample_ids
                )
                and len(evidence_sample_ids) == len(set(evidence_sample_ids))
            )
            if label == "attack":
                valid_ground_truth = (
                    set(ground_truth) == {
                        "kind",
                        "execution_status",
                        "evidence_status",
                        "technique_id",
                        "execution_id",
                        "evidence_verification",
                        "evidence_sample_ids",
                    }
                    and ground_truth.get("kind") == "verified_attack_run"
                    and ground_truth.get("execution_status") == "completed"
                    and ground_truth.get("evidence_status") == "verified"
                    and ground_truth.get("evidence_verification")
                    == "action_specific"
                    and isinstance(ground_truth.get("execution_id"), str)
                    and re.fullmatch(
                        r"[0-9a-f]{32}",
                        ground_truth["execution_id"],
                    ) is not None
                    and isinstance(row.get("scenario_markers"), list)
                    and ground_truth.get("technique_id") in {
                        marker.upper()
                        for marker in row["scenario_markers"]
                        if isinstance(marker, str)
                        and TECHNIQUE_PATTERN.fullmatch(marker)
                    }
                )
            else:
                valid_ground_truth = (
                    set(ground_truth) == {
                        "kind",
                        "technique_id",
                        "test_name",
                        "workload_id",
                        "evidence_sample_ids",
                    }
                    and ground_truth.get("kind") == "benign_workload_run"
                    and ground_truth.get("technique_id") == "BENIGN"
                    and ground_truth.get("test_name")
                    == "benign_admin_workload"
                    and isinstance(ground_truth.get("workload_id"), str)
                    and re.fullmatch(
                        r"[0-9a-f]{32}",
                        ground_truth["workload_id"],
                    ) is not None
                )
            if not valid_sample_ids or not valid_ground_truth:
                raise GroupedEvaluationError(
                    f"Invalid ground-truth evidence at export line {line_number}"
                )
            if (
                not isinstance(row["host"], str)
                or not row["host"].strip()
                or not isinstance(row["source"], str)
                or not row["source"].strip()
                or row["event_host"] != row["host"]
                or not isinstance(row["event_id"], str)
                or not row["event_id"].strip()
                or not isinstance(row["journal_unit"], str)
                or not isinstance(row["journal_facility"], str)
                or not isinstance(row["raw_event_text"], str)
                or not isinstance(row["scenario_markers"], list)
                or any(not isinstance(item, str) for item in row["scenario_markers"])
                or not isinstance(row["host_catalog"], list)
                or any(not isinstance(item, str) for item in row["host_catalog"])
                or not isinstance(row["scenario_marker_catalog"], list)
                or any(
                    not isinstance(item, str)
                    for item in row["scenario_marker_catalog"]
                )
                or not isinstance(row["leakage_flags"], list)
                or any(not isinstance(item, str) for item in row["leakage_flags"])
            ):
                raise GroupedEvaluationError(
                    f"Invalid host, source, cursor, or markers at export line {line_number}"
                )

            started_at = _parse_aware_timestamp(
                row["window_started_at"], "window_started_at", line_number
            )
            completed_at = _parse_aware_timestamp(
                row["window_completed_at"], "window_completed_at", line_number
            )
            if completed_at <= started_at:
                raise GroupedEvaluationError(
                    f"Non-positive window at export line {line_number}"
                )

            technique_ids = {
                marker.upper()
                for marker in row["scenario_markers"]
                if TECHNIQUE_PATTERN.fullmatch(marker)
            }
            if label == "attack" and len(technique_ids) != 1:
                raise GroupedEvaluationError(
                    f"Attack run {run_id} must have exactly one ATT&CK technique marker"
                )
            if label == "benign" and technique_ids:
                raise GroupedEvaluationError(
                    f"Benign run {run_id} contains an ATT&CK technique marker"
                )
            technique_id = next(iter(technique_ids), None)

            event_key = (row["host"], row["event_id"])
            if event_key in seen_events:
                raise GroupedEvaluationError(
                    f"Duplicate event cursor at export line {line_number}"
                )
            seen_events.add(event_key)

            group = groups.get(run_id)
            metadata = {
                "run_id": run_id,
                "label": label,
                "technique_id": technique_id,
                "host": row["host"],
                "started_at": started_at,
                "completed_at": completed_at,
            }
            if group is None:
                group = {**metadata, "sources": set()}
                groups[run_id] = group
            elif any(group[key] != value for key, value in metadata.items()):
                raise GroupedEvaluationError(
                    f"Run {run_id} has conflicting group metadata"
                )
            group["sources"].add(row["source"])

    if not groups:
        raise GroupedEvaluationError("Grouped export contains no windows")

    ordered = sorted(
        groups.values(),
        key=lambda item: (item["host"], item["started_at"], item["run_id"]),
    )
    for previous, following in zip(ordered, ordered[1:]):
        if (
            previous["host"] == following["host"]
            and previous["completed_at"] >= following["started_at"]
        ):
            raise GroupedEvaluationError(
                f"Run windows {previous['run_id']} and {following['run_id']} overlap"
            )
    return groups


def load_saved_ai_rules(technique_ids):
    rules = {}
    invalid_by_technique = defaultdict(list)
    candidates = AIRule.query.order_by(
        AIRule.created_at.desc(),
        AIRule.id.desc(),
    ).all()
    for rule in candidates:
        attack_run = rule.attack_run
        technique_id = (
            attack_run.technique_id
            if attack_run is not None
            else None
        )
        if isinstance(technique_id, str):
            technique_id = technique_id.upper()
        if technique_id not in technique_ids or technique_id in rules:
            continue
        try:
            source, phrase, index_name = EvaluationWorkflowService._validate_rule(
                rule
            )
        except (InvalidEvaluationDataset, LookupError) as error:
            invalid_by_technique[technique_id].append(str(error))
            continue

        rules[technique_id] = {
            "rule_id": rule.id,
            "rule_name": rule.rule_name,
            "rule_text": rule.detection_query,
            "phrase": phrase,
            "index_name": index_name,
            "source_run_id": source["run"].id,
            "host": source["host"],
            "source": source["splunk_source"],
        }
    return rules, invalid_by_technique


def _prepare_technique_plans(groups, rules, baseline_catalogs):
    technique_ids = sorted({
        group["technique_id"]
        for group in groups.values()
        if group["label"] == "attack"
    })
    if not technique_ids:
        raise GroupedEvaluationError(
            "The grouped export contains no labeled attack technique runs"
        )
    plans = {}
    issues = {}
    for technique_id in technique_ids:
        rule = rules.get(technique_id)
        if rule is None:
            issues[technique_id] = (
                "No validated saved AI rule is available for this technique."
            )
            continue
        missing_baselines = [
            detector
            for detector in ("splunk_style_rule", "manual_rule")
            if technique_id not in baseline_catalogs.get(detector, {})
        ]
        if missing_baselines:
            issues[technique_id] = (
                "Missing baseline catalog entries: "
                + ", ".join(missing_baselines)
            )
            continue

        selected = {
            run_id: {
                **group,
                "is_positive": group["label"] == "attack",
            }
            for run_id, group in groups.items()
            if group["host"] == rule["host"]
            and rule["source"] in group["sources"]
            and (
                group["label"] == "benign"
                or group["technique_id"] == technique_id
            )
        }
        attack_ids = {
            run_id for run_id, group in selected.items()
            if group["label"] == "attack"
        }
        benign_ids = {
            run_id for run_id, group in selected.items()
            if group["label"] == "benign"
        }
        partial_plan = {
            "rule": rule,
            "groups": selected,
            "train_ids": set(),
            "test_ids": set(),
            "attack_runs": len(attack_ids),
            "benign_runs": len(benign_ids),
        }
        if rule["source_run_id"] not in attack_ids:
            issues[technique_id] = (
                "The AI rule's source run is not present in the matching "
                "exported attack windows; source exclusion cannot be proven."
            )
            plans[technique_id] = partial_plan
            continue
        if (
            len(attack_ids) < MIN_RUNS_PER_LABEL
            or len(benign_ids) < MIN_RUNS_PER_LABEL
        ):
            issues[technique_id] = (
                f"Requires at least {MIN_RUNS_PER_LABEL} independent attack "
                f"and benign run groups for host {rule['host']} and source "
                f"{rule['source']}; found {len(attack_ids)} attack and "
                f"{len(benign_ids)} benign groups."
            )
            plans[technique_id] = partial_plan
            continue

        try:
            train_ids, test_ids = EvaluationWorkflowService._split_by_attack_run(
                selected,
                rule["source_run_id"],
            )
        except InvalidEvaluationDataset as error:
            issues[technique_id] = str(error)
            continue
        if rule["source_run_id"] in test_ids:
            raise GroupedEvaluationError(
                "The AI rule's source run entered the test split"
            )
        plans[technique_id] = {
            **partial_plan,
            "train_ids": set(train_ids),
            "test_ids": set(test_ids),
        }
    return technique_ids, plans, issues


def _rule_definitions(technique_id, plan, baseline_catalogs):
    rule = plan["rule"]
    source_info = {
        "index_name": rule["index_name"],
        "host": rule["host"],
        "source": rule["source"],
    }
    definitions = {
        "ai_rule": {
            **source_info,
            "rule_id": rule["rule_id"],
            "rule_text": rule["rule_text"],
            "search_expression": f'"{rule["phrase"]}"',
            "manual_authoring_time_seconds": None,
        },
    }
    for detector in ("splunk_style_rule", "manual_rule"):
        baseline = baseline_catalogs[detector][technique_id]
        definitions[detector] = {
            **source_info,
            "rule_id": "",
            "rule_text": EvaluationWorkflowService._build_baseline_rule_text(
                rule["index_name"],
                rule["host"],
                rule["source"],
                baseline["search_expression"],
            ),
            "search_expression": baseline["search_expression"],
            "manual_authoring_time_seconds": (
                baseline.get("authoring_time_seconds")
                if detector == "manual_rule"
                else None
            ),
        }
    return definitions


def _window_key(group, index_name, host, source):
    return (
        index_name,
        host,
        source,
        group["started_at"],
        group["completed_at"],
    )


def _query_total_counts(plans):
    totals = {}
    for plan in plans.values():
        rule = plan["rule"]
        for run_id in sorted(plan["test_ids"]):
            group = plan["groups"][run_id]
            key = _window_key(
                group, rule["index_name"], rule["host"], rule["source"]
            )
            if key in totals:
                continue
            _, _, total_query, _, _ = EvaluationWorkflowService._build_run_queries(
                rule["index_name"],
                rule["host"],
                "",
                SimpleNamespace(
                    started_at=group["started_at"],
                    completed_at=group["completed_at"],
                ),
                rule["source"],
            )
            totals[key] = EvaluationWorkflowService._execute_count_query(
                total_query,
                "event_count",
            )
    return totals


def _evaluate_detector(definition, plan, detector, total_counts):
    observations = []
    for run_id in sorted(plan["test_ids"]):
        group = plan["groups"][run_id]
        started_at, completed_at, _, detection_query, delay_query = (
            EvaluationWorkflowService._build_run_queries(
                definition["index_name"],
                definition["host"],
                definition["search_expression"],
                SimpleNamespace(
                    started_at=group["started_at"],
                    completed_at=group["completed_at"],
                ),
                definition["source"],
            )
        )
        key = _window_key(
            group,
            definition["index_name"],
            definition["host"],
            definition["source"],
        )
        total_count = total_counts[key]
        hit_count = EvaluationWorkflowService._execute_count_query(
            detection_query,
            "hit_count",
        )
        if hit_count > total_count:
            raise SplunkEvaluationError(
                f"{detector} hits exceeded the total count for run {run_id}"
            )

        delay_seconds = None
        if group["label"] == "attack":
            first_detection = EvaluationWorkflowService._execute_min_time_query(
                delay_query
            )
            if first_detection is not None:
                if hit_count == 0:
                    raise SplunkEvaluationError(
                        f"{detector} returned a timestamp without a hit "
                        f"for run {run_id}"
                    )
                if not started_at.timestamp() <= first_detection <= completed_at.timestamp():
                    raise SplunkEvaluationError(
                        f"{detector} returned a detection outside run {run_id}"
                    )
                delay_seconds = first_detection - started_at.timestamp()
                delay_reason = ""
            else:
                delay_reason = (
                    "Rule hits had no first-detection timestamp"
                    if hit_count
                    else "No rule hit in attack window"
                )
        else:
            delay_reason = ""
        observations.append({
            "run_id": run_id,
            "label": group["label"],
            "event_count": total_count,
            "hit_count": hit_count,
            "delay_seconds": delay_seconds,
            "delay_reason": delay_reason,
        })
    return observations


def _confusion(observations):
    result = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    for observation in observations:
        detected = observation["hit_count"] > 0
        if observation["label"] == "attack":
            result["TP"] += int(detected)
            result["FN"] += int(not detected)
        else:
            result["FP"] += int(detected)
            result["TN"] += int(not detected)
    return result


def _rates(observations):
    counts = _confusion(observations)
    positive = counts["TP"] + counts["FN"]
    negative = counts["FP"] + counts["TN"]
    recall = counts["TP"] / positive if positive else None
    false_positive_rate = counts["FP"] / negative if negative else None
    delays = [
        item["delay_seconds"]
        for item in observations
        if item["label"] == "attack" and item["delay_seconds"] is not None
    ]
    mean_delay = statistics.mean(delays) if delays else None
    return counts, recall, false_positive_rate, mean_delay, len(delays)


def _percentile(values, fraction):
    ordered = sorted(values)
    if not ordered:
        return None
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (
        position - lower
    )


def _bootstrap_intervals(observations_by_detector, replicates, seed):
    if replicates < 100:
        raise GroupedEvaluationError(
            "--bootstrap-replicates must be at least 100"
        )
    if not observations_by_detector:
        return {}
    first_observations = next(iter(observations_by_detector.values()))
    groups_by_label = {
        label: sorted({
            item["run_id"]
            for item in first_observations
            if item["label"] == label
        })
        for label in ("attack", "benign")
    }
    if not groups_by_label["attack"] or not groups_by_label["benign"]:
        return {
            detector: {"recall": None, "fpr": None, "delay": None}
            for detector in observations_by_detector
        }

    observations_by_group = {
        detector: defaultdict(list)
        for detector in observations_by_detector
    }
    for detector, observations in observations_by_detector.items():
        for item in observations:
            observations_by_group[detector][item["run_id"]].append(item)

    rng = random.Random(seed)
    samples = {
        detector: {"recall": [], "fpr": [], "delay": []}
        for detector in observations_by_detector
    }
    for _ in range(replicates):
        sampled_ids = []
        for label in ("attack", "benign"):
            ids = groups_by_label[label]
            sampled_ids.extend(rng.choice(ids) for _ in range(len(ids)))
        for detector, grouped in observations_by_group.items():
            sampled = [
                item
                for run_id in sampled_ids
                for item in grouped[run_id]
            ]
            _, recall, fpr, delay, _ = _rates(sampled)
            if recall is not None:
                samples[detector]["recall"].append(recall)
            if fpr is not None:
                samples[detector]["fpr"].append(fpr)
            if delay is not None:
                samples[detector]["delay"].append(delay)

    intervals = {}
    for detector, metrics in samples.items():
        intervals[detector] = {}
        for metric, values in metrics.items():
            intervals[detector][metric] = (
                (_percentile(values, 0.025), _percentile(values, 0.975))
                if values
                else None
            )
    return intervals


def _summary_row(
    *,
    scope,
    technique_id,
    detector,
    status,
    reason="",
    plan=None,
    definition=None,
    observations=None,
    intervals=None,
):
    row = {field: "" for field in REPORT_FIELDS}
    row.update({
        "scope": scope,
        "technique_id": technique_id,
        "detector": detector,
        "status": status,
        "reason": reason,
        "minimum_runs_per_label": MIN_RUNS_PER_LABEL,
        "metric_unit": "held_out_run_window",
    })
    if plan is not None:
        row.update({
            "host": plan["rule"]["host"],
            "source": plan["rule"]["source"],
            "attack_runs": plan["attack_runs"],
            "benign_runs": plan["benign_runs"],
            "train_runs": len(plan["train_ids"]),
            "train_attack_run_ids": ",".join(
                str(run_id)
                for run_id in sorted(plan["train_ids"])
                if plan["groups"][run_id]["label"] == "attack"
            ),
            "train_benign_run_ids": ",".join(
                str(run_id)
                for run_id in sorted(plan["train_ids"])
                if plan["groups"][run_id]["label"] == "benign"
            ),
            "test_attack_runs": sum(
                plan["groups"][run_id]["label"] == "attack"
                for run_id in plan["test_ids"]
            ),
            "test_benign_runs": sum(
                plan["groups"][run_id]["label"] == "benign"
                for run_id in plan["test_ids"]
            ),
            "test_attack_run_ids": ",".join(
                str(run_id)
                for run_id in sorted(plan["test_ids"])
                if plan["groups"][run_id]["label"] == "attack"
            ),
            "test_benign_run_ids": ",".join(
                str(run_id)
                for run_id in sorted(plan["test_ids"])
                if plan["groups"][run_id]["label"] == "benign"
            ),
            "test_windows_json": json.dumps([
                {
                    "run_id": run_id,
                    "label": plan["groups"][run_id]["label"],
                    "started_at": plan["groups"][run_id][
                        "started_at"
                    ].isoformat(),
                    "completed_at": plan["groups"][run_id][
                        "completed_at"
                    ].isoformat(),
                }
                for run_id in sorted(plan["test_ids"])
            ], separators=(",", ":"), sort_keys=True),
            "source_run_id": plan["rule"]["source_run_id"],
        })
    if definition is not None:
        row.update({
            "rule_id": definition.get("rule_id", ""),
            "rule_text": definition.get("rule_text", ""),
            "manual_authoring_time_seconds": (
                ""
                if definition.get("manual_authoring_time_seconds") is None
                else definition["manual_authoring_time_seconds"]
            ),
        })
    if observations is not None:
        counts, recall, fpr, delay, delay_count = _rates(observations)
        row.update(counts)
        row.update({
            "recall": recall,
            "false_positive_rate": fpr,
            "mean_detection_delay_seconds": delay,
            "measured_detection_delays": delay_count,
            "unmeasured_detection_delay_windows": "; ".join(
                f'{item["run_id"]}: {item.get("delay_reason") or "No timestamp"}'
                for item in observations
                if item["label"] == "attack"
                and item["delay_seconds"] is None
            ),
        })
        intervals = intervals or {}
        for metric, lower_name, upper_name in (
            ("recall", "recall_ci_lower", "recall_ci_upper"),
            ("fpr", "fpr_ci_lower", "fpr_ci_upper"),
            ("delay", "delay_ci_lower", "delay_ci_upper"),
        ):
            interval = intervals.get(metric)
            if interval is not None:
                row[lower_name], row[upper_name] = interval
    return row


def evaluate_plans(plans, baseline_catalogs, *, replicates, seed):
    total_counts = _query_total_counts(plans)
    missing_by_technique = {}
    for technique_id, plan in plans.items():
        missing_run_ids = [
            run_id
            for run_id in sorted(plan["test_ids"])
            if total_counts[_window_key(
                plan["groups"][run_id],
                plan["rule"]["index_name"],
                plan["rule"]["host"],
                plan["rule"]["source"],
            )] == 0
        ]
        if missing_run_ids:
            missing_by_technique[technique_id] = (
                "Splunk returned no base events for test run(s): "
                + ", ".join(map(str, missing_run_ids))
            )

    rows = []
    observations_by_technique = {}
    for technique_id, plan in plans.items():
        definitions = _rule_definitions(
            technique_id, plan, baseline_catalogs
        )
        if technique_id in missing_by_technique:
            for detector in DETECTORS:
                rows.append(_summary_row(
                    scope="technique",
                    technique_id=technique_id,
                    detector=detector,
                    status="insufficient_splunk_data",
                    reason=missing_by_technique[technique_id],
                    plan=plan,
                    definition=definitions.get(detector),
                ))
            continue

        observations_by_detector = {}
        for detector in DETECTORS:
            if detector == "always_negative_sanity_check":
                observations_by_detector[detector] = [
                    {
                        "run_id": run_id,
                        "label": plan["groups"][run_id]["label"],
                        "event_count": total_counts[_window_key(
                            plan["groups"][run_id],
                            plan["rule"]["index_name"],
                            plan["rule"]["host"],
                            plan["rule"]["source"],
                        )],
                        "hit_count": 0,
                        "delay_seconds": None,
                        "delay_reason": (
                            "Not applicable to the always-negative sanity check"
                        ),
                    }
                    for run_id in sorted(plan["test_ids"])
                ]
            else:
                observations_by_detector[detector] = _evaluate_detector(
                    definitions[detector],
                    plan,
                    detector,
                    total_counts,
                )
        intervals = _bootstrap_intervals(
            observations_by_detector,
            replicates,
            seed + len(observations_by_technique),
        )
        observations_by_technique[technique_id] = observations_by_detector
        for detector in DETECTORS:
            rows.append(_summary_row(
                scope="technique",
                technique_id=technique_id,
                detector=detector,
                status="measured",
                plan=plan,
                definition=definitions.get(detector),
                observations=observations_by_detector[detector],
                intervals=intervals[detector],
            ))

    if missing_by_technique or len(observations_by_technique) != len(plans):
        pooled_reason = (
            "Pooled results are unavailable because at least one technique "
            "has incomplete Splunk window evidence."
        )
        for detector in DETECTORS:
            rows.append(_summary_row(
                scope="pooled",
                technique_id="POOLED",
                detector=detector,
                status="insufficient_splunk_data",
                reason=pooled_reason,
            ))
        return rows

    pooled_observations = {
        detector: [
            item
            for technique_results in observations_by_technique.values()
            for item in technique_results[detector]
        ]
        for detector in DETECTORS
    }
    pooled_intervals = _bootstrap_intervals(
        pooled_observations,
        replicates,
        seed + len(observations_by_technique),
    )
    for detector in DETECTORS:
        rows.append(_summary_row(
            scope="pooled",
            technique_id="POOLED",
            detector=detector,
            status="measured",
            observations=pooled_observations[detector],
            intervals=pooled_intervals[detector],
        ))
    return rows


def _preflight_rows(
    technique_ids,
    plans,
    issues,
    baseline_catalogs,
    *,
    dry_run,
):
    rows = []
    status = "dry_run_valid" if dry_run else "ready"
    for technique_id in technique_ids:
        plan = plans.get(technique_id)
        issue = issues.get(technique_id, "")
        row_status = (
            "insufficient_runs"
            if issue.startswith("Requires at least")
            or "source run is not present" in issue
            else "invalid_plan" if issue else status
        )
        definitions = (
            _rule_definitions(technique_id, plan, baseline_catalogs)
            if plan is not None
            and all(
                technique_id in baseline_catalogs.get(detector, {})
                for detector in ("splunk_style_rule", "manual_rule")
            )
            else {}
        )
        for detector in DETECTORS:
            rows.append(_summary_row(
                scope="technique",
                technique_id=technique_id,
                detector=detector,
                status=row_status,
                reason=issue,
                plan=plan,
                definition=definitions.get(detector),
            ))
    for detector in DETECTORS:
        rows.append(_summary_row(
            scope="pooled",
            technique_id="POOLED",
            detector=detector,
            status="not_evaluated" if issues else status,
            reason=(
                "At least one technique failed preflight."
                if issues
                else "Dry run; no Splunk queries were issued."
                if dry_run
                else ""
            ),
        ))
    return rows


def load_baseline_catalogs():
    return EvaluationWorkflowService._load_baseline_rules()


def _dataset_metadata(input_path, manifest_path):
    references = dataset_references(
        {"input": input_path},
        manifest_path=manifest_path,
    )
    reference = references["input"]
    try:
        manifest_reference = Path(manifest_path).resolve().relative_to(
            REPOSITORY_ROOT.resolve()
        ).as_posix()
    except ValueError as error:
        raise ValueError(
            "The dataset manifest must be inside the repository"
        ) from error
    return {
        "dataset_validation_status": "verified",
        "dataset_id": reference["dataset_id"],
        "dataset_source": reference["source"],
        "dataset_path": reference["path"],
        "dataset_sha256": reference["sha256"],
        "dataset_manifest_path": manifest_reference,
        "dataset_manifest_sha256": sha256_file(manifest_path),
    }


def _unverified_dataset_metadata(input_path, manifest_path):
    try:
        input_path = Path(input_path).resolve()
        dataset_path = input_path.relative_to(
            REPOSITORY_ROOT.resolve()
        ).as_posix()
    except (OSError, ValueError):
        dataset_path = Path(input_path).name
    try:
        dataset_hash = sha256_file(Path(input_path)) if Path(input_path).is_file() else ""
    except OSError:
        dataset_hash = ""
    try:
        manifest_path = Path(manifest_path).resolve()
        manifest_reference = manifest_path.relative_to(
            REPOSITORY_ROOT.resolve()
        ).as_posix()
        manifest_hash = sha256_file(manifest_path)
    except (OSError, ValueError):
        manifest_reference = Path(manifest_path).name
        manifest_hash = ""
    return {
        "dataset_validation_status": "unverified",
        "dataset_id": "",
        "dataset_source": "",
        "dataset_path": dataset_path,
        "dataset_sha256": dataset_hash,
        "dataset_manifest_path": manifest_reference,
        "dataset_manifest_sha256": manifest_hash,
    }


def _failure_rows(status, reason):
    return [
        _summary_row(
            scope="evaluation",
            technique_id="UNAVAILABLE",
            detector=detector,
            status=status,
            reason=reason,
        )
        for detector in DETECTORS
    ]


def write_reports(
    output_dir,
    rows,
    *,
    dry_run,
    bootstrap_replicates,
    seed,
    dataset_metadata=None,
    report_status=None,
):
    output_dir.mkdir(parents=True, exist_ok=False)
    csv_path = output_dir / "evaluation.csv"
    markdown_path = output_dir / "evaluation.md"
    dataset_metadata = dataset_metadata or {}
    report_rows = []
    for row in rows:
        report_row = {field: "" for field in REPORT_FIELDS}
        report_row.update(row)
        report_row.update(dataset_metadata)
        report_rows.append(report_row)
    with csv_path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=REPORT_FIELDS)
        writer.writeheader()
        writer.writerows(report_rows)

    with markdown_path.open("x", encoding="utf-8") as handle:
        handle.write("# Grouped-window rule evaluation\n\n")
        status = report_status or (
            "dry_run_valid" if dry_run else "evaluation_complete"
        )
        handle.write(f"**Status:** {status}\n\n")
        handle.write(
            f'- Dataset validation: '
            f'{dataset_metadata.get("dataset_validation_status", "unverified")}\n'
        )
        handle.write(
            f'- Dataset ID: {dataset_metadata.get("dataset_id") or "Not registered"}\n'
        )
        handle.write(
            f'- Dataset source: {dataset_metadata.get("dataset_source") or "Not verified"}\n'
        )
        handle.write(
            f'- Dataset path: {dataset_metadata.get("dataset_path") or "Unavailable"}\n'
        )
        handle.write(
            f'- Dataset SHA-256: {dataset_metadata.get("dataset_sha256") or "Unavailable"}\n'
        )
        handle.write(
            f'- Manifest reference: '
            f'{dataset_metadata.get("dataset_manifest_path") or "Unavailable"} '
            f'({dataset_metadata.get("dataset_manifest_sha256") or "no hash"})\n\n'
        )
        handle.write(
            f"- Minimum independent run groups per label: "
            f"{MIN_RUNS_PER_LABEL}\n"
        )
        handle.write(f"- Bootstrap replicates: {bootstrap_replicates}\n")
        handle.write(f"- Random seed: {seed}\n")
        handle.write(
            "- Split: deterministic, run-grouped 70/30 holdout; the AI "
            "rule's source run is retained in training and never queried as "
            "test evidence.\n"
        )
        handle.write(
            "- Bootstrap resampling is stratified by label and resamples "
            "complete run groups. Detection delay averages only recorded "
            "attack-window detection timestamps; unavailable delays remain "
            "unmeasured.\n\n"
        )
        handle.write(
            "Confusion-matrix observations are held-out run windows: a run "
            "is detected when it has at least one rule hit. Event counts and "
            "hit counts are retained as diagnostics, not used as independent "
            "classification observations.\n\n"
        )
        handle.write(
            "Blank metric cells mean not measured; no values are imputed. "
            "The pooled result is unavailable if any technique lacks complete "
            "Splunk window evidence. The latest validated saved AI rule per "
            "technique is used. The always-negative result is a labelled "
            "sanity check, not a paired rule baseline.\n\n"
        )
        handle.write(
            "| Scope | Technique | Detector | Status | TP | FP | TN | FN | "
            "Recall (95% CI) | FPR (95% CI) | Mean delay seconds (95% CI) | "
            "Run groups (attack/benign) | Unmeasured delay windows | Reason |\n"
        )
        handle.write(
            "|---|---|---|---|---:|---:|---:|---:|---|---|---|---|---|---|\n"
        )
        for row in report_rows:
            recall = _format_ci(
                row["recall"],
                row["recall_ci_lower"],
                row["recall_ci_upper"],
            )
            fpr = _format_ci(
                row["false_positive_rate"],
                row["fpr_ci_lower"],
                row["fpr_ci_upper"],
            )
            delay = _format_ci(
                row["mean_detection_delay_seconds"],
                row["delay_ci_lower"],
                row["delay_ci_upper"],
            )
            run_groups = (
                f'{row["attack_runs"]}/{row["benign_runs"]}'
                if row["attack_runs"] != "" and row["benign_runs"] != ""
                else "Not measured"
            )
            cells = (
                row["scope"],
                row["technique_id"],
                row["detector"],
                row["status"],
                row["TP"],
                row["FP"],
                row["TN"],
                row["FN"],
                recall,
                fpr,
                delay,
                run_groups,
                row["unmeasured_detection_delay_windows"].replace("|", "\\|"),
                row["reason"].replace("|", "\\|"),
            )
            handle.write("| " + " | ".join(map(str, cells)) + " |\n")
    return csv_path, markdown_path


def _format_ci(value, lower, upper):
    if value == "" or value is None:
        return "Not measured"
    if lower == "" or upper == "" or lower is None or upper is None:
        return f"{value:.4f} (CI not measured)"
    return f"{value:.4f} ({lower:.4f}-{upper:.4f})"


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.output_dir.exists():
        print(
            f"error: refusing to overwrite existing output directory: "
            f"{args.output_dir}",
            file=sys.stderr,
        )
        return 2
    if args.bootstrap_replicates < 100:
        print(
            "error: --bootstrap-replicates must be at least 100",
            file=sys.stderr,
        )
        return 2

    dataset_metadata = _unverified_dataset_metadata(
        args.input,
        args.manifest,
    )
    try:
        dataset_metadata = _dataset_metadata(args.input, args.manifest)
        if not args.dry_run and dataset_metadata["dataset_source"] != "REAL lab":
            raise GroupedEvaluationError(
                "A measured evaluation requires a manifested REAL lab dataset; "
                "synthetic inputs are validation-only"
            )
        groups = load_grouped_windows(args.input)
        with create_app({
            "RECOVERY_RECONCILER_ON_STARTUP": False,
            "ATTACK_RUN_RECONCILER_ON_STARTUP": False,
        }).app_context():
            technique_ids = sorted({
                group["technique_id"]
                for group in groups.values()
                if group["label"] == "attack"
            })
            rules, invalid_rules = load_saved_ai_rules(set(technique_ids))
            catalogs = load_baseline_catalogs()
            technique_ids, plans, issues = _prepare_technique_plans(
                groups, rules, catalogs
            )
            for technique_id in technique_ids:
                if technique_id not in rules and invalid_rules.get(technique_id):
                    issues[technique_id] = (
                        "No validated saved AI rule is available; candidates "
                        "were rejected: "
                        + "; ".join(invalid_rules[technique_id])
                    )

            if args.dry_run or issues:
                rows = _preflight_rows(
                    technique_ids,
                    plans,
                    issues,
                    catalogs,
                    dry_run=args.dry_run,
                )
                write_reports(
                    args.output_dir,
                    rows,
                    dry_run=args.dry_run,
                    bootstrap_replicates=args.bootstrap_replicates,
                    seed=args.seed,
                    dataset_metadata=dataset_metadata,
                    report_status=(
                        "preflight_failed"
                        if issues
                        else "dry_run_valid"
                        if args.dry_run
                        else "preflight_ready"
                    ),
                )
                if issues:
                    for technique_id, reason in sorted(issues.items()):
                        print(f"insufficient/invalid {technique_id}: {reason}")
                    if args.dry_run:
                        print("Dry run complete; no Splunk queries were issued.")
                    return 2
                print("Dry run valid; no Splunk queries were issued.")
                return 0

            rows = evaluate_plans(
                plans,
                catalogs,
                replicates=args.bootstrap_replicates,
                seed=args.seed,
            )
            write_reports(
                args.output_dir,
                rows,
                dry_run=False,
                bootstrap_replicates=args.bootstrap_replicates,
                seed=args.seed,
                dataset_metadata=dataset_metadata,
                report_status=(
                    "insufficient_splunk_data"
                    if any(
                        row["status"] == "insufficient_splunk_data"
                        for row in rows
                    )
                    else "evaluation_complete"
                ),
            )
            incomplete = any(
                row["status"] == "insufficient_splunk_data"
                for row in rows
            )
            print(
                "Evaluation reports written to "
                f"{args.output_dir}"
            )
            return 2 if incomplete else 0
    except (
        GroupedEvaluationError,
        InvalidEvaluationDataset,
        SplunkEvaluationError,
        OSError,
        ValueError,
        RuntimeError,
    ) as error:
        print(f"error: {error}", file=sys.stderr)
        if not args.output_dir.exists():
            status = (
                "splunk_failed"
                if isinstance(error, SplunkEvaluationError)
                else "invalid_dataset"
            )
            try:
                write_reports(
                    args.output_dir,
                    _failure_rows(status, str(error)),
                    dry_run=args.dry_run,
                    bootstrap_replicates=args.bootstrap_replicates,
                    seed=args.seed,
                    dataset_metadata=dataset_metadata,
                    report_status=status,
                )
                print(
                    f"Failure report written to {args.output_dir}",
                    file=sys.stderr,
                )
            except (OSError, ValueError) as report_error:
                print(
                    f"error: unable to write failure report: {report_error}",
                    file=sys.stderr,
                )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
