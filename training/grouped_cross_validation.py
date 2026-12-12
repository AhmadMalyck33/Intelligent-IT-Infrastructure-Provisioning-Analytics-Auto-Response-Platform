#!/usr/bin/env python3
"""Run offline, run-grouped CV on provenance-labeled exporter JSONL."""

import argparse
import collections
import difflib
import hashlib
import json
import math
import os
import random
import re
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any


MODEL_ID = "HuggingFaceTB/SmolLM2-135M-Instruct"
MODEL_REVISION = "12fd25f77366fa6b3b4b768ec3050bf629380bac"
LABELS = frozenset({"attack", "benign"})
MIN_GROUPS_PER_LABEL = 5
EXPLORATORY_GROUPS_PER_LABEL = 10
NEAR_DUPLICATE_SIMILARITY_THRESHOLD = 0.95
SUPPORTED_SOURCES = {
    "ssh.service": "systemd:journal:ssh",
    "auditd": "systemd:journal:auditd",
}
EXPORT_FIELDS = {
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
    "category",
    "technique_id",
    "provenance",
    "scenario_markers",
    "host_catalog",
    "scenario_marker_catalog",
    "window_started_at",
    "window_completed_at",
    "leakage_flags",
}
COMMON_MARKER_WORDS = (
    "canary",
    "infrasecure",
    "scenario=",
    "test_name",
    "run_id",
)
COLLECTION_PROCESS_MARKERS = (
    "journalctl",
    "vagrant ssh",
    "vagrant status",
    "vagrant.exe",
    "export_grouped_cv_events",
    "collection process",
)
TIMESTAMP_PATTERN = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b",
)
SYSLOG_TIMESTAMP_PATTERN = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b",
    re.IGNORECASE,
)
AUDIT_TIMESTAMP_PATTERN = re.compile(r"\bmsg=audit\([0-9.]+:\d+\)")
RUN_UUID_PATTERN = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
VOLATILE_NUMBER_PATTERN = re.compile(r"\b\d+(?:\.\d+)?\b")
SYSTEM_PROMPT = (
    "Classify the supplied system event using only its evidence. Return "
    'exactly one JSON object with one field: {"label":"attack"} or '
    '{"label":"benign"}. Do not add any other fields or text.'
)
if __package__:
    from .train_classification_heads import MultinomialNaiveBayes
    from .train_cpu_lora import extract_input_ids
    from .dataset_provenance import dataset_references, validate_metric_report
else:
    from train_classification_heads import MultinomialNaiveBayes
    from train_cpu_lora import extract_input_ids
    from dataset_provenance import dataset_references, validate_metric_report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run offline grouped k-fold evaluation using the provenance JSONL "
            "exported by backend/scripts/export_grouped_cv_events.py."
        )
    )
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--folds", type=int, default=5)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--bootstrap-replicates", type=int, default=2000)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--head-epochs", type=int, default=100)
    parser.add_argument("--head-patience", type=int, default=10)
    parser.add_argument("--lora-epochs", type=int, default=3)
    parser.add_argument("--lora-patience", type=int, default=1)
    parser.add_argument("--learning-rate", type=float, default=1e-4)
    parser.add_argument("--nb-alpha", type=float, default=1.0)
    return parser.parse_args()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_export(
    path: Path,
    *,
    include_audit: bool = False,
) -> list[dict[str, Any]] | tuple[list[dict[str, Any]], dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"Grouped CV export not found: {path}")

    rows = []
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid export JSON at line {line_number}"
                ) from error
            if not isinstance(row, dict) or set(row) != EXPORT_FIELDS:
                raise ValueError(
                    f"Unexpected grouped export schema at line {line_number}"
                )
            group_id = row["group_id"]
            if (
                isinstance(group_id, bool)
                or not isinstance(group_id, (int, str))
                or not str(group_id).strip()
            ):
                raise ValueError(
                    f"Invalid group_id at export line {line_number}"
                )
            if not isinstance(row["label"], str) or row["label"] not in LABELS:
                raise ValueError(
                    f"Invalid provenance label at export line {line_number}"
                )
            rows.append({
                **row,
                "group_id": str(group_id),
                "record_index": len(rows),
            })
    if not rows:
        raise ValueError("Grouped CV export contains no events")
    audit = validate_export_rows(rows)
    return (rows, audit) if include_audit else rows


def _expected_source(journal_unit: str, journal_facility: str) -> str | None:
    normalized_unit = (
        "auditd" if journal_facility == "22" else journal_unit
    )
    return SUPPORTED_SOURCES.get(normalized_unit)


def _parse_aware_timestamp(value: Any, field: str, record_index: int):
    if not isinstance(value, str) or not value:
        raise ValueError(
            f"Missing {field} for export record {record_index}"
        )
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(
            f"Invalid {field} for export record {record_index}"
        ) from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(
            f"{field} must include a timezone for export record {record_index}"
        )
    return parsed


def _shortcut_flags(
    row: dict[str, Any],
    *,
    hostnames: set[str],
    scenario_markers: set[str],
) -> set[str]:
    text = row["raw_event_text"]
    folded = text.casefold()
    flags = set()
    if any(marker and marker in folded for marker in scenario_markers):
        flags.add("technique_or_scenario")
    if any(marker in folded for marker in COMMON_MARKER_WORDS):
        flags.add("marker_word")
    if any(marker in folded for marker in COLLECTION_PROCESS_MARKERS):
        flags.add("collection_process")
    explicit_run_id = re.search(
        r"\b(?:run|group|attack[_ -]?run|execution)[_ -]?id\s*[:=]\s*"
        r"[A-Za-z0-9-]+",
        folded,
    )
    run_number = re.search(
        r"\b(?:run|group|attack[_ -]?run|execution)\s+"
        r"[A-Za-z0-9-]+\b",
        folded,
    )
    if (
        explicit_run_id
        or run_number
        or RUN_UUID_PATTERN.search(text)
    ):
        flags.add("run_id")
    if any(
        host
        and re.search(
            rf"(?<![A-Za-z0-9._-]){re.escape(host.casefold())}"
            rf"(?![A-Za-z0-9._-])",
            folded,
        )
        for host in hostnames
    ):
        flags.add("hostname")
    if (
        TIMESTAMP_PATTERN.search(text)
        or SYSLOG_TIMESTAMP_PATTERN.search(text)
        or AUDIT_TIMESTAMP_PATTERN.search(text)
    ):
        flags.add("timestamp")
    for field in ("window_started_at", "window_completed_at"):
        timestamp = row[field].casefold()
        if timestamp in folded or timestamp.replace("+00:00", "z") in folded:
            flags.add("timestamp")
    return flags


def _normalize_event_text(text: str, *, normalize_volatile: bool) -> str:
    normalized = " ".join(text.casefold().split())
    if normalize_volatile:
        normalized = RUN_UUID_PATTERN.sub("<uuid>", normalized)
        normalized = TIMESTAMP_PATTERN.sub("<timestamp>", normalized)
        normalized = SYSLOG_TIMESTAMP_PATTERN.sub("<timestamp>", normalized)
        normalized = AUDIT_TIMESTAMP_PATTERN.sub("<audit-id>", normalized)
        normalized = IPV4_PATTERN.sub("<ip>", normalized)
        normalized = VOLATILE_NUMBER_PATTERN.sub("<number>", normalized)
    return normalized


def cross_run_duplicate_audit(
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    event_ids_seen: dict[tuple[str, str], tuple[int, str]] = {}
    event_text_seen: dict[str, tuple[int, str]] = {}
    normalized_rows = []
    exact_duplicates = []
    for index, row in enumerate(rows):
        group_id = str(row["group_id"])
        host = row["host"]
        event_id = row["event_id"]
        event_key = (host, event_id)
        previous_event = event_ids_seen.get(event_key)
        if previous_event and previous_event[1] != group_id:
            exact_duplicates.append({
                "kind": "duplicate_event_id",
                "host": host,
                "event_id": event_id,
                "groups": [previous_event[1], group_id],
            })
        else:
            event_ids_seen[event_key] = (index, group_id)

        text = _normalize_event_text(
            row["raw_event_text"],
            normalize_volatile=False,
        )
        normalized_rows.append((group_id, text))
        previous = event_text_seen.get(text)
        if previous and previous[1] != group_id:
            exact_duplicates.append({
                "kind": "exact_event_text",
                "groups": [previous[1], group_id],
            })
        else:
            event_text_seen[text] = (index, group_id)

    if exact_duplicates:
        return {
            "exact_cross_run_duplicates": len(exact_duplicates),
            "near_duplicate_pairs": 0,
            "similarity_threshold": NEAR_DUPLICATE_SIMILARITY_THRESHOLD,
            "examples": exact_duplicates[:10],
        }

    near_seen: dict[str, set[int]] = collections.defaultdict(set)
    near_duplicate_pairs = []
    for index, row in enumerate(rows):
        group_id, normalized = normalized_rows[index]
        normalized = _normalize_event_text(
            normalized,
            normalize_volatile=True,
        )
        shingles = (
            {normalized}
            if len(normalized) < 5
            else {
                normalized[offset:offset + 5]
                for offset in range(len(normalized) - 4)
            }
        )
        candidates = set().union(
            *(near_seen[shingle] for shingle in shingles)
        ) if shingles else set()
        for candidate in candidates:
            candidate_group, candidate_text = normalized_rows[candidate]
            if candidate_group == group_id:
                continue
            candidate_text = _normalize_event_text(
                candidate_text,
                normalize_volatile=True,
            )
            similarity = difflib.SequenceMatcher(
                None,
                normalized,
                candidate_text,
                autojunk=False,
            ).ratio()
            if similarity >= NEAR_DUPLICATE_SIMILARITY_THRESHOLD:
                near_duplicate_pairs.append({
                    "groups": [candidate_group, group_id],
                    "similarity": round(similarity, 6),
                })
                break
        for shingle in shingles:
            near_seen[shingle].add(index)

    return {
        "exact_cross_run_duplicates": 0,
        "near_duplicate_pairs": len(near_duplicate_pairs),
        "similarity_threshold": NEAR_DUPLICATE_SIMILARITY_THRESHOLD,
        "examples": near_duplicate_pairs[:10],
    }


def validate_export_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        raise ValueError("Grouped CV export contains no events")

    for index, row in enumerate(rows):
        if (
            not isinstance(row, dict)
            or set(row) not in (
                EXPORT_FIELDS,
                EXPORT_FIELDS | {"record_index"},
            )
        ):
            raise ValueError(
                f"Unexpected grouped export schema at record {index}"
            )
        if (
            not isinstance(row["host"], str)
            or not row["host"].strip()
            or not isinstance(row["raw_event_text"], str)
            or not isinstance(row["scenario_markers"], list)
            or not all(
                isinstance(marker, str)
                for marker in row["scenario_markers"]
            )
            or not isinstance(row["host_catalog"], list)
            or not all(
                isinstance(host, str) and host.strip()
                for host in row["host_catalog"]
            )
            or not isinstance(row["scenario_marker_catalog"], list)
            or not all(
                isinstance(marker, str) and marker.strip()
                for marker in row["scenario_marker_catalog"]
            )
            or not isinstance(row["leakage_flags"], list)
            or not all(
                isinstance(flag, str)
                for flag in row["leakage_flags"]
            )
        ):
            raise ValueError(
                f"Invalid host, text, or shortcut catalogs at record {index}"
            )
        for field in (
            "host_catalog",
            "scenario_markers",
            "scenario_marker_catalog",
            "leakage_flags",
        ):
            values = row[field]
            if values != sorted(set(values)):
                raise ValueError(
                    f"{field} must be sorted and unique at record {index}"
                )

    group_identity = {}
    window_groups = {}
    run_windows = {}
    hosts_by_label = {label: set() for label in LABELS}
    sources_by_label = {label: set() for label in LABELS}
    event_source_counts = {
        label: collections.Counter()
        for label in LABELS
    }
    host_catalogs = {tuple(row["host_catalog"]) for row in rows}
    marker_catalogs = {
        tuple(row["scenario_marker_catalog"])
        for row in rows
    }
    if len(host_catalogs) != 1 or len(marker_catalogs) != 1:
        raise ValueError(
            "Shortcut catalogs must be identical across export records"
        )
    hostnames = set(next(iter(host_catalogs)))
    scenario_markers = {
        marker.casefold()
        for marker in next(iter(marker_catalogs))
    }
    if any(row["host"] not in hostnames for row in rows):
        raise ValueError("A run host is missing from the host catalog")
    if any(
        not set(row["scenario_markers"]).issubset(scenario_markers)
        for row in rows
    ):
        raise ValueError(
            "A run's scenario markers are missing from the marker catalog"
        )
    shortcut_counts = collections.Counter()

    for index, row in enumerate(rows):
        run_id = row["run_id"]
        if (
            isinstance(run_id, bool)
            or not isinstance(run_id, int)
            or run_id <= 0
        ):
            raise ValueError(f"Invalid run_id at export record {index}")
        group_id = str(row["group_id"])
        if group_id != str(run_id):
            raise ValueError(
                f"group_id and run_id disagree at export record {index}"
            )
        expected_window_id = f"window-{run_id}"
        if row["window_id"] != expected_window_id:
            raise ValueError(
                f"window_id and run_id disagree at export record {index}"
            )
        for field in ("host", "event_host", "source", "event_id"):
            if not isinstance(row[field], str) or not row[field].strip():
                raise ValueError(
                    f"Missing {field} at export record {index}"
                )
        if row["event_host"] != row["host"]:
            raise ValueError(
                f"Observed host disagrees with run host at export record {index}"
            )
        if not isinstance(row["journal_unit"], str) or not isinstance(
            row["journal_facility"],
            str,
        ):
            raise ValueError(
                f"Invalid journal source metadata at export record {index}"
            )
        expected_source = _expected_source(
            row["journal_unit"],
            row["journal_facility"],
        )
        if expected_source is None or row["source"] != expected_source:
            raise ValueError(
                f"Event source disagrees with journal metadata at "
                f"export record {index}"
            )
        if row["label"] not in LABELS:
            raise ValueError(f"Invalid label at export record {index}")
        if (
            not isinstance(row["technique_id"], str)
            or not row["technique_id"].strip()
            or not isinstance(row["category"], str)
            or not row["category"].strip()
        ):
            raise ValueError(
                f"Missing technique/category provenance at export record {index}"
            )
        expected_category = (
            row["technique_id"] if row["label"] == "attack" else "None"
        )
        if row["category"] != expected_category:
            raise ValueError(
                f"Category disagrees with run provenance at export record {index}"
            )
        expected_provenance = (
            "attack_run" if row["label"] == "attack"
            else "benign_workload_run"
        )
        if row["provenance"] != expected_provenance:
            raise ValueError(
                f"Provenance and label disagree at export record {index}"
            )
        if (
            not isinstance(row["raw_event_text"], str)
            or not row["raw_event_text"].strip()
        ):
            raise ValueError(
                f"Empty event text at export record {index}"
            )
        if (
            not isinstance(row["scenario_markers"], list)
            or not all(
                isinstance(marker, str) and marker.strip()
                for marker in row["scenario_markers"]
            )
        ):
            raise ValueError(
                f"Invalid scenario markers at export record {index}"
            )
        if (
            not isinstance(row["leakage_flags"], list)
            or not all(isinstance(flag, str) for flag in row["leakage_flags"])
        ):
            raise ValueError(
                f"Invalid shortcut flags at export record {index}"
            )
        started = _parse_aware_timestamp(
            row["window_started_at"],
            "window_started_at",
            index,
        )
        completed = _parse_aware_timestamp(
            row["window_completed_at"],
            "window_completed_at",
            index,
        )
        if completed <= started:
            raise ValueError(
                f"Invalid run window at export record {index}"
            )
        identity = (
            run_id,
            row["window_id"],
            row["host"],
            row["label"],
            row["category"],
            row["technique_id"],
            row["provenance"],
            row["window_started_at"],
            row["window_completed_at"],
            tuple(row["scenario_markers"]),
        )
        previous = group_identity.setdefault(group_id, identity)
        if previous != identity:
            raise ValueError(
                f"Run {group_id} has inconsistent host, provenance, "
                "window, or scenario metadata"
            )
        previous_group = window_groups.setdefault(row["window_id"], group_id)
        if previous_group != group_id:
            raise ValueError(
                f"Window {row['window_id']} maps to multiple run identifiers"
            )
        previous_window = run_windows.setdefault(run_id, row["window_id"])
        if previous_window != row["window_id"]:
            raise ValueError(f"Duplicate run identifier: {run_id}")

        hosts_by_label[row["label"]].add(row["host"])
        sources_by_label[row["label"]].add(row["source"])
        event_source_counts[row["label"]][row["source"]] += 1
        computed_flags = _shortcut_flags(
            row,
            hostnames=hostnames,
            scenario_markers=scenario_markers,
        )
        shortcut_counts.update(computed_flags)
        exported_flags = set(row["leakage_flags"])
        if exported_flags != computed_flags:
            raise ValueError(
                f"Shortcut audit does not match event text at export record {index}"
            )

    labels = group_labels(rows)
    group_counts = collections.Counter(labels.values())
    missing_groups = LABELS - set(group_counts)
    if missing_groups:
        raise ValueError(
            "Grouped CV export is missing independent groups for label(s): "
            + ", ".join(sorted(missing_groups))
        )
    for label, count in group_counts.items():
        if count < MIN_GROUPS_PER_LABEL:
            raise ValueError(
                f"Need at least {MIN_GROUPS_PER_LABEL} independent "
                f"{label} run groups; found {count}."
            )
    if hosts_by_label["attack"] != hosts_by_label["benign"]:
        raise ValueError(
            "Attack and benign runs must cover the same hosts; "
            "host provenance is confounded with the label."
        )
    if sources_by_label["attack"] != sources_by_label["benign"]:
        raise ValueError(
            "Attack and benign runs must cover the same event sources; "
            "event source is confounded with the label."
        )
    if shortcut_counts:
        raise ValueError(
            "Event text contains scenario, run, host, timestamp, or "
            "collection-process shortcuts: "
            + ", ".join(
                f"{flag}={count}"
                for flag, count in sorted(shortcut_counts.items())
            )
        )

    duplicate_audit = cross_run_duplicate_audit(rows)
    if duplicate_audit["exact_cross_run_duplicates"]:
        raise ValueError(
            "Cross-run duplicate event IDs or normalized event text found: "
            f"{duplicate_audit['examples'][:3]}"
        )
    if duplicate_audit["near_duplicate_pairs"]:
        raise ValueError(
            "Cross-run near-duplicate event text found at similarity "
            f">={NEAR_DUPLICATE_SIMILARITY_THRESHOLD}: "
            f"{duplicate_audit['examples'][:3]}"
        )

    return {
        "status": "passed",
        "independent_run_groups": dict(group_counts),
        "hosts_by_label": {
            label: sorted(hosts)
            for label, hosts in hosts_by_label.items()
        },
        "event_sources_by_label": {
            label: dict(counts)
            for label, counts in event_source_counts.items()
        },
        "cross_run_duplicate_audit": duplicate_audit,
        "shortcut_audit": {
            "status": "passed",
            "flag_counts": dict(shortcut_counts),
        },
    }


def group_labels(rows: list[dict[str, Any]]) -> dict[str, str]:
    labels: dict[str, set[str]] = collections.defaultdict(set)
    for row in rows:
        labels[str(row["group_id"])].add(row["label"])
    mixed = sorted(group for group, values in labels.items() if len(values) != 1)
    if mixed:
        raise ValueError(
            "Each attack-run group must have exactly one provenance label; "
            f"mixed-label groups: {mixed[:10]}"
        )
    return {
        group: next(iter(values))
        for group, values in labels.items()
    }


def make_grouped_folds(
    rows: list[dict[str, Any]],
    n_splits: int,
    seed: int,
) -> list[tuple[set[str], set[str]]]:
    if n_splits < 3:
        raise ValueError("At least 3 folds are required for grouped CV")
    labels_by_group = group_labels(rows)
    groups_by_label = {
        label: sorted(
            group
            for group, group_label in labels_by_group.items()
            if group_label == label
        )
        for label in sorted(LABELS)
    }
    minimum_groups = max(n_splits, MIN_GROUPS_PER_LABEL)
    insufficient = {
        label: len(groups)
        for label, groups in groups_by_label.items()
        if len(groups) < minimum_groups
    }
    if insufficient:
        counts = ", ".join(
            f"{label}={len(groups)}"
            for label, groups in sorted(groups_by_label.items())
        )
        raise ValueError(
            f"Need at least {minimum_groups} independent run groups per "
            f"label; found {counts}. No model was trained."
        )

    rng = random.Random(seed)
    fold_groups = [set() for _ in range(n_splits)]
    for label in sorted(LABELS):
        groups = list(groups_by_label[label])
        rng.shuffle(groups)
        for index, group in enumerate(groups):
            fold_groups[index % n_splits].add(group)

    all_groups = set(labels_by_group)
    folds = []
    for test_groups in fold_groups:
        train_groups = all_groups - test_groups
        if not test_groups or not train_groups:
            raise ValueError("Grouped CV produced an empty fold")
        for label in LABELS:
            if not any(labels_by_group[group] == label for group in test_groups):
                raise ValueError("A test fold is missing a class")
            if not any(labels_by_group[group] == label for group in train_groups):
                raise ValueError("A training fold is missing a class")
        folds.append((train_groups, test_groups))
    return folds


def split_training_groups(
    rows: list[dict[str, Any]],
    train_groups: set[str],
    seed: int,
) -> tuple[set[str], set[str]]:
    labels_by_group = group_labels(rows)
    rng = random.Random(seed)
    validation_groups = set()
    for label in sorted(LABELS):
        candidates = sorted(
            group
            for group in train_groups
            if labels_by_group[group] == label
        )
        if len(candidates) < 2:
            raise ValueError(
                "Each outer training fold needs at least two groups per "
                "label for an inner grouped validation split"
            )
        rng.shuffle(candidates)
        validation_groups.add(candidates[0])
    return train_groups - validation_groups, validation_groups


def indices_for_groups(
    rows: list[dict[str, Any]],
    groups: set[str],
) -> list[int]:
    return [
        index
        for index, row in enumerate(rows)
        if str(row["group_id"]) in groups
    ]


def binary_metrics(
    rows: list[dict[str, Any]],
    predictions: list[str | None],
) -> dict[str, Any]:
    if len(rows) != len(predictions) or not rows:
        raise ValueError("Metrics require nonempty, aligned predictions")
    true_positive = false_positive = false_negative = true_negative = 0
    invalid = 0
    for row, prediction in zip(rows, predictions):
        actual = row["label"]
        if prediction is None:
            invalid += 1
        if actual == "attack":
            if prediction == "attack":
                true_positive += 1
            else:
                false_negative += 1
        elif prediction == "attack":
            false_positive += 1
        else:
            true_negative += 1

    precision = (
        true_positive / (true_positive + false_positive)
        if true_positive + false_positive
        else 0.0
    )
    recall = (
        true_positive / (true_positive + false_negative)
        if true_positive + false_negative
        else 0.0
    )
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )
    benign_count = sum(row["label"] == "benign" for row in rows)
    specificity = (
        true_negative / benign_count if benign_count else None
    )
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "specificity": specificity,
        "balanced_accuracy": (
            (recall + specificity) / 2
            if specificity is not None
            else None
        ),
        "false_positive_rate": (
            false_positive / benign_count if benign_count else None
        ),
        "invalid_rate": invalid / len(rows),
        "examples": len(rows),
        "attack_examples": sum(row["label"] == "attack" for row in rows),
        "benign_examples": benign_count,
    }


def choose_threshold(
    probabilities: list[float],
    actual: list[bool],
) -> tuple[float, dict[str, Any]]:
    if len(probabilities) != len(actual) or not actual:
        raise ValueError("Threshold selection requires aligned validation data")
    candidates = sorted({0.0, 0.5, 1.0, *probabilities})
    best_threshold = 0.5
    best_metrics = None
    best_key = None
    validation_rows = [
        {"label": "attack" if value else "benign"}
        for value in actual
    ]
    for threshold in candidates:
        predictions = [
            "attack" if probability >= threshold else "benign"
            for probability in probabilities
        ]
        metrics = binary_metrics(validation_rows, predictions)
        key = (metrics["f1"], -abs(threshold - 0.5))
        if best_key is None or key > best_key:
            best_key = key
            best_threshold = threshold
            best_metrics = metrics
    if best_metrics is None:
        raise RuntimeError("Unable to select a validation threshold")
    return best_threshold, best_metrics


def _interpolated_percentile(values: list[float], percentile: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("Cannot calculate a percentile from no values")
    position = (len(ordered) - 1) * percentile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def _group_counts(
    rows: list[dict[str, Any]],
    predictions: list[str | None],
) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = collections.defaultdict(
        lambda: {
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "tn": 0,
            "invalid": 0,
            "positive": 0,
            "negative": 0,
        }
    )
    for row, prediction in zip(rows, predictions):
        entry = counts[str(row["group_id"])]
        if row["label"] == "attack":
            entry["positive"] += 1
            if prediction == "attack":
                entry["tp"] += 1
            else:
                entry["fn"] += 1
        else:
            entry["negative"] += 1
            if prediction == "attack":
                entry["fp"] += 1
            else:
                entry["tn"] += 1
        if prediction is None:
            entry["invalid"] += 1
    return counts


def _metrics_from_counts(counts: dict[str, int]) -> dict[str, float]:
    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    specificity = (
        counts["tn"] / counts["negative"] if counts["negative"] else 0.0
    )
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "specificity": specificity,
        "balanced_accuracy": (recall + specificity) / 2,
        "false_positive_rate": (
            fp / counts["negative"] if counts["negative"] else 0.0
        ),
        "invalid_rate": (
            counts["invalid"] / (counts["positive"] + counts["negative"])
            if counts["positive"] + counts["negative"]
            else 0.0
        ),
    }


def bootstrap_group_intervals(
    rows: list[dict[str, Any]],
    predictions: dict[str, list[str | None]],
    replicates: int,
    seed: int,
) -> tuple[dict[str, dict[str, list[float]]], list[dict[str, Any]]]:
    if replicates < 100:
        raise ValueError("At least 100 bootstrap replicates are required")
    if any(len(values) != len(rows) for values in predictions.values()):
        raise ValueError("Bootstrap predictions must align with export events")
    labels_by_group = group_labels(rows)
    groups_by_label = {
        label: sorted(
            group
            for group, group_label in labels_by_group.items()
            if group_label == label
        )
        for label in sorted(LABELS)
    }
    if sum(len(groups) for groups in groups_by_label.values()) < 2:
        raise ValueError("Cluster bootstrap requires at least two run groups")
    per_model_counts = {
        name: _group_counts(rows, values)
        for name, values in predictions.items()
    }
    rng = random.Random(seed)
    sampled_metrics: dict[str, dict[str, list[float]]] = {
        name: collections.defaultdict(list)
        for name in predictions
    }
    paired_differences: dict[tuple[str, str], list[float]] = {
        (left, right): []
        for index, left in enumerate(sorted(predictions))
        for right in sorted(predictions)[index + 1:]
    }

    for _ in range(replicates):
        sampled_groups = []
        for label in sorted(LABELS):
            sampled_groups.extend(
                rng.choice(groups_by_label[label])
                for _ in range(len(groups_by_label[label]))
            )
        totals_by_model = {}
        for name, counts_by_group in per_model_counts.items():
            totals = {
                key: 0
                for key in (
                    "tp", "fp", "fn", "tn", "invalid", "positive", "negative"
                )
            }
            for group in sampled_groups:
                for key, value in counts_by_group[group].items():
                    totals[key] += value
            totals_by_model[name] = _metrics_from_counts(totals)
            for metric, value in totals_by_model[name].items():
                sampled_metrics[name][metric].append(value)
        for pair in paired_differences:
            left, right = pair
            paired_differences[pair].append(
                totals_by_model[left]["f1"]
                - totals_by_model[right]["f1"]
            )

    intervals = {
        name: {
            metric: [
                _interpolated_percentile(values, 0.025),
                _interpolated_percentile(values, 0.975),
            ]
            for metric, values in metrics.items()
        }
        for name, metrics in sampled_metrics.items()
    }
    comparisons = []
    for (left, right), values in paired_differences.items():
        comparisons.append({
            "model_a": left,
            "model_b": right,
            "metric": "f1",
            "mean_difference_a_minus_b": statistics.mean(values),
            "bootstrap_95_ci": [
                _interpolated_percentile(values, 0.025),
                _interpolated_percentile(values, 0.975),
            ],
        })
    return intervals, comparisons


def _binary_probabilities(
    head: Any,
    features: Any,
    mean: Any,
    scale: Any,
    torch: Any,
) -> list[float]:
    head.eval()
    with torch.inference_mode():
        logits = head((features - mean) / scale)
        return torch.softmax(logits, dim=-1)[:, 1].tolist()


def extract_frozen_features(
    model: Any,
    tokenizer: Any,
    rows: list[dict[str, Any]],
    *,
    max_length: int,
    batch_size: int,
    torch: Any,
) -> Any:
    token_rows = []
    for row in rows:
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": row["raw_event_text"]},
        ]
        token_ids = list(extract_input_ids(
            tokenizer.apply_chat_template(
                messages,
                tokenize=True,
                add_generation_prompt=True,
            )
        ))
        if not token_ids:
            raise ValueError(
                f"Empty model input for export record {row['record_index']}"
            )
        if len(token_ids) > max_length:
            raise ValueError(
                f"Export record {row['record_index']} has {len(token_ids)} "
                f"tokens, exceeding --max-length={max_length}"
            )
        token_rows.append(token_ids)

    pad_id = tokenizer.pad_token_id
    if pad_id is None:
        pad_id = tokenizer.eos_token_id
    if pad_id is None:
        raise ValueError("Tokenizer needs a pad or EOS token for batching")

    features = []
    model.eval()
    with torch.inference_mode():
        for start in range(0, len(token_rows), batch_size):
            batch = token_rows[start:start + batch_size]
            lengths = torch.tensor([len(row) for row in batch], dtype=torch.long)
            input_ids = torch.full(
                (len(batch), int(lengths.max())),
                fill_value=pad_id,
                dtype=torch.long,
            )
            attention_mask = torch.zeros_like(input_ids)
            for index, token_ids in enumerate(batch):
                input_ids[index, :len(token_ids)] = torch.tensor(
                    token_ids,
                    dtype=torch.long,
                )
                attention_mask[index, :len(token_ids)] = 1
            output = model(
                input_ids=input_ids,
                attention_mask=attention_mask,
                output_hidden_states=True,
                use_cache=False,
            )
            hidden = output.hidden_states[-1]
            final_indices = lengths - 1
            positions = torch.arange(len(batch))
            features.extend(
                hidden[positions, final_indices].detach().cpu()
            )
    return features


def _head_fold(
    rows: list[dict[str, Any]],
    features: list[Any],
    train_indices: list[int],
    validation_indices: list[int],
    test_indices: list[int],
    *,
    epochs: int,
    patience: int,
    learning_rate: float,
    seed: int,
    torch: Any,
) -> tuple[list[str], dict[str, Any]]:
    from torch import nn

    torch.manual_seed(seed)
    train_x = torch.stack([features[index] for index in train_indices])
    validation_x = torch.stack([
        features[index] for index in validation_indices
    ])
    test_x = torch.stack([features[index] for index in test_indices])
    train_y = torch.tensor(
        [int(rows[index]["label"] == "attack") for index in train_indices],
        dtype=torch.long,
    )
    validation_actual = [
        rows[index]["label"] == "attack"
        for index in validation_indices
    ]
    mean = train_x.mean(dim=0)
    scale = train_x.std(dim=0, unbiased=False).clamp_min(1e-6)
    train_x = (train_x - mean) / scale
    model = nn.Linear(train_x.shape[1], 2)
    class_counts = torch.bincount(train_y, minlength=2).float()
    class_weights = class_counts.sum() / (2 * class_counts.clamp_min(1))
    loss_function = nn.CrossEntropyLoss(weight=class_weights)
    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=learning_rate,
        weight_decay=0.05,
    )
    best_state = None
    best_score = float("-inf")
    best_threshold = 0.5
    best_validation_metrics = None
    stale_epochs = 0

    for _ in range(epochs):
        model.train()
        optimizer.zero_grad(set_to_none=True)
        loss_function(model(train_x), train_y).backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
        optimizer.step()

        validation_probabilities = _binary_probabilities(
            model,
            validation_x,
            mean,
            scale,
            torch,
        )
        threshold, validation_metrics = choose_threshold(
            validation_probabilities,
            validation_actual,
        )
        if validation_metrics["f1"] > best_score + 1e-9:
            best_score = validation_metrics["f1"]
            best_threshold = threshold
            best_validation_metrics = validation_metrics
            best_state = {
                name: value.detach().clone()
                for name, value in model.state_dict().items()
            }
            stale_epochs = 0
        else:
            stale_epochs += 1
            if stale_epochs >= patience:
                break

    if best_state is None or best_validation_metrics is None:
        raise RuntimeError("Frozen-head training produced no checkpoint")
    model.load_state_dict(best_state)
    test_probabilities = _binary_probabilities(
        model,
        test_x,
        mean,
        scale,
        torch,
    )
    return (
        [
            "attack" if value >= best_threshold else "benign"
            for value in test_probabilities
        ],
        {
            "decision_threshold": best_threshold,
            "validation_f1": best_score,
        },
    )


def _messages(text: str) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": text},
    ]


def _encode_lora_rows(
    tokenizer: Any,
    rows: list[dict[str, Any]],
    max_length: int,
) -> list[dict[str, Any]]:
    encoded = []
    for row in rows:
        prompt = _messages(row["raw_event_text"])
        completion = json.dumps(
            {"label": row["label"]},
            separators=(",", ":"),
        )
        full_ids = list(extract_input_ids(
            tokenizer.apply_chat_template(
                prompt + [{"role": "assistant", "content": completion}],
                tokenize=True,
                add_generation_prompt=False,
            )
        ))
        prompt_ids = list(extract_input_ids(
            tokenizer.apply_chat_template(
                prompt,
                tokenize=True,
                add_generation_prompt=True,
            )
        ))
        if full_ids[:len(prompt_ids)] != prompt_ids:
            raise ValueError(
                f"Prompt is not a token prefix for record "
                f"{row['record_index']}"
            )
        if len(full_ids) > max_length:
            raise ValueError(
                f"Export record {row['record_index']} has {len(full_ids)} "
                f"tokens, exceeding --max-length={max_length}"
            )
        if len(full_ids) <= len(prompt_ids):
            raise ValueError(
                f"No response tokens for record {row['record_index']}"
            )
        encoded.append({
            "input_ids": full_ids,
            "labels": [-100] * len(prompt_ids) + full_ids[len(prompt_ids):],
        })
    return encoded


def parse_binary_output(text: str) -> str | None:
    try:
        value = json.loads(text.strip())
    except json.JSONDecodeError:
        return None
    if (
        not isinstance(value, dict)
        or set(value) != {"label"}
        or not isinstance(value["label"], str)
        or value["label"] not in LABELS
    ):
        return None
    return value["label"]


def _train_lora_fold(
    rows: list[dict[str, Any]],
    train_indices: list[int],
    validation_indices: list[int],
    test_indices: list[int],
    tokenizer: Any,
    *,
    max_length: int,
    epochs: int,
    patience: int,
    gradient_accumulation_steps: int,
    learning_rate: float,
    max_new_tokens: int,
    seed: int,
    torch: Any,
) -> tuple[list[str | None], dict[str, Any]]:
    from peft import LoraConfig, TaskType, get_peft_model
    from transformers import AutoModelForCausalLM

    torch.manual_seed(seed)
    random.seed(seed)
    model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        torch_dtype=torch.float32,
        low_cpu_mem_usage=True,
        local_files_only=True,
    ).to("cpu")
    model.config.use_cache = False
    model = get_peft_model(
        model,
        LoraConfig(
            r=8,
            lora_alpha=16,
            lora_dropout=0.05,
            bias="none",
            task_type=TaskType.CAUSAL_LM,
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
        ),
    )
    train_rows = [rows[index] for index in train_indices]
    validation_rows = [rows[index] for index in validation_indices]
    test_rows = [rows[index] for index in test_indices]
    encoded_train = _encode_lora_rows(tokenizer, train_rows, max_length)
    encoded_validation = _encode_lora_rows(
        tokenizer,
        validation_rows,
        max_length,
    )
    class_counts = collections.Counter(row["label"] for row in train_rows)
    class_weights = {
        label: len(train_rows) / (len(LABELS) * class_counts[label])
        for label in LABELS
    }
    optimizer = torch.optim.AdamW(
        (parameter for parameter in model.parameters() if parameter.requires_grad),
        lr=learning_rate,
        weight_decay=0.01,
    )
    rng = random.Random(seed)
    best_state = None
    best_validation_loss = float("inf")
    best_epoch = 0
    stale_epochs = 0

    for epoch in range(1, epochs + 1):
        model.train()
        order = list(range(len(train_rows)))
        rng.seed(seed + epoch)
        rng.shuffle(order)
        optimizer.zero_grad(set_to_none=True)
        for position, row_index in enumerate(order):
            item = encoded_train[row_index]
            input_ids = torch.tensor([item["input_ids"]], dtype=torch.long)
            labels = torch.tensor([item["labels"]], dtype=torch.long)
            loss = model(
                input_ids=input_ids,
                labels=labels,
                use_cache=False,
            ).loss
            weighted_loss = loss * class_weights[train_rows[row_index]["label"]]
            group_start = (
                position // gradient_accumulation_steps
            ) * gradient_accumulation_steps
            group_size = min(
                gradient_accumulation_steps,
                len(order) - group_start,
            )
            (weighted_loss / group_size).backward()
            if (
                (position + 1) % gradient_accumulation_steps == 0
                or position + 1 == len(order)
            ):
                torch.nn.utils.clip_grad_norm_(
                    (
                        parameter
                        for parameter in model.parameters()
                        if parameter.requires_grad
                    ),
                    max_norm=1.0,
                )
                optimizer.step()
                optimizer.zero_grad(set_to_none=True)

        model.eval()
        validation_losses = []
        with torch.inference_mode():
            for item in encoded_validation:
                input_ids = torch.tensor([item["input_ids"]], dtype=torch.long)
                labels = torch.tensor([item["labels"]], dtype=torch.long)
                validation_losses.append(float(model(
                    input_ids=input_ids,
                    labels=labels,
                    use_cache=False,
                ).loss))
        validation_loss = sum(validation_losses) / len(validation_losses)
        if validation_loss < best_validation_loss - 1e-6:
            best_validation_loss = validation_loss
            best_epoch = epoch
            best_state = {
                name: parameter.detach().clone()
                for name, parameter in model.named_parameters()
                if parameter.requires_grad
            }
            stale_epochs = 0
        else:
            stale_epochs += 1
            if stale_epochs >= patience:
                break

    if best_state is None:
        raise RuntimeError("LoRA fold training produced no checkpoint")
    for name, parameter in model.named_parameters():
        if name in best_state:
            parameter.data.copy_(best_state[name])
    model.eval()
    predictions = []
    with torch.inference_mode():
        for row in test_rows:
            prompt_ids = extract_input_ids(
                tokenizer.apply_chat_template(
                    _messages(row["raw_event_text"]),
                    tokenize=True,
                    add_generation_prompt=True,
                    return_tensors="pt",
                )
            )
            generated = model.generate(
                input_ids=prompt_ids,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                pad_token_id=tokenizer.eos_token_id,
                use_cache=True,
            )
            answer = tokenizer.decode(
                generated[0, prompt_ids.shape[1]:],
                skip_special_tokens=True,
            )
            predictions.append(parse_binary_output(answer))
    del model
    return predictions, {
        "selected_epoch": best_epoch,
        "validation_loss": best_validation_loss,
    }


def _mean_std(values: list[float]) -> dict[str, float]:
    return {
        "mean": statistics.mean(values),
        "std": statistics.stdev(values) if len(values) > 1 else 0.0,
    }


def main() -> None:
    args = parse_args()
    if (
        args.folds < 3
        or args.bootstrap_replicates < 100
        or args.max_length < 64
        or args.batch_size < 1
        or args.threads < 1
        or args.head_epochs < 1
        or args.head_patience < 1
        or args.lora_epochs < 1
        or args.lora_patience < 1
        or args.learning_rate <= 0
        or args.nb_alpha <= 0
    ):
        raise ValueError("Grouped CV options are out of range")

    input_path = args.input.resolve()
    dataset_files = dataset_references({"input": input_path})
    rows, integrity_audit = load_export(input_path, include_audit=True)
    folds = make_grouped_folds(rows, args.folds, args.seed)
    output_dir = args.output_dir.resolve()
    if output_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing output directory: {output_dir}"
        )

    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    import torch
    import transformers
    from transformers import AutoModelForCausalLM, AutoTokenizer

    torch.set_num_threads(args.threads)
    torch.set_num_interop_threads(1)
    started = time.monotonic()
    tokenizer = AutoTokenizer.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        local_files_only=True,
    )
    feature_model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        torch_dtype=torch.float32,
        low_cpu_mem_usage=True,
        local_files_only=True,
    ).to("cpu")
    features = extract_frozen_features(
        feature_model,
        tokenizer,
        rows,
        max_length=args.max_length,
        batch_size=args.batch_size,
        torch=torch,
    )
    del feature_model
    import gc
    gc.collect()

    model_names = (
        "naive_bayes",
        "frozen_head",
        "lora_adapter",
    )
    out_of_fold: dict[str, list[str | None]] = {
        name: [None] * len(rows)
        for name in model_names
    }
    out_of_fold_filled = {name: set() for name in model_names}
    fold_results = []
    fold_by_record = {}

    for fold_number, (train_groups, test_groups) in enumerate(folds, 1):
        inner_seed = args.seed + fold_number
        fit_groups, validation_groups = split_training_groups(
            rows,
            train_groups,
            inner_seed,
        )
        fit_indices = indices_for_groups(rows, fit_groups)
        validation_indices = indices_for_groups(rows, validation_groups)
        test_indices = indices_for_groups(rows, test_groups)
        fold_by_record.update({
            index: fold_number
            for index in test_indices
        })
        fit_rows = [rows[index] for index in fit_indices]
        validation_rows = [rows[index] for index in validation_indices]
        test_rows = [rows[index] for index in test_indices]
        print(
            f"Fold {fold_number}/{len(folds)}: "
            f"{len(fit_groups)} fit groups, "
            f"{len(validation_groups)} validation groups, "
            f"{len(test_groups)} test groups",
            flush=True,
        )

        naive_bayes = MultinomialNaiveBayes(
            ["benign", "attack"],
            alpha=args.nb_alpha,
        )
        naive_bayes.fit(
            [row["raw_event_text"] for row in fit_rows],
            [row["label"] for row in fit_rows],
            equal_priors=True,
        )
        nb_validation_probabilities = [
            naive_bayes.probabilities(row["raw_event_text"])["attack"]
            for row in validation_rows
        ]
        nb_threshold, nb_validation_metrics = choose_threshold(
            nb_validation_probabilities,
            [row["label"] == "attack" for row in validation_rows],
        )
        nb_predictions = [
            (
                "attack"
                if naive_bayes.probabilities(row["raw_event_text"])["attack"]
                >= nb_threshold
                else "benign"
            )
            for row in test_rows
        ]

        head_predictions, head_details = _head_fold(
            rows,
            features,
            fit_indices,
            validation_indices,
            test_indices,
            epochs=args.head_epochs,
            patience=args.head_patience,
            learning_rate=args.learning_rate,
            seed=args.seed + fold_number,
            torch=torch,
        )
        lora_predictions, lora_details = _train_lora_fold(
            rows,
            fit_indices,
            validation_indices,
            test_indices,
            tokenizer,
            max_length=args.max_length,
            epochs=args.lora_epochs,
            patience=args.lora_patience,
            gradient_accumulation_steps=4,
            learning_rate=args.learning_rate,
            max_new_tokens=16,
            seed=args.seed + fold_number,
            torch=torch,
        )
        fold_predictions = {
            "naive_bayes": nb_predictions,
            "frozen_head": head_predictions,
            "lora_adapter": lora_predictions,
        }
        fold_metrics = {}
        for model_name, predictions in fold_predictions.items():
            if len(predictions) != len(test_indices):
                raise RuntimeError(
                    f"{model_name} returned {len(predictions)} predictions "
                    f"for {len(test_indices)} shared test events"
                )
            for index, prediction in zip(test_indices, predictions):
                out_of_fold[model_name][index] = prediction
                out_of_fold_filled[model_name].add(index)
            fold_metrics[model_name] = binary_metrics(
                test_rows,
                predictions,
            )
        fold_results.append({
            "fold": fold_number,
            "outer_split_seed": args.seed,
            "inner_validation_seed": inner_seed,
            "fit_group_count": len(fit_groups),
            "validation_group_count": len(validation_groups),
            "test_group_count": len(test_groups),
            "test_event_count": len(test_rows),
            "fit_groups": sorted(fit_groups),
            "validation_groups": sorted(validation_groups),
            "test_groups": sorted(test_groups),
            "test_record_indices": test_indices,
            "metrics": fold_metrics,
            "training": {
                "naive_bayes": {
                    "decision_threshold": nb_threshold,
                    "validation_f1": nb_validation_metrics["f1"],
                    "alpha": args.nb_alpha,
                },
                "frozen_head": head_details,
                "lora_adapter": lora_details,
            },
        })
        gc.collect()

    for model_name, filled_indices in out_of_fold_filled.items():
        if len(filled_indices) != len(rows):
            raise RuntimeError(
                f"{model_name} did not predict every export event"
            )

    fold_summary = {}
    metric_names = (
        "precision",
        "recall",
        "f1",
        "specificity",
        "balanced_accuracy",
        "false_positive_rate",
        "invalid_rate",
    )
    for model_name in model_names:
        fold_summary[model_name] = {}
        for metric in metric_names:
            fold_summary[model_name][metric] = _mean_std([
                result["metrics"][model_name][metric]
                for result in fold_results
            ])

    bootstrap_intervals, comparisons = bootstrap_group_intervals(
        rows,
        out_of_fold,
        args.bootstrap_replicates,
        args.seed,
    )
    pooled_metrics = {
        model_name: binary_metrics(rows, predictions)
        for model_name, predictions in out_of_fold.items()
    }
    group_counts = collections.Counter(
        group_labels(rows).values()
    )
    independent_group_counts = {
        label: sum(
            group_label == label
            for group_label in group_labels(rows).values()
        )
        for label in sorted(LABELS)
    }
    exploratory_reasons = [
        "Labels are derived from run provenance and have not been "
        "independently verified.",
    ]
    if any(
        count < EXPLORATORY_GROUPS_PER_LABEL
        for count in independent_group_counts.values()
    ):
        exploratory_reasons.append(
            "At least one class has fewer than "
            f"{EXPLORATORY_GROUPS_PER_LABEL} independent run groups."
        )
    report = {
        "method": "Stratified grouped k-fold CV by attack-run group_id",
        "result_status": "exploratory",
        "exploratory_assessment": {
            "status": "exploratory",
            "reasons": exploratory_reasons,
            "minimum_groups_required_per_label": MIN_GROUPS_PER_LABEL,
            "groups_per_label_for_size_assessment": (
                EXPLORATORY_GROUPS_PER_LABEL
            ),
        },
        "input_sha256": dataset_files["input"]["sha256"],
        "input_file": dataset_files["input"]["path"],
        "dataset_files": dataset_files,
        "dataset_source": dataset_files["input"]["source"],
        "dataset_integrity_audit": integrity_audit,
        "label_provenance": (
            "Labels are consumed as exported from attack-run/benign-run "
            "provenance; this script does not relabel or independently verify "
            "them."
        ),
        "positive_class": "attack",
        "groups": {
            "total": len(group_labels(rows)),
            "by_label": dict(group_counts),
            "independent_run_groups_by_label": independent_group_counts,
        },
        "events": len(rows),
        "fold_count": args.folds,
        "folds": fold_results,
        "fold_metric_mean_and_std": fold_summary,
        "pooled_out_of_fold_metrics": pooled_metrics,
        "cluster_bootstrap_95_confidence_intervals": bootstrap_intervals,
        "paired_bootstrap_f1_comparisons": comparisons,
        "bootstrap": {
            "unit": (
                "group_id (attack run), sampled with replacement within "
                "provenance label"
            ),
            "replicates": args.bootstrap_replicates,
            "seed": args.seed,
            "interval": "percentile 2.5th to 97.5th",
            "paired_comparison_design": (
                "Each bootstrap replicate samples the same complete run "
                "groups for every model."
            ),
        },
        "randomness": {
            "base_seed": args.seed,
            "outer_fold_seed": args.seed,
            "inner_validation_seed_by_fold": {
                str(fold_number): args.seed + fold_number
                for fold_number in range(1, args.folds + 1)
            },
            "training_seed_by_fold": {
                str(fold_number): args.seed + fold_number
                for fold_number in range(1, args.folds + 1)
            },
            "lora_epoch_order": "seed + epoch within each fold",
        },
        "models": {
            "naive_bayes": (
                "Two-stage not needed for this binary task; word unigram/"
                "bigram multinomial Naive Bayes, fitted per fold."
            ),
            "frozen_head": (
                "Binary linear head trained per fold on frozen final-prompt "
                "SmolLM2 hidden-state features."
            ),
            "lora_adapter": (
                "Fresh fold-specific binary LoRA adapter trained from the "
                "pinned base model; invalid JSON labels count as missed "
                "attacks and are included in invalid_rate."
            ),
        },
        "base_model": MODEL_ID,
        "base_model_revision": MODEL_REVISION,
        "training_configuration": {
            "folds": args.folds,
            "seed": args.seed,
            "bootstrap_replicates": args.bootstrap_replicates,
            "max_length": args.max_length,
            "feature_batch_size": args.batch_size,
            "torch_threads": args.threads,
            "frozen_head": {
                "epochs": args.head_epochs,
                "patience": args.head_patience,
                "weight_decay": 0.05,
                "learning_rate": args.learning_rate,
            },
            "lora_adapter": {
                "epochs": args.lora_epochs,
                "patience": args.lora_patience,
                "rank": 8,
                "alpha": 16,
                "dropout": 0.05,
                "gradient_accumulation_steps": 4,
                "max_new_tokens": 16,
                "learning_rate": args.learning_rate,
            },
            "naive_bayes": {"alpha": args.nb_alpha},
        },
        "software": {
            "python": sys.version.split()[0],
            "torch": torch.__version__,
            "transformers": transformers.__version__,
        },
        "settings": {
            "max_length": args.max_length,
            "feature_batch_size": args.batch_size,
            "torch_threads": args.threads,
            "frozen_head_epochs": args.head_epochs,
            "frozen_head_patience": args.head_patience,
            "frozen_head_weight_decay": 0.05,
            "lora_epochs": args.lora_epochs,
            "lora_patience": args.lora_patience,
            "lora_rank": 8,
            "lora_alpha": 16,
            "lora_dropout": 0.05,
            "lora_gradient_accumulation_steps": 4,
            "lora_max_new_tokens": 16,
            "learning_rate": args.learning_rate,
            "naive_bayes_alpha": args.nb_alpha,
            "decision_thresholds_selected_on": (
                "Inner validation groups only; outer test groups are not used."
            ),
        },
        "metric_policy": {
            "invalid_lora_outputs": (
                "Invalid attack outputs count as false negatives; invalid "
                "benign outputs count as true negatives. Invalid outputs "
                "never count as positive predictions and are reported "
                "separately."
            ),
            "false_positive_rate": (
                "False positives divided by all benign events, including "
                "benign events with invalid LoRA outputs, which are counted "
                "as true negatives."
            ),
            "specificity": (
                "True negatives divided by all benign events; invalid benign "
                "outputs count as true negatives."
            ),
            "balanced_accuracy": (
                "Arithmetic mean of attack recall and benign specificity."
            ),
            "weighting": (
                "Event-level metrics; confidence intervals resample complete "
                "run groups to account for within-run dependence."
            ),
        },
        "elapsed_seconds": time.monotonic() - started,
        "limitations": [
            "Grouped CV does not independently verify exporter labels.",
            "Run-group splitting controls same-run leakage, not markers or "
            "scenario-specific shortcuts shared across different runs.",
            "The binary export provides no attack-category labels; category "
            "metrics are not calculated.",
            "All predictions are for human review and must not trigger "
            "infrastructure actions.",
        ],
    }
    validate_metric_report(report)
    output_dir.mkdir(parents=True)
    predictions_path = output_dir / "out_of_fold_predictions.jsonl"
    with predictions_path.open("x", encoding="utf-8", newline="\n") as handle:
        for index, row in enumerate(rows):
            item = {
                "record_index": index,
                "fold": fold_by_record[index],
                "window_id": row["window_id"],
                "group_id": row["group_id"],
                "run_id": row["run_id"],
                "host": row["host"],
                "source": row["source"],
                "event_id": row["event_id"],
                "label": row["label"],
                **{
                    model_name: out_of_fold[model_name][index]
                    for model_name in model_names
                },
            }
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    (output_dir / "grouped_cv_report.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )
    print(f"Saved grouped CV report to {output_dir}")


if __name__ == "__main__":
    main()
