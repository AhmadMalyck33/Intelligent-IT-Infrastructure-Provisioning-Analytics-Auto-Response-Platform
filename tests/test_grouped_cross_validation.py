import json
from datetime import datetime, timedelta, timezone

import pytest

from training import grouped_cross_validation as cv


def export_rows(attack_groups=5, benign_groups=5):
    rows = []
    for label, count in (("attack", attack_groups), ("benign", benign_groups)):
        for group_number in range(count):
            ordinal = group_number + (
                attack_groups if label == "benign" else 0
            )
            vocabulary = (
                "amber", "birch", "cobalt", "drizzle", "ember", "fossil",
                "granite", "hazel", "indigo", "juniper", "kernel",
                "lantern", "marble", "nectar", "opal", "willow",
            )
            words = [
                vocabulary[(ordinal * 7 + offset * 3) % len(vocabulary)]
                for offset in range(8)
            ]
            run_id = (1000 if label == "attack" else 2000) + group_number
            started = datetime(
                2026,
                1,
                1,
                tzinfo=timezone.utc,
            ) + timedelta(seconds=run_id)
            rows.append({
                "window_id": f"window-{run_id}",
                "group_id": run_id,
                "run_id": run_id,
                "host": "lab-host",
                "event_host": "lab-host",
                "source": "systemd:journal:ssh",
                "journal_unit": "ssh.service",
                "journal_facility": "",
                "event_id": f"cursor-{run_id}",
                "raw_event_text": f"telemetry {label} {' '.join(words)}",
                "label": label,
                "category": (
                    "T1059.004" if label == "attack" else "None"
                ),
                "technique_id": (
                    "T1059.004" if label == "attack" else "BENIGN"
                ),
                "provenance": (
                    "attack_run" if label == "attack"
                    else "benign_workload_run"
                ),
                "scenario_markers": [],
                "host_catalog": ["lab-host"],
                "scenario_marker_catalog": [],
                "window_started_at": started.isoformat(),
                "window_completed_at": (
                    started + timedelta(minutes=1)
                ).isoformat(),
                "leakage_flags": [],
            })
    return rows


def test_load_export_checks_schema_and_provenance(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        "\n".join(json.dumps(row) for row in export_rows()) + "\n",
        encoding="utf-8",
    )

    rows = cv.load_export(path)

    assert len(rows) == 10
    assert rows[0]["record_index"] == 0
    assert rows[0]["group_id"] == "1000"


def test_grouped_folds_keep_each_run_wholly_in_one_fold():
    rows = export_rows(attack_groups=5, benign_groups=5)

    folds = cv.make_grouped_folds(rows, n_splits=5, seed=42)

    for train_groups, test_groups in folds:
        assert train_groups.isdisjoint(test_groups)
        assert len(test_groups) == 2
        assert {
            row["label"]
            for row in rows
            if str(row["group_id"]) in test_groups
        } == {"attack", "benign"}
        fit_groups, validation_groups = cv.split_training_groups(
            rows,
            train_groups,
            seed=42,
        )
        assert fit_groups.isdisjoint(validation_groups)
        assert validation_groups.isdisjoint(test_groups)
        assert {
            row["label"]
            for row in rows
            if str(row["group_id"]) in validation_groups
        } == {"attack", "benign"}


def test_grouped_folds_refuse_too_few_independent_runs():
    with pytest.raises(ValueError, match="at least 5 independent run groups"):
        cv.make_grouped_folds(
            export_rows(attack_groups=6, benign_groups=4),
            n_splits=5,
            seed=42,
        )


def test_group_labels_cannot_cross_provenance_classes():
    rows = export_rows()
    rows.append({
        **rows[0],
        "window_id": "extra-window",
        "label": "benign",
    })

    with pytest.raises(ValueError, match="exactly one provenance label"):
        cv.group_labels(rows)


def test_invalid_lora_output_is_a_missed_attack_and_reported():
    rows = [
        {"label": "attack"},
        {"label": "attack"},
        {"label": "benign"},
        {"label": "benign"},
    ]

    metrics = cv.binary_metrics(
        rows,
        ["attack", None, "attack", None],
    )

    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5
    assert metrics["f1"] == 0.5
    assert metrics["false_positive_rate"] == 0.5
    assert metrics["specificity"] == 0.5
    assert metrics["balanced_accuracy"] == 0.5
    assert metrics["invalid_rate"] == 0.5


def test_invalid_benign_output_is_not_counted_as_a_false_positive():
    rows = [
        {"label": "attack"},
        {"label": "benign"},
    ]

    metrics = cv.binary_metrics(rows, ["attack", None])

    assert metrics["specificity"] == 1.0
    assert metrics["false_positive_rate"] == 0.0
    assert metrics["invalid_rate"] == 0.5


def test_export_integrity_rejects_host_source_and_provenance_mismatches():
    rows = export_rows(attack_groups=5, benign_groups=5)

    wrong_host = [dict(row) for row in rows]
    wrong_host[0]["event_host"] = "other-host"
    with pytest.raises(ValueError, match="Observed host disagrees"):
        cv.validate_export_rows(wrong_host)

    wrong_source = [dict(row) for row in rows]
    wrong_source[0]["source"] = "systemd:journal:auditd"
    with pytest.raises(ValueError, match="source disagrees"):
        cv.validate_export_rows(wrong_source)

    wrong_provenance = [dict(row) for row in rows]
    wrong_provenance[0]["provenance"] = "benign_workload_run"
    with pytest.raises(ValueError, match="Provenance and label disagree"):
        cv.validate_export_rows(wrong_provenance)

    wrong_category = [dict(row) for row in rows]
    wrong_category[0]["category"] = "None"
    with pytest.raises(ValueError, match="Category disagrees with run provenance"):
        cv.validate_export_rows(wrong_category)


def test_export_integrity_rejects_cross_run_duplicates_and_shortcuts():
    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[1]["raw_event_text"] = rows[0]["raw_event_text"]
    with pytest.raises(ValueError, match="Cross-run duplicate"):
        cv.validate_export_rows(rows)

    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[1]["event_id"] = rows[0]["event_id"]
    with pytest.raises(ValueError, match="Cross-run duplicate"):
        cv.validate_export_rows(rows)

    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[0]["raw_event_text"] += " run_id=1000"
    rows[0]["leakage_flags"] = ["marker_word", "run_id"]
    with pytest.raises(ValueError, match="shortcut"):
        cv.validate_export_rows(rows)


def test_export_integrity_rejects_near_duplicates_and_group_conflicts():
    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[1]["raw_event_text"] = (
        rows[0]["raw_event_text"][:-1] + "x"
    )
    with pytest.raises(ValueError, match="Cross-run near-duplicate"):
        cv.validate_export_rows(rows)

    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[1]["host"] = "other-host"
    rows[1]["event_host"] = "other-host"
    for row in rows:
        row["host_catalog"] = ["lab-host", "other-host"]
    with pytest.raises(ValueError, match="same hosts"):
        cv.validate_export_rows(rows)


def test_export_integrity_rejects_mixed_event_sources():
    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[0]["journal_unit"] = "auditd"
    rows[0]["journal_facility"] = "22"
    rows[0]["source"] = "systemd:journal:auditd"

    with pytest.raises(ValueError, match="same event sources"):
        cv.validate_export_rows(rows)


def test_export_integrity_rejects_duplicate_run_and_mixed_run_provenance():
    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[1]["run_id"] = rows[0]["run_id"]
    with pytest.raises(ValueError, match="group_id and run_id disagree"):
        cv.validate_export_rows(rows)

    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[5]["group_id"] = rows[0]["group_id"]
    rows[5]["run_id"] = rows[0]["run_id"]
    rows[5]["window_id"] = rows[0]["window_id"]
    with pytest.raises(ValueError, match="inconsistent host, provenance"):
        cv.validate_export_rows(rows)


def test_validation_rejects_timestamp_without_timezone_and_bad_window():
    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[0]["window_started_at"] = "2026-01-01T00:00:00"

    with pytest.raises(ValueError, match="must include a timezone"):
        cv.validate_export_rows(rows)

    rows = export_rows(attack_groups=5, benign_groups=5)
    rows[0]["window_completed_at"] = rows[0]["window_started_at"]
    with pytest.raises(ValueError, match="Invalid run window"):
        cv.validate_export_rows(rows)


def test_load_export_rejects_insufficient_independent_groups(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        "\n".join(
            json.dumps(row)
            for row in export_rows(attack_groups=5, benign_groups=4)
        ) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="at least 5 independent"):
        cv.load_export(path)


def test_grouped_cv_splits_and_bootstrap_are_reproducible():
    rows = export_rows(attack_groups=6, benign_groups=6)

    folds_a = cv.make_grouped_folds(rows, n_splits=5, seed=31)
    folds_b = cv.make_grouped_folds(rows, n_splits=5, seed=31)
    intervals_a, comparisons_a = cv.bootstrap_group_intervals(
        rows,
        {"model_a": [row["label"] for row in rows]},
        replicates=100,
        seed=31,
    )
    intervals_b, comparisons_b = cv.bootstrap_group_intervals(
        rows,
        {"model_a": [row["label"] for row in rows]},
        replicates=100,
        seed=31,
    )

    assert folds_a == folds_b
    assert intervals_a == intervals_b
    assert comparisons_a == comparisons_b == []


def test_group_bootstrap_pairs_models_on_same_run_samples():
    rows = export_rows()
    perfect = [
        row["label"]
        for row in rows
    ]
    all_benign = ["benign"] * len(rows)

    intervals, comparisons = cv.bootstrap_group_intervals(
        rows,
        {
            "perfect": perfect,
            "baseline": all_benign,
        },
        replicates=200,
        seed=7,
    )

    assert intervals["perfect"]["f1"] == [1.0, 1.0]
    assert intervals["baseline"]["f1"] == [0.0, 0.0]
    assert comparisons == [{
        "model_a": "baseline",
        "model_b": "perfect",
        "metric": "f1",
        "mean_difference_a_minus_b": -1.0,
        "bootstrap_95_ci": [-1.0, -1.0],
    }]


def test_binary_lora_parser_rejects_malformed_or_extended_output():
    assert cv.parse_binary_output('{"label":"attack"}') == "attack"
    assert cv.parse_binary_output('{"label":"benign"}') == "benign"
    assert cv.parse_binary_output(
        '{"label":"attack","explanation":"extra"}'
    ) is None
    assert cv.parse_binary_output('{"label":["attack"]}') is None
    assert cv.parse_binary_output("Traceback: private/path") is None
