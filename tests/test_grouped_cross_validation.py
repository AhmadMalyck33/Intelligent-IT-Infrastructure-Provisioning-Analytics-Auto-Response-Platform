import json

import pytest

from training import grouped_cross_validation as cv


def export_rows(attack_groups=3, benign_groups=3):
    rows = []
    for label, count in (("attack", attack_groups), ("benign", benign_groups)):
        for group_number in range(count):
            rows.append({
                "window_id": f"window-{label}-{group_number}",
                "group_id": f"{label}-{group_number}",
                "host": "lab-host",
                "source": "journald:lab-host",
                "raw_event_text": f"event {label} {group_number}",
                "label": label,
            })
    return rows


def test_load_export_checks_schema_and_provenance(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        "\n".join(json.dumps(row) for row in export_rows()) + "\n",
        encoding="utf-8",
    )

    rows = cv.load_export(path)

    assert len(rows) == 6
    assert rows[0]["record_index"] == 0
    assert rows[0]["group_id"] == "attack-0"


def test_grouped_folds_keep_each_run_wholly_in_one_fold():
    rows = export_rows(attack_groups=5, benign_groups=5)

    folds = cv.make_grouped_folds(rows, n_splits=5, seed=42)

    for train_groups, test_groups in folds:
        assert train_groups.isdisjoint(test_groups)
        assert len(test_groups) == 2
        assert {
            row["label"]
            for row in rows
            if row["group_id"] in test_groups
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
            if row["group_id"] in validation_groups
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
    assert metrics["invalid_rate"] == 0.5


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
