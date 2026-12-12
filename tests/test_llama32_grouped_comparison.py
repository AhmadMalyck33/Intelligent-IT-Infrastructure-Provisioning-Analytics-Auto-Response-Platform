import json

import pytest

from training.compare_llama32_grouped_folds import (
    classification_metrics,
    load_fold_manifest,
    make_category_grouped_folds,
    parse_prediction,
)


def test_prediction_parser_requires_exact_output_contract():
    categories = {"T1059.004"}

    assert parse_prediction(
        '{"label":"attack","category":"T1059.004"}',
        categories,
    ) == {"label": "attack", "category": "T1059.004"}
    assert parse_prediction(
        '{"label":"benign","category":"None"}',
        categories,
    ) == {"label": "benign", "category": "None"}
    assert parse_prediction(
        '{"label":"attack","category":"T1059.004","reason":"extra"}',
        categories,
    ) is None
    assert parse_prediction(
        '{"label":"benign","category":"T1059.004"}',
        categories,
    ) is None
    assert parse_prediction("not-json", categories) is None


def test_invalid_rate_is_reported_separately_and_invalid_is_wrong():
    rows = [
        {"label": "attack", "category": "T1059.004"},
        {"label": "benign", "category": "None"},
    ]

    metrics = classification_metrics(
        rows,
        [{"label": "attack", "category": "T1059.004"}, None],
    )

    assert metrics == {
        "examples": 2,
        "label_accuracy": 0.5,
        "category_accuracy": 0.5,
        "invalid_output_count": 1,
        "invalid_output_rate": 0.5,
    }


def test_fold_manifest_rejects_nonmatching_schema(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps({"schema_version": 1}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="unsupported schema or model"):
        load_fold_manifest(manifest_path)


def test_category_grouped_folds_hold_out_runs_without_hiding_categories():
    rows = []
    for category in ("T1001", "T1002", "T1003", "T1004", "T1005"):
        for index in range(2):
            rows.append({
                "group_id": f"{category}-run-{index}",
                "label": "attack",
                "category": category,
            })
    for index in range(5):
        rows.append({
            "group_id": f"benign-run-{index}",
            "label": "benign",
            "category": "None",
        })

    folds = make_category_grouped_folds(rows, n_splits=5, seed=42)

    for train_groups, test_groups in folds:
        assert train_groups.isdisjoint(test_groups)
        assert {row["group_id"] for row in rows} == train_groups | test_groups
        train_categories = {
            row["category"]
            for row in rows
            if row["group_id"] in train_groups and row["label"] == "attack"
        }
        test_categories = {
            row["category"]
            for row in rows
            if row["group_id"] in test_groups and row["label"] == "attack"
        }
        assert test_categories <= train_categories


def test_category_grouped_folds_fail_for_single_run_category():
    rows = [
        {"group_id": "attack-1", "label": "attack", "category": "T1001"},
        {"group_id": "benign-1", "label": "benign", "category": "None"},
    ]

    with pytest.raises(ValueError, match="at least two independent"):
        make_category_grouped_folds(rows, n_splits=3, seed=42)
