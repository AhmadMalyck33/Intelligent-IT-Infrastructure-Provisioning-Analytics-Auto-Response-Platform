import json
import math
from types import SimpleNamespace

from training.train_cpu_lora import (
    ModelPrediction,
    SYSTEM_PROMPT,
    VALID_CATEGORIES,
    artifact_metadata,
    detection_class_weights,
    format_prompt_messages,
    load_splits,
    parse_prediction,
    prediction_from_text,
    score_predictions,
)


def test_lora_artifact_metadata_identifies_adapter_and_pinned_tokenizer() -> None:
    metadata = artifact_metadata()

    assert metadata["artifact_type"] == "peft_lora_adapter"
    assert metadata["artifact_version"] == "1"
    assert metadata["architecture"] == "causal_language_model_with_peft_lora"
    assert metadata["base_model_revision"] == (
        "12fd25f77366fa6b3b4b768ec3050bf629380bac"
    )
    assert metadata["tokenizer"]["revision"] == metadata[
        "base_model_revision"
    ]


def _row(detected: bool, category: str) -> dict:
    target = {
        "detected": detected,
        "category": category,
        "severity": "medium" if detected else "low",
        "explanation": "test evidence",
    }
    return {
        "sample_id": f"sample-{detected}-{category}",
        "messages": [
            {"role": "system", "content": "old system prompt"},
            {"role": "user", "content": "event evidence"},
            {"role": "assistant", "content": json.dumps(target)},
        ],
    }


def _valid_prediction(detected: bool, category: str) -> ModelPrediction:
    value = {
        "detected": detected,
        "category": category,
        "severity": "medium" if detected else "low",
        "explanation": "test evidence",
    }
    return ModelPrediction(value, None, json.dumps(value))


def test_detection_class_weights_balance_a_three_to_one_split() -> None:
    rows = [
        _row(True, "Attack"),
        _row(True, "Attack"),
        _row(True, "Attack"),
        _row(False, "None"),
    ]

    weights = detection_class_weights(rows)

    assert weights[False] == 2.0
    assert weights[True] == 2 / 3


def test_detection_class_weights_allow_a_normalized_soft_balance() -> None:
    rows = [
        _row(True, "Attack"),
        _row(True, "Attack"),
        _row(True, "Attack"),
        _row(False, "None"),
    ]

    weights = detection_class_weights(rows, balance_power=0.5)

    assert math.isclose(weights[False] / weights[True], math.sqrt(3))
    assert math.isclose(
        (weights[False] + 3 * weights[True]) / 4,
        1.0,
    )


def test_parser_accepts_only_consistent_known_category_json() -> None:
    valid = (
        '{"detected":true,"category":"Attack","severity":"high",'
        '"explanation":"Observed evidence"}'
    )
    benign = (
        '{"detected":false,"category":"None","severity":"low",'
        '"explanation":"No evidence"}'
    )

    assert prediction_from_text(valid, {"Attack", "None"})["category"] == "Attack"
    assert prediction_from_text(benign, {"Attack", "None"})["detected"] is False
    assert prediction_from_text(valid + " extra", {"Attack", "None"}) is None


def test_parser_reports_distinct_invalid_reasons_without_repairing_output() -> None:
    contradictory = (
        '{"detected":true,"category":"None","severity":"low",'
        '"explanation":"No security event"}'
    )
    unknown_category = (
        '{"detected":true,"category":"Unexpected","severity":"high",'
        '"explanation":"Evidence"}'
    )
    missing_field = '{"detected":false,"category":"None","severity":"low"}'
    duplicate_field = (
        '{"detected":false,"detected":true,"category":"None",'
        '"severity":"low","explanation":"No evidence"}'
    )
    empty_explanation = (
        '{"detected":false,"category":"None","severity":"low",'
        '"explanation":" "}'
    )

    assert parse_prediction(contradictory, {"Attack", "None"}).invalid_reason == (
        "detected_category_contradiction"
    )
    assert parse_prediction(unknown_category, {"Attack", "None"}).invalid_reason == (
        "unknown_category"
    )
    assert parse_prediction(missing_field, {"Attack", "None"}).invalid_reason == (
        "missing_fields:explanation"
    )
    assert parse_prediction(duplicate_field, {"Attack", "None"}).invalid_reason == (
        "duplicate_json_field"
    )
    assert parse_prediction(empty_explanation, {"Attack", "None"}).invalid_reason == (
        "empty_explanation"
    )
    malformed = parse_prediction("not JSON", {"Attack", "None"})
    assert malformed.value is None
    assert malformed.raw_output == "not JSON"


def test_inference_prompt_uses_schema_without_assistant_target() -> None:
    messages = format_prompt_messages(_row(True, "Attack"))

    assert messages[0] == {"role": "system", "content": SYSTEM_PROMPT}
    assert [message["role"] for message in messages] == ["system", "user"]
    assert "event evidence" in messages[1]["content"]
    assert all("test evidence" not in message["content"] for message in messages)


def test_metrics_count_invalid_predictions_as_wrong_and_report_valid_only() -> None:
    rows = [
        _row(False, "None"),
        _row(True, "Attack"),
        _row(False, "None"),
    ]
    predictions = [
        ModelPrediction(None, "malformed_or_missing_json", "not JSON"),
        _valid_prediction(True, "Attack"),
        _valid_prediction(True, "Attack"),
    ]

    result = score_predictions(rows, predictions, {"Attack", "None"})

    assert result["valid_output_count"] == 2
    assert result["valid_output_percentage"] == 100 * 2 / 3
    assert result["invalid_reasons"] == {"malformed_or_missing_json": 1}
    detection_all = result["all_examples_invalid_counts_wrong"]["detection"]
    assert detection_all["accuracy"] == 1 / 3
    assert detection_all["confusion_matrix"]["counts"] == [
        [0, 1, 1],
        [0, 1, 0],
    ]
    assert result["valid_predictions_only"]["detection"]["accuracy"] == 1 / 2
    assert result["all_examples_invalid_counts_wrong"]["category"]["accuracy"] == 1 / 3


def test_valid_only_metrics_are_not_applicable_when_every_output_is_invalid() -> None:
    rows = [_row(False, "None")]
    predictions = [
        ModelPrediction(None, "malformed_or_missing_json", "not JSON"),
    ]

    result = score_predictions(rows, predictions, {"Attack", "None"})

    assert result["all_examples_invalid_counts_wrong"]["detection"]["accuracy"] == 0.0
    assert result["valid_predictions_only"]["examples"] == 0
    assert result["valid_predictions_only"]["detection"]["accuracy"] is None
    assert result["valid_predictions_only"]["detection"]["precision"] is None


def test_load_splits_rejects_duplicate_event_text_across_splits(tmp_path) -> None:
    training_rows = []
    for index, category in enumerate(sorted(VALID_CATEGORIES - {"None"})):
        row = _row(True, category)
        row["sample_id"] = f"train-{index}"
        row["messages"][1]["content"] = f"training event {index}"
        training_rows.append(row)
    benign = _row(False, "None")
    benign["sample_id"] = "train-benign"
    benign["messages"][1]["content"] = "training benign event"
    training_rows.append(benign)

    validation = _row(False, "None")
    validation["sample_id"] = "validation-benign"
    validation["messages"][1]["content"] = "unique validation event"
    test = _row(False, "None")
    test["sample_id"] = "test-benign"
    test["messages"][1]["content"] = "training event 0"

    paths = {
        "train": tmp_path / "train.jsonl",
        "validation": tmp_path / "validation.jsonl",
        "test": tmp_path / "test.jsonl",
    }
    for name, rows in (
        ("train", training_rows),
        ("validation", [validation]),
        ("test", [test]),
    ):
        paths[name].write_text(
            "\n".join(json.dumps(row) for row in rows),
            encoding="utf-8",
        )

    try:
        load_splits(SimpleNamespace(**paths))
    except ValueError as error:
        assert "Duplicate event text" in str(error)
    else:
        raise AssertionError("Expected duplicate-event split validation to fail")
