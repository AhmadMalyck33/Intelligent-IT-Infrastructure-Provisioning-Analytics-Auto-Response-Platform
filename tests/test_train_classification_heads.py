import math

from training.train_classification_heads import (
    HEAD_ARTIFACT_TYPE,
    HEAD_ARTIFACT_VERSION,
    MultinomialNaiveBayes,
    add_valid_specificity_metrics,
    classification_metrics,
    classification_head_artifact_metadata,
    comparison_confusion_matrices,
    event_features,
    predictions_from_probabilities,
    threshold_for_macro_f1,
)


def test_head_artifact_metadata_pins_its_feature_extractor_contract() -> None:
    metadata = classification_head_artifact_metadata(
        576,
        ["SSH Brute Force"],
        512,
    )

    assert metadata["artifact_type"] == HEAD_ARTIFACT_TYPE
    assert metadata["artifact_version"] == HEAD_ARTIFACT_VERSION
    assert metadata["artifact_type"] != "peft_lora_adapter"
    assert metadata["base_model_revision"] == (
        "12fd25f77366fa6b3b4b768ec3050bf629380bac"
    )
    assert metadata["tokenizer"]["revision"] == metadata[
        "base_model_revision"
    ]
    assert metadata["feature_extraction"]["pooling"] == (
        "last_non_padding_hidden_state"
    )
    assert "assistant-generation-prefix" in metadata[
        "feature_extraction"
    ]["method"]


def test_event_features_remove_shared_instruction_and_include_bigrams() -> None:
    features = event_features(
        "Classify this event based only on its evidence:\n"
        "A routine login succeeded"
    )

    assert "w:classify" not in features
    assert "w:routine" in features
    assert "b:routine_login" in features
    assert "b:login_succeeded" in features


def test_naive_bayes_vocabulary_is_fit_only_on_training_documents() -> None:
    model = MultinomialNaiveBayes(["False", "True"], alpha=1.0)
    model.fit(
        [
            "routine approved report",
            "routine approved login",
            "suspicious repeated password failures",
            "suspicious repeated login failures",
        ],
        ["False", "False", "True", "True"],
    )

    probabilities = model.probabilities("novelword routine approved report")

    assert "w:novelword" not in model.vocabulary
    assert math.isclose(sum(probabilities.values()), 1.0)
    assert set(probabilities) == {"False", "True"}


def test_validation_threshold_uses_macro_f1_and_returns_its_matrix() -> None:
    threshold, metrics = threshold_for_macro_f1(
        [0.1, 0.4, 0.6, 0.9],
        [False, False, True, True],
    )

    assert threshold == 0.5
    assert metrics["macro_f1"] == 1.0
    assert metrics["confusion_matrix"]["counts"] == [[2, 0], [0, 2]]


def test_typed_classifier_outputs_none_category_when_detection_is_benign() -> None:
    predictions = predictions_from_probabilities(
        [0.2, 0.8],
        [[0.9, 0.1], [0.2, 0.8]],
        ["Attack A", "Attack B"],
        threshold=0.5,
    )

    assert predictions[0]["detected"] is False
    assert predictions[0]["category"] == "None"
    assert predictions[0]["category_confidence"] is None
    assert predictions[0]["review_required"] is True
    assert predictions[1]["category"] == "Attack B"


def test_detection_metrics_report_specificity_and_false_positive_rate() -> None:
    metrics = classification_metrics(
        [False, False, True, True],
        [False, True, True, False],
        [False, True],
    )

    assert metrics["accuracy"] == 0.5
    assert metrics["specificity"] == 0.5
    assert metrics["false_positive_rate"] == 0.5


def test_comparison_confusion_matrices_support_generative_and_typed_reports() -> None:
    matrix = {
        "detection": {"confusion_matrix": {"counts": [[1, 0], [0, 1]]}},
        "category": {"confusion_matrix": {"counts": [[1, 0], [0, 1]]}},
    }
    typed = {
        "all_examples": matrix,
        "valid_predictions_only": matrix,
    }
    generative = {
        "all_examples_invalid_counts_wrong": matrix,
        "valid_predictions_only": matrix,
    }
    expected = {
        task: value["confusion_matrix"]
        for task, value in matrix.items()
    }

    assert comparison_confusion_matrices(typed)["all_examples"] == expected
    assert comparison_confusion_matrices(
        generative
    )["valid_predictions_only"] == expected


def test_reference_specificity_excludes_invalid_predictions_and_handles_none() -> None:
    adapter_metrics = {
        "all_examples_invalid_counts_wrong": {},
        "valid_predictions_only": {
            "detection": {
                "confusion_matrix": {
                    "counts": [[0, 2], [2, 13]],
                },
            },
        },
    }
    no_valid_metrics = {
        "all_examples_invalid_counts_wrong": {},
        "valid_predictions_only": {
            "detection": {
                "confusion_matrix": {
                    "counts": [[0, 0], [0, 0]],
                },
            },
        },
    }

    adapter = add_valid_specificity_metrics(adapter_metrics)
    base = add_valid_specificity_metrics(no_valid_metrics)

    assert adapter["valid_predictions_only"]["detection"]["specificity"] == 0.0
    assert adapter["valid_predictions_only"]["detection"]["false_positive_rate"] == 1.0
    assert base["valid_predictions_only"]["detection"]["specificity"] is None
    assert base["valid_predictions_only"]["detection"]["false_positive_rate"] is None
