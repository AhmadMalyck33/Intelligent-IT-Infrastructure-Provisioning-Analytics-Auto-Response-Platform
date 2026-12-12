import argparse
import collections
import copy
import gc
import json
import math
import os
import random
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

if __package__:
    from .dataset_provenance import (
        dataset_references,
        validate_metric_report,
    )
else:
    from dataset_provenance import dataset_references, validate_metric_report


MODEL_ID = "HuggingFaceTB/SmolLM2-135M-Instruct"
MODEL_REVISION = "12fd25f77366fa6b3b4b768ec3050bf629380bac"
HEAD_ARTIFACT_TYPE = "frozen_smollm2_linear_head"
HEAD_ARTIFACT_VERSION = "1"
NAIVE_BAYES_ARTIFACT_TYPE = "word_ngram_multinomial_naive_bayes"
NAIVE_BAYES_ARTIFACT_VERSION = "1"
DEFAULT_DATA_DIR = (
    Path(__file__).resolve().parent
    / "datasets"
    / "infrasecure_synthetic_600"
    / "splits"
)
DEFAULT_OUTPUT_ROOT = Path(__file__).resolve().parent / "outputs"
EVENT_PREFIX = re.compile(
    r"^\s*classify this event based only on its evidence:\s*",
    flags=re.IGNORECASE,
)
WORD_PATTERN = re.compile(r"[a-z0-9]+")
FEATURE_EXTRACTION_METHOD = (
    "Frozen base model final-layer hidden state at the last non-padding "
    "assistant-generation-prefix token; features are standardized using "
    "training-split mean and scale."
)

if __package__:
    from .train_cpu_lora import (
        DATASET_TARGET_NORMALIZATION,
        VALID_CATEGORIES,
        extract_input_ids,
        format_prompt_messages,
        load_splits,
        sha256_file,
    )
else:
    from train_cpu_lora import (
        DATASET_TARGET_NORMALIZATION,
        VALID_CATEGORIES,
        extract_input_ids,
        format_prompt_messages,
        load_splits,
        sha256_file,
    )


def classification_head_artifact_metadata(
    hidden_size: int,
    categories: list[str],
    max_length: int,
) -> dict[str, Any]:
    return {
        "artifact_type": HEAD_ARTIFACT_TYPE,
        "artifact_version": HEAD_ARTIFACT_VERSION,
        "base_model": MODEL_ID,
        "base_model_revision": MODEL_REVISION,
        "tokenizer": {
            "model": MODEL_ID,
            "revision": MODEL_REVISION,
            "source": "base_model_chat_template",
        },
        "architecture": (
            "Frozen SmolLM2 final-prompt-token representation; separate "
            "binary detection and conditional attack-category linear heads."
        ),
        "feature_extraction": {
            "method": FEATURE_EXTRACTION_METHOD,
            "pooling": "last_non_padding_hidden_state",
            "hidden_size": hidden_size,
            "max_length": max_length,
        },
        "categories": categories,
        "weights_file": "classifier_head.safetensors",
        "metadata_file": "classifier_head.json",
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Train an offline hierarchical SmolLM2 classifier head and a "
            "word n-gram Naive Bayes baseline."
        )
    )
    parser.add_argument("--train", type=Path, default=DEFAULT_DATA_DIR / "train.jsonl")
    parser.add_argument(
        "--validation",
        type=Path,
        default=DEFAULT_DATA_DIR / "validation.jsonl",
    )
    parser.add_argument("--test", type=Path, default=DEFAULT_DATA_DIR / "test.jsonl")
    parser.add_argument(
        "--reference-evaluation-dir",
        type=Path,
        required=True,
        help="Existing base/LoRA evaluation directory for the exact same split.",
    )
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--epochs", type=int, default=100)
    parser.add_argument("--patience", type=int, default=10)
    parser.add_argument("--learning-rate", type=float, default=0.01)
    parser.add_argument("--weight-decay", type=float, default=0.05)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--nb-alpha", type=float, default=1.0)
    return parser.parse_args()


def event_features(text: str) -> collections.Counter[str]:
    text = EVENT_PREFIX.sub("", text)
    tokens = WORD_PATTERN.findall(text.casefold())
    features = collections.Counter(f"w:{token}" for token in tokens)
    features.update(
        f"b:{left}_{right}"
        for left, right in zip(tokens, tokens[1:])
    )
    return features


class MultinomialNaiveBayes:
    def __init__(self, labels: list[str], alpha: float = 1.0) -> None:
        if not labels or len(set(labels)) != len(labels):
            raise ValueError("Naive Bayes labels must be nonempty and unique")
        if alpha <= 0:
            raise ValueError("Naive Bayes alpha must be positive")
        self.labels = labels
        self.alpha = alpha
        self.vocabulary: set[str] = set()
        self.class_counts: dict[str, collections.Counter[str]] = {}
        self.class_token_totals: dict[str, int] = {}
        self.log_priors: dict[str, float] = {}

    def fit(
        self,
        documents: list[str],
        targets: list[str],
        *,
        equal_priors: bool = True,
    ) -> None:
        if len(documents) != len(targets) or not documents:
            raise ValueError("Naive Bayes requires aligned, nonempty training data")
        if set(targets) - set(self.labels):
            raise ValueError("Training labels do not match the configured taxonomy")

        class_documents = collections.Counter(targets)
        self.class_counts = {label: collections.Counter() for label in self.labels}
        for text, label in zip(documents, targets):
            features = event_features(text)
            self.class_counts[label].update(features)
            self.vocabulary.update(features)
        if not self.vocabulary:
            raise ValueError("Training texts produced an empty feature vocabulary")

        self.class_token_totals = {
            label: sum(self.class_counts[label].values())
            for label in self.labels
        }
        if equal_priors:
            self.log_priors = {
                label: -math.log(len(self.labels))
                for label in self.labels
            }
        else:
            self.log_priors = {
                label: math.log(class_documents[label] / len(targets))
                for label in self.labels
            }

    def log_scores(self, text: str) -> dict[str, float]:
        if not self.vocabulary:
            raise RuntimeError("Naive Bayes model has not been fitted")
        features = event_features(text)
        vocabulary_size = len(self.vocabulary)
        scores = {}
        for label in self.labels:
            denominator = (
                self.class_token_totals[label]
                + self.alpha * vocabulary_size
            )
            score = self.log_priors[label]
            counts = self.class_counts[label]
            for token, count in features.items():
                if token in self.vocabulary:
                    score += count * math.log(
                        (counts[token] + self.alpha) / denominator
                    )
            scores[label] = score
        return scores

    def probabilities(self, text: str) -> dict[str, float]:
        scores = self.log_scores(text)
        maximum = max(scores.values())
        exponentials = {
            label: math.exp(score - maximum)
            for label, score in scores.items()
        }
        normalizer = sum(exponentials.values())
        return {
            label: value / normalizer
            for label, value in exponentials.items()
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "labels": self.labels,
            "alpha": self.alpha,
            "vocabulary": sorted(self.vocabulary),
            "class_token_totals": self.class_token_totals,
            "log_priors": self.log_priors,
            "class_feature_counts": {
                label: dict(self.class_counts[label])
                for label in self.labels
            },
        }


def classification_metrics(
    actual: list[Any],
    predicted: list[Any],
    labels: list[Any],
) -> dict[str, Any]:
    if len(actual) != len(predicted):
        raise ValueError("Actual and predicted label counts differ")
    per_class: dict[str, dict[str, float | int]] = {}
    f1_scores = []
    for label in labels:
        true_positive = sum(
            actual_value == label and predicted_value == label
            for actual_value, predicted_value in zip(actual, predicted)
        )
        false_positive = sum(
            actual_value != label and predicted_value == label
            for actual_value, predicted_value in zip(actual, predicted)
        )
        false_negative = sum(
            actual_value == label and predicted_value != label
            for actual_value, predicted_value in zip(actual, predicted)
        )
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
        per_class[str(label)] = {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "support": sum(value == label for value in actual),
        }
        f1_scores.append(f1)

    confusion = [
        [
            sum(
                actual_value == actual_label
                and predicted_value == predicted_label
                for actual_value, predicted_value in zip(actual, predicted)
            )
            for predicted_label in labels
        ]
        for actual_label in labels
    ]
    result: dict[str, Any] = {
        "accuracy": (
            sum(left == right for left, right in zip(actual, predicted))
            / len(actual)
            if actual
            else None
        ),
        "macro_f1": sum(f1_scores) / len(f1_scores) if f1_scores else None,
        "per_class": per_class,
        "confusion_matrix": {
            "actual_labels": [str(label) for label in labels],
            "predicted_labels": [str(label) for label in labels],
            "counts": confusion,
        },
    }
    if labels == [False, True]:
        positive = per_class["True"]
        true_negative = confusion[0][0]
        false_positive = confusion[0][1]
        result.update(
            {
                "positive_label": True,
                "precision": positive["precision"],
                "recall": positive["recall"],
                "f1": positive["f1"],
                "specificity": (
                    true_negative / (true_negative + false_positive)
                    if true_negative + false_positive
                    else 0.0
                ),
                "false_positive_rate": (
                    false_positive / (true_negative + false_positive)
                    if true_negative + false_positive
                    else 0.0
                ),
            }
        )
    return result


def threshold_for_macro_f1(
    probabilities: list[float],
    actual: list[bool],
) -> tuple[float, dict[str, Any]]:
    if len(probabilities) != len(actual) or not actual:
        raise ValueError("Threshold selection requires aligned validation data")
    candidates = sorted({0.0, 0.5, 1.0, *probabilities})
    best_threshold = 0.5
    best_metrics: dict[str, Any] | None = None
    best_key: tuple[float, float] | None = None
    for threshold in candidates:
        predicted = [probability >= threshold for probability in probabilities]
        metrics = classification_metrics(actual, predicted, [False, True])
        key = (
            float(metrics["macro_f1"]),
            -abs(threshold - 0.5),
        )
        if best_key is None or key > best_key:
            best_key = key
            best_threshold = threshold
            best_metrics = metrics
    if best_metrics is None:
        raise RuntimeError("Unable to select a validation decision threshold")
    return best_threshold, best_metrics


def predictions_from_probabilities(
    binary_probabilities: list[float],
    category_probabilities: list[list[float]],
    categories: list[str],
    threshold: float,
) -> list[dict[str, Any]]:
    if len(binary_probabilities) != len(category_probabilities):
        raise ValueError("Binary and category prediction counts differ")
    predictions = []
    for binary_probability, category_row in zip(
        binary_probabilities,
        category_probabilities,
    ):
        detected = binary_probability >= threshold
        category_index = max(
            range(len(category_row)),
            key=category_row.__getitem__,
        )
        predictions.append(
            {
                "detected": detected,
                "category": categories[category_index] if detected else "None",
                "detection_confidence": (
                    binary_probability if detected else 1 - binary_probability
                ),
                "category_confidence": (
                    category_row[category_index] if detected else None
                ),
                "review_required": True,
            }
        )
    return predictions


def score_typed_predictions(
    rows: list[dict[str, Any]],
    predictions: list[dict[str, Any]],
    categories: list[str],
) -> dict[str, Any]:
    if len(rows) != len(predictions):
        raise ValueError("Prediction count differs from the split size")
    expected = [
        json.loads(row["messages"][-1]["content"])
        for row in rows
    ]
    actual_detection = [target["detected"] for target in expected]
    predicted_detection = [prediction["detected"] for prediction in predictions]
    actual_categories = [target["category"] for target in expected]
    predicted_categories = [prediction["category"] for prediction in predictions]
    all_detection = classification_metrics(
        actual_detection,
        predicted_detection,
        [False, True],
    )
    all_category = classification_metrics(
        actual_categories,
        predicted_categories,
        sorted(categories + ["None"]),
    )
    return {
        "examples": len(rows),
        "output_format": (
            "Typed class IDs; no free-form JSON generation or parser is used. "
            "Malformed-output rate is not applicable."
        ),
        "invalid_output_count": None,
        "valid_output_percentage": None,
        "all_examples": {
            "detection": all_detection,
            "category": all_category,
        },
        "valid_predictions_only": {
            "examples": len(rows),
            "note": (
                "Same as all examples because the classifier returns typed "
                "class IDs; text-format validity is not applicable."
            ),
            "detection": all_detection,
            "category": all_category,
        },
    }


def comparison_confusion_matrices(
    metrics: dict[str, Any],
) -> dict[str, Any]:
    if "all_examples" in metrics:
        all_examples = metrics["all_examples"]
        valid_only = metrics["valid_predictions_only"]
    else:
        all_examples = metrics["all_examples_invalid_counts_wrong"]
        valid_only = metrics["valid_predictions_only"]
    return {
        "all_examples": {
            task: all_examples[task]["confusion_matrix"]
            for task in ("detection", "category")
        },
        "valid_predictions_only": {
            task: valid_only[task]["confusion_matrix"]
            for task in ("detection", "category")
        },
    }


def extract_features(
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
        token_ids = extract_input_ids(
            tokenizer.apply_chat_template(
                format_prompt_messages(row),
                tokenize=True,
                add_generation_prompt=True,
            )
        )
        token_ids = list(token_ids)
        if len(token_ids) > max_length:
            raise ValueError(
                f"Sample {row['sample_id']} has {len(token_ids)} tokens, "
                f"exceeding --max-length={max_length}"
            )
        token_rows.append(token_ids)

    pad_id = tokenizer.pad_token_id
    if pad_id is None:
        pad_id = tokenizer.eos_token_id
    if pad_id is None:
        raise ValueError("Tokenizer needs a pad or EOS token for batching")

    feature_batches = []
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
            final_hidden = output.hidden_states[-1]
            last_indices = lengths - 1
            batch_indices = torch.arange(len(batch))
            feature_batches.append(
                final_hidden[batch_indices, last_indices].detach().cpu()
            )
            print(
                f"  embedding extraction: "
                f"{min(start + len(batch), len(token_rows))}/{len(token_rows)}",
                flush=True,
            )
    return torch.cat(feature_batches, dim=0)


def labels_for_rows(
    rows: list[dict[str, Any]],
    category_to_index: dict[str, int],
) -> tuple[Any, Any]:
    import torch

    binary = []
    categories = []
    for row in rows:
        target = json.loads(row["messages"][-1]["content"])
        binary.append(int(target["detected"]))
        if target["detected"]:
            categories.append(category_to_index[target["category"]])
    return (
        torch.tensor(binary, dtype=torch.long),
        torch.tensor(categories, dtype=torch.long),
    )


def head_probabilities(
    head: Any,
    features: Any,
    mean: Any,
    scale: Any,
    torch: Any,
) -> tuple[list[float], list[list[float]]]:
    head.eval()
    with torch.inference_mode():
        normalized = (features - mean) / scale
        binary_logits, category_logits = head(normalized)
        binary = torch.softmax(binary_logits, dim=-1)[:, 1].tolist()
        category = torch.softmax(category_logits, dim=-1).tolist()
    return binary, category


def make_hierarchical_head(
    feature_size: int,
    category_count: int,
    nn: Any,
) -> Any:
    class HierarchicalHead(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.detection = nn.Linear(feature_size, 2)
            self.category = nn.Linear(feature_size, category_count)

        def forward(self, inputs: Any) -> tuple[Any, Any]:
            return self.detection(inputs), self.category(inputs)

    return HierarchicalHead()


def fit_classifier_head(
    features: dict[str, Any],
    splits: dict[str, list[dict[str, Any]]],
    categories: list[str],
    *,
    epochs: int,
    patience: int,
    learning_rate: float,
    weight_decay: float,
    seed: int,
) -> tuple[Any, Any, Any, int, float, dict[str, Any], list[dict[str, Any]]]:
    import torch
    from torch import nn

    torch.manual_seed(seed)
    random.seed(seed)
    category_to_index = {
        category: index
        for index, category in enumerate(categories)
    }
    train_binary, train_categories = labels_for_rows(
        splits["train"],
        category_to_index,
    )
    validation_binary, _ = labels_for_rows(
        splits["validation"],
        category_to_index,
    )

    mean = features["train"].mean(dim=0)
    scale = features["train"].std(dim=0, unbiased=False).clamp_min(1e-6)
    normalized = {
        split: (value - mean) / scale
        for split, value in features.items()
    }

    head = make_hierarchical_head(
        normalized["train"].shape[1],
        len(categories),
        nn,
    )
    binary_counts = torch.bincount(train_binary, minlength=2).float()
    detection_weights = binary_counts.sum() / (2 * binary_counts)
    detection_loss = nn.CrossEntropyLoss(weight=detection_weights)
    category_loss = nn.CrossEntropyLoss()
    optimizer = torch.optim.AdamW(
        head.parameters(),
        lr=learning_rate,
        weight_decay=weight_decay,
    )

    best_score = float("-inf")
    best_epoch = 0
    best_threshold = 0.5
    best_state: dict[str, Any] | None = None
    best_validation_metrics: dict[str, Any] | None = None
    stale_epochs = 0
    history = []
    category_indices = torch.tensor(
        [
            index
            for index, row in enumerate(splits["train"])
            if json.loads(row["messages"][-1]["content"])["detected"]
        ],
        dtype=torch.long,
    )
    validation_actual = validation_binary.bool().tolist()

    for epoch in range(1, epochs + 1):
        head.train()
        optimizer.zero_grad(set_to_none=True)
        binary_logits, category_logits = head(normalized["train"])
        binary_loss_value = detection_loss(binary_logits, train_binary)
        category_loss_value = category_loss(
            category_logits[category_indices],
            train_categories,
        )
        loss = binary_loss_value + category_loss_value
        loss.backward()
        torch.nn.utils.clip_grad_norm_(head.parameters(), max_norm=1.0)
        optimizer.step()

        binary_probabilities, category_probabilities = head_probabilities(
            head,
            features["validation"],
            mean,
            scale,
            torch,
        )
        threshold, validation_detection = threshold_for_macro_f1(
            binary_probabilities,
            validation_actual,
        )
        validation_predictions = predictions_from_probabilities(
            binary_probabilities,
            category_probabilities,
            categories,
            threshold,
        )
        validation_metrics = score_typed_predictions(
            splits["validation"],
            validation_predictions,
            categories,
        )
        detection_f1 = validation_metrics["all_examples"]["detection"]["macro_f1"]
        category_f1 = validation_metrics["all_examples"]["category"]["macro_f1"]
        selection_score = (detection_f1 + category_f1) / 2
        epoch_metrics = {
            "epoch": epoch,
            "training_loss": float(loss.detach()),
            "validation_detection_macro_f1": detection_f1,
            "validation_category_macro_f1": category_f1,
            "validation_selection_score": selection_score,
            "validation_detection_threshold": threshold,
            "validation_detection_confusion_matrix": (
                validation_detection["confusion_matrix"]
            ),
            "validation_category_accuracy": (
                validation_metrics["all_examples"]["category"]["accuracy"]
            ),
        }
        history.append(epoch_metrics)
        print(f"head epoch {epoch}: {epoch_metrics}", flush=True)

        if selection_score > best_score + 1e-6:
            best_score = selection_score
            best_epoch = epoch
            best_threshold = threshold
            best_state = {
                key: value.detach().clone()
                for key, value in head.state_dict().items()
            }
            best_validation_metrics = validation_metrics
            stale_epochs = 0
        else:
            stale_epochs += 1
            if stale_epochs >= patience:
                print(
                    f"Early stopping after {patience} epochs without "
                    "validation improvement.",
                    flush=True,
                )
                break

    if best_state is None or best_validation_metrics is None:
        raise RuntimeError("Classifier training did not produce a checkpoint")
    head.load_state_dict(best_state)
    return (
        head,
        mean,
        scale,
        best_epoch,
        best_threshold,
        best_validation_metrics,
        history,
    )


def load_reference(
    directory: Path,
    splits: dict[str, list[dict[str, Any]]],
    test_path: Path,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    report_path = directory / "evaluation.json"
    predictions_path = directory / "test_predictions.jsonl"
    if not report_path.is_file() or not predictions_path.is_file():
        raise FileNotFoundError(
            "Reference evaluation directory must contain evaluation.json "
            "and test_predictions.jsonl"
        )
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report["dataset_sha256"]["test"] != sha256_file(test_path):
        raise ValueError("Reference report was produced from a different test split")
    expected_ids = {row["sample_id"] for row in splits["test"]}
    reference_predictions = {}
    with predictions_path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                item = json.loads(line)
                sample_id = item["sample_id"]
                if sample_id in reference_predictions:
                    raise ValueError(f"Duplicate reference prediction: {sample_id}")
                reference_predictions[sample_id] = item
    if set(reference_predictions) != expected_ids:
        raise ValueError(
            "Reference prediction IDs do not exactly match the current test split"
        )
    for row in splits["test"]:
        actual = json.loads(row["messages"][-1]["content"])
        reference = reference_predictions[row["sample_id"]]["expected"]
        if (
            reference["detected"] != actual["detected"]
            or reference["category"] != actual["category"]
        ):
            raise ValueError(
                f"Reference labels differ from current split: {row['sample_id']}"
            )
    return report, reference_predictions


def add_valid_specificity_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(metrics)
    detection = result["valid_predictions_only"]["detection"]
    counts = detection["confusion_matrix"]["counts"]
    benign_support = sum(counts[0]) if counts else 0
    specificity = (
        counts[0][0] / benign_support
        if benign_support
        else None
    )
    false_positive_rate = (
        counts[0][1] / benign_support
        if benign_support
        else None
    )
    detection["specificity"] = specificity
    detection["false_positive_rate"] = false_positive_rate
    return result


def main() -> None:
    args = parse_args()
    if (
        args.max_length < 64
        or args.batch_size < 1
        or args.epochs < 1
        or args.patience < 1
        or args.learning_rate <= 0
        or args.weight_decay < 0
        or args.threads < 1
        or args.nb_alpha <= 0
    ):
        raise ValueError("Classifier training options are out of range")

    dataset_files = dataset_references({
        "train": args.train,
        "validation": args.validation,
        "test": args.test,
    })
    output_dir = args.output_dir
    if output_dir is None:
        run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = DEFAULT_OUTPUT_ROOT / f"smollm2_hierarchical_classifier_{run_id}"
    output_dir = output_dir.resolve()
    if output_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing output directory: {output_dir}"
        )

    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"

    import torch
    import transformers
    from safetensors.torch import load_file, save_file
    from torch import nn
    from transformers import AutoModelForCausalLM, AutoTokenizer

    torch.manual_seed(args.seed)
    random.seed(args.seed)
    torch.set_num_threads(args.threads)
    torch.set_num_interop_threads(1)

    splits = load_splits(args)
    categories = sorted(
        {
            json.loads(row["messages"][-1]["content"])["category"]
            for row in splits["train"]
            if json.loads(row["messages"][-1]["content"])["detected"]
        }
    )
    if set(categories) != VALID_CATEGORIES - {"None"}:
        raise ValueError("Training split must contain the complete attack taxonomy")

    reference_dir = args.reference_evaluation_dir.resolve()
    reference_report, reference_predictions = load_reference(
        reference_dir,
        splits,
        args.test,
    )
    validate_metric_report(reference_report)
    if reference_report["dataset_files"] != dataset_files:
        raise ValueError(
            "Reference evaluation does not match the manifested dataset files"
        )
    dataset_hashes = {
        split: reference["sha256"]
        for split, reference in dataset_files.items()
    }
    if reference_report["dataset_sha256"] != dataset_hashes:
        raise ValueError(
            "Reference evaluation does not match the current train/validation/test files"
        )

    output_dir.mkdir(parents=True)
    started = time.monotonic()
    print(f"Loading cached {MODEL_ID} locally for frozen feature extraction.")
    tokenizer = AutoTokenizer.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        local_files_only=True,
    )
    model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        torch_dtype=torch.float32,
        low_cpu_mem_usage=True,
        local_files_only=True,
    ).to("cpu")
    model.eval()

    features = {}
    for split_name, rows in splits.items():
        features[split_name] = extract_features(
            model,
            tokenizer,
            rows,
            max_length=args.max_length,
            batch_size=args.batch_size,
            torch=torch,
        )
    hidden_size = int(model.config.hidden_size)
    del model
    gc.collect()

    (
        head,
        feature_mean,
        feature_scale,
        best_epoch,
        head_threshold,
        best_validation_metrics,
        training_history,
    ) = fit_classifier_head(
        features,
        splits,
        categories,
        epochs=args.epochs,
        patience=args.patience,
        learning_rate=args.learning_rate,
        weight_decay=args.weight_decay,
        seed=args.seed,
    )

    head_binary, head_categories = head_probabilities(
        head,
        features["test"],
        feature_mean,
        feature_scale,
        torch,
    )
    head_predictions = predictions_from_probabilities(
        head_binary,
        head_categories,
        categories,
        head_threshold,
    )
    head_metrics = score_typed_predictions(
        splits["test"],
        head_predictions,
        categories,
    )

    train_documents = [
        row["messages"][1]["content"]
        for row in splits["train"]
    ]
    train_targets = [
        json.loads(row["messages"][-1]["content"])
        for row in splits["train"]
    ]
    binary_nb = MultinomialNaiveBayes(["False", "True"], alpha=args.nb_alpha)
    binary_nb.fit(
        train_documents,
        [str(target["detected"]) for target in train_targets],
        equal_priors=True,
    )
    positive_train = [
        (document, target["category"])
        for document, target in zip(train_documents, train_targets)
        if target["detected"]
    ]
    category_nb = MultinomialNaiveBayes(categories, alpha=args.nb_alpha)
    category_nb.fit(
        [document for document, _ in positive_train],
        [category for _, category in positive_train],
        equal_priors=True,
    )

    validation_binary_probabilities = [
        binary_nb.probabilities(row["messages"][1]["content"])["True"]
        for row in splits["validation"]
    ]
    validation_actual = [
        json.loads(row["messages"][-1]["content"])["detected"]
        for row in splits["validation"]
    ]
    nb_threshold, nb_validation_detection = threshold_for_macro_f1(
        validation_binary_probabilities,
        validation_actual,
    )
    nb_test_binary_probabilities = [
        binary_nb.probabilities(row["messages"][1]["content"])["True"]
        for row in splits["test"]
    ]
    nb_test_category_probabilities = [
        [
            category_nb.probabilities(row["messages"][1]["content"])[category]
            for category in categories
        ]
        for row in splits["test"]
    ]
    nb_predictions = predictions_from_probabilities(
        nb_test_binary_probabilities,
        nb_test_category_probabilities,
        categories,
        nb_threshold,
    )
    nb_metrics = score_typed_predictions(
        splits["test"],
        nb_predictions,
        categories,
    )
    nb_validation_predictions = predictions_from_probabilities(
        validation_binary_probabilities,
        [
            [
                category_nb.probabilities(row["messages"][1]["content"])[category]
                for category in categories
            ]
            for row in splits["validation"]
        ],
        categories,
        nb_threshold,
    )
    nb_validation_metrics = score_typed_predictions(
        splits["validation"],
        nb_validation_predictions,
        categories,
    )

    def with_threshold(metrics: dict[str, Any], threshold: float) -> dict[str, Any]:
        return {
            **metrics,
            "decision_threshold": threshold,
            "threshold_selection": (
                "Maximize validation binary detection macro-F1; ties prefer "
                "the threshold nearest 0.5."
            ),
        }

    head_metrics = with_threshold(head_metrics, head_threshold)
    nb_metrics = with_threshold(nb_metrics, nb_threshold)

    prediction_path = output_dir / "test_predictions.jsonl"
    with prediction_path.open("w", encoding="utf-8") as handle:
        for index, row in enumerate(splits["test"]):
            reference = reference_predictions[row["sample_id"]]
            target = json.loads(row["messages"][-1]["content"])
            item = {
                "sample_id": row["sample_id"],
                "expected": {
                    "detected": target["detected"],
                    "category": target["category"],
                },
                "base_model": reference["base_model"],
                "current_lora_adapter": reference["fine_tuned_model"],
                "smollm2_classification_head": head_predictions[index],
                "multinomial_naive_bayes": nb_predictions[index],
            }
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")

    head_state = {
        key: value.detach().cpu().contiguous()
        for key, value in head.state_dict().items()
    }
    head_state["feature_mean"] = feature_mean.detach().cpu().contiguous()
    head_state["feature_scale"] = feature_scale.detach().cpu().contiguous()
    head_path = output_dir / "classifier_head.safetensors"
    save_file(head_state, str(head_path))
    reloaded_state = load_file(str(head_path), device="cpu")
    reloaded_mean = reloaded_state.pop("feature_mean")
    reloaded_scale = reloaded_state.pop("feature_scale")
    reloaded_head = make_hierarchical_head(hidden_size, len(categories), nn)
    reloaded_head.load_state_dict(reloaded_state)
    reloaded_binary, reloaded_category = head_probabilities(
        reloaded_head,
        features["test"],
        reloaded_mean,
        reloaded_scale,
        torch,
    )
    reloaded_predictions = predictions_from_probabilities(
        reloaded_binary,
        reloaded_category,
        categories,
        head_threshold,
    )
    if reloaded_predictions != head_predictions:
        raise RuntimeError(
            "Reloaded classification-head weights do not reproduce predictions"
        )
    head_artifact = classification_head_artifact_metadata(
        hidden_size,
        categories,
        args.max_length,
    )
    (output_dir / "classifier_head.json").write_text(
        json.dumps(
            {
                **head_artifact,
                "selected_epoch": best_epoch,
                "decision_threshold": head_threshold,
                "training_class_weights": {
                    "benign": float(
                        len(splits["train"])
                        / (
                            2
                            * sum(
                                not target["detected"]
                                for target in train_targets
                            )
                        )
                    ),
                    "detected": float(
                        len(splits["train"])
                        / (
                            2
                            * sum(target["detected"] for target in train_targets)
                        )
                    ),
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (output_dir / "multinomial_nb.json").write_text(
        json.dumps(
            {
                "artifact_type": NAIVE_BAYES_ARTIFACT_TYPE,
                "artifact_version": NAIVE_BAYES_ARTIFACT_VERSION,
                "binary_model": binary_nb.to_dict(),
                "conditional_category_model": category_nb.to_dict(),
                "alpha": args.nb_alpha,
                "feature_extraction": (
                    "Lowercase word unigrams and adjacent bigrams; common "
                    "instruction prefix removed; vocabulary learned on train only."
                ),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    evaluations = {
        "base_model": add_valid_specificity_metrics(
            reference_report["evaluation"]["base_model"]
        ),
        "current_lora_adapter": add_valid_specificity_metrics(
            reference_report["evaluation"]["fine_tuned_model"]
        ),
        "smollm2_classification_head": head_metrics,
        "multinomial_naive_bayes": nb_metrics,
    }
    report = {
        "base_model": MODEL_ID,
        "base_model_revision": MODEL_REVISION,
        "artifacts": {
            "classification_head": head_artifact,
            "naive_bayes": {
                "artifact_type": NAIVE_BAYES_ARTIFACT_TYPE,
                "artifact_version": NAIVE_BAYES_ARTIFACT_VERSION,
                "feature_extraction": (
                    "Lowercase word unigrams and adjacent bigrams; common "
                    "instruction prefix removed; vocabulary learned on train only."
                ),
            },
        },
        "offline": True,
        "device": "cpu",
        "dataset_sha256": dataset_hashes,
        "dataset_files": dataset_files,
        "dataset_target_normalization": DATASET_TARGET_NORMALIZATION,
        "dataset_source": next(
            iter(dataset_files.values())
        )["source"],
        "split_sizes": {
            split_name: len(rows)
            for split_name, rows in splits.items()
        },
        "taxonomy": categories,
        "reference_evaluation_directory": str(reference_dir),
        "feature_extraction": {
            "model": MODEL_ID,
            "method": FEATURE_EXTRACTION_METHOD,
            "pooling": "last non-padding hidden state at assistant generation prefix",
            "base_model_trainable": False,
            "classifier_head_trainable_parameters": hidden_size * 17 + 17,
            "max_length": args.max_length,
            "batch_size": args.batch_size,
        },
        "classifier_head_training": {
            "selected_epoch": best_epoch,
            "selection_score": (
                "Mean of all-example validation detection macro-F1 and "
                "all-example validation category macro-F1"
            ),
            "validation_metrics": best_validation_metrics,
            "decision_threshold": head_threshold,
            "max_epochs": args.epochs,
            "patience": args.patience,
            "learning_rate": args.learning_rate,
            "weight_decay": args.weight_decay,
            "saved_artifact_reload_verified": True,
            "training_history": training_history,
        },
        "naive_bayes_training": {
            "model": "Two-stage multinomial Naive Bayes",
            "binary_validation_threshold": nb_threshold,
            "validation_metrics": nb_validation_metrics,
            "validation_binary_threshold_metrics": nb_validation_detection,
            "alpha": args.nb_alpha,
            "equal_class_priors": True,
            "feature_extraction": (
                "Word unigrams and adjacent bigrams; instruction prefix "
                "stripped; vocabulary fit on training split only."
            ),
        },
        "confidence_note": (
            "Softmax and Naive Bayes scores are not calibrated probabilities. "
            "The binary thresholds were selected on the small validation split; "
            "all predictions still require human review."
        ),
        "evaluation": evaluations,
        "confusion_matrices": {
            model_name: comparison_confusion_matrices(model_metrics)
            for model_name, model_metrics in evaluations.items()
        },
        "invalid_test_predictions": reference_report.get(
            "invalid_test_predictions",
            [],
        ),
        "elapsed_seconds": time.monotonic() - started,
        "software": {
            "python": __import__("sys").version.split()[0],
            "torch": torch.__version__,
            "transformers": transformers.__version__,
        },
        "limitations": [
            "The 20-row holdout has only five benign records and one example per attack category.",
            "The source labels are internally consistent but not independently verified.",
            "The classification head and Naive Bayes predictions are typed class IDs, not generated explanatory JSON; parser validity is therefore not applicable.",
            "The class head is a different architecture from the existing LoRA adapter and does not update the base-model weights.",
            "Validation-based checkpoint and threshold selection are noisy with only 20 validation records.",
        ],
        "safety": (
            "All predictions require human review. This workflow performs no "
            "firewall, blocking, attack, or recovery operations."
        ),
    }
    validate_metric_report(report)
    (output_dir / "evaluation.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )
    confusion_report = {
        "dataset_files": dataset_files,
        "dataset_target_normalization": DATASET_TARGET_NORMALIZATION,
        "dataset_sha256": dataset_hashes,
        "dataset_source": report["dataset_source"],
        "confusion_matrices": report["confusion_matrices"],
    }
    validate_metric_report(confusion_report)
    (output_dir / "confusion_matrices.json").write_text(
        json.dumps(confusion_report, indent=2),
        encoding="utf-8",
    )
    print(f"Saved classifier weights, reports, and predictions to {output_dir}")
    for model_name, metrics in evaluations.items():
        if "all_examples" in metrics:
            detection = metrics["all_examples"]["detection"]
            category = metrics["all_examples"]["category"]
            print(
                f"{model_name}: detection accuracy={detection['accuracy']:.3f}, "
                f"detection macro-F1={detection['macro_f1']:.3f}, "
                f"category accuracy={category['accuracy']:.3f}, "
                f"category macro-F1={category['macro_f1']:.3f}"
            )
        else:
            detection = metrics["all_examples_invalid_counts_wrong"]["detection"]
            category = metrics["all_examples_invalid_counts_wrong"]["category"]
            print(
                f"{model_name}: valid={metrics['valid_output_count']}/"
                f"{metrics['examples']}, detection accuracy={detection['accuracy']:.3f}, "
                f"detection macro-F1={detection['macro_f1']:.3f}, "
                f"category accuracy={category['accuracy']:.3f}, "
                f"category macro-F1={category['macro_f1']:.3f}"
            )


if __name__ == "__main__":
    main()
