import argparse
import collections
import hashlib
import json
import math
import random
import time
from dataclasses import dataclass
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
ARTIFACT_TYPE = "peft_lora_adapter"
ARTIFACT_VERSION = "1"
DEFAULT_DATA_DIR = (
    Path(__file__).resolve().parent
    / "datasets"
    / "infrasecure_synthetic_600"
    / "splits"
)
DEFAULT_OUTPUT_ROOT = Path(__file__).resolve().parent / "outputs"
EXPECTED_MESSAGES = ("system", "user", "assistant")
TARGET_FIELDS = {"detected", "category", "severity", "explanation"}
VALID_SEVERITIES = {"low", "medium", "high"}
VALID_CATEGORIES = {
    "Brute Force Attack",
    "Command Injection",
    "Cross-Site Scripting (XSS)",
    "Data Exfiltration Indicators",
    "Denial of Service (DoS)",
    "Directory Traversal",
    "Malware Execution Indicators",
    "Network Reconnaissance",
    "Port Scanning",
    "SQL Injection",
    "SSH Brute Force",
    "Suspicious File Modification",
    "Suspicious PowerShell Execution",
    "Suspicious Privilege Escalation",
    "Unauthorized Access",
    "None",
}
DATASET_TARGET_NORMALIZATION = {"benign": "None"}


def artifact_metadata() -> dict[str, Any]:
    return {
        "artifact_type": ARTIFACT_TYPE,
        "artifact_version": ARTIFACT_VERSION,
        "architecture": "causal_language_model_with_peft_lora",
        "base_model": MODEL_ID,
        "base_model_revision": MODEL_REVISION,
        "tokenizer": {
            "model": MODEL_ID,
            "revision": MODEL_REVISION,
            "saved_with_adapter": True,
            "prompt_format": (
                "Tokenizer chat template; system and user prompt at inference."
            ),
        },
    }
SYSTEM_PROMPT = (
    "You are a defensive cybersecurity event classifier. Classify only from "
    "the supplied event evidence. Return exactly one JSON object with exactly "
    "these fields in this order: detected (boolean), category (string), "
    "severity (low, medium, or high), and explanation (string). Do not add "
    "Markdown, comments, or text outside the JSON object. Use only one of "
    "these exact category strings: Brute Force Attack, Command Injection, "
    "Cross-Site Scripting (XSS), Data Exfiltration Indicators, Denial of "
    "Service (DoS), Directory Traversal, Malware Execution Indicators, "
    "Network Reconnaissance, Port Scanning, SQL Injection, SSH Brute Force, "
    "Suspicious File Modification, Suspicious PowerShell Execution, "
    "Suspicious Privilege Escalation, Unauthorized Access, or None. The "
    "fields must agree: detected is true if and only if category is not "
    '"None"; when category is "None", detected must be false and severity '
    "must be low. For any listed attack category, detected must be true. "
    "Do not invent a MITRE ATT&CK ID, intent, compromise, or facts not in "
    "the event."
)
INVALID_CATEGORY = "__INVALID_OUTPUT__"


@dataclass
class EncodedExample:
    sample_id: str
    input_ids: list[int]
    labels: list[int]
    target: dict[str, Any]


@dataclass
class ModelPrediction:
    value: dict[str, Any] | None
    invalid_reason: str | None
    raw_output: str


class DuplicateJSONKeyError(ValueError):
    pass


def json_object_without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKeyError(key)
        result[key] = value
    return result


def extract_input_ids(encoded: Any) -> Any:
    return getattr(encoded, "input_ids", encoded)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CPU-only LoRA fine-tuning for the sanitized InfraSecure dataset."
    )
    parser.add_argument("--train", type=Path, default=DEFAULT_DATA_DIR / "train.jsonl")
    parser.add_argument("--validation", type=Path, default=DEFAULT_DATA_DIR / "validation.jsonl")
    parser.add_argument("--test", type=Path, default=DEFAULT_DATA_DIR / "test.jsonl")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--max-new-tokens", type=int, default=96)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--gradient-accumulation-steps", type=int, default=4)
    parser.add_argument("--learning-rate", type=float, default=1e-4)
    parser.add_argument("--class-balance-power", type=float, default=1.0)
    parser.add_argument("--lora-rank", type=int, default=8)
    parser.add_argument("--lora-alpha", type=int, default=16)
    parser.add_argument("--lora-dropout", type=float, default=0.05)
    parser.add_argument("--early-stopping-patience", type=int, default=2)
    parser.add_argument("--early-stopping-min-delta", type=float, default=0.001)
    return parser.parse_args()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"Dataset split not found: {path}")

    rows = []
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"Invalid JSON at {path}:{line_number}") from error
            validate_row(row, path, line_number)
            normalize_dataset_target(row)
            rows.append(row)

    if not rows:
        raise ValueError(f"Dataset split is empty: {path}")
    return rows


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_row(row: Any, path: Path, line_number: int) -> None:
    location = f"{path}:{line_number}"
    if not isinstance(row, dict) or set(row) != {"sample_id", "messages"}:
        raise ValueError(f"Unexpected record shape at {location}")
    if not isinstance(row["sample_id"], str) or not row["sample_id"]:
        raise ValueError(f"Invalid sample_id at {location}")

    messages = row["messages"]
    if not isinstance(messages, list):
        raise ValueError(f"messages must be a list at {location}")
    if tuple(message.get("role") for message in messages) != EXPECTED_MESSAGES:
        raise ValueError(f"Unexpected chat roles at {location}")
    if not all(isinstance(message.get("content"), str) for message in messages):
        raise ValueError(f"Message content must be text at {location}")

    try:
        target = json.loads(messages[-1]["content"])
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid target JSON at {location}") from error
    if not isinstance(target, dict) or set(target) != TARGET_FIELDS:
        raise ValueError(f"Unexpected target schema at {location}")
    if not isinstance(target["detected"], bool):
        raise ValueError(f"detected must be a boolean at {location}")
    if not all(isinstance(target[key], str) for key in ("category", "severity", "explanation")):
        raise ValueError(f"Target text fields must be strings at {location}")
    if target["severity"] not in VALID_SEVERITIES:
        raise ValueError(f"Unsupported severity at {location}")
    benign_alias = target["category"] == "benign" and not target["detected"]
    if target["category"] not in VALID_CATEGORIES and not benign_alias:
        raise ValueError(f"Unsupported category at {location}")
    if target["detected"] != (
        target["category"] not in {"None", "benign"}
    ):
        raise ValueError(
            f"detected and category disagree at {location}"
        )
    if not target["detected"] and target["severity"] != "low":
        raise ValueError(
            f"Benign examples must have low severity at {location}"
        )


def normalize_dataset_target(row: dict[str, Any]) -> None:
    target_message = row["messages"][-1]
    target = json.loads(target_message["content"])
    normalized_category = DATASET_TARGET_NORMALIZATION.get(
        target["category"]
    )
    if normalized_category is not None:
        target["category"] = normalized_category
        target_message["content"] = json.dumps(
            target,
            ensure_ascii=False,
            separators=(",", ":"),
        )


def load_splits(args: argparse.Namespace) -> dict[str, list[dict[str, Any]]]:
    splits = {
        "train": load_jsonl(args.train),
        "validation": load_jsonl(args.validation),
        "test": load_jsonl(args.test),
    }

    seen_ids: dict[str, str] = {}
    seen_inputs: dict[str, str] = {}
    for split_name, rows in splits.items():
        for row in rows:
            sample_id = row["sample_id"]
            if sample_id in seen_ids:
                raise ValueError(
                    f"Duplicate sample_id in {split_name} and "
                    f"{seen_ids[sample_id]}: {sample_id}"
                )
            seen_ids[sample_id] = split_name
            normalized_input = " ".join(
                row["messages"][1]["content"].casefold().split()
            )
            if normalized_input in seen_inputs:
                raise ValueError(
                    f"Duplicate event text in {split_name} and "
                    f"{seen_inputs[normalized_input]}"
                )
            seen_inputs[normalized_input] = split_name
        print(f"{split_name}: {len(rows)} examples")

    attack_categories = {
        json.loads(row["messages"][-1]["content"])["category"]
        for row in splits["train"]
        if json.loads(row["messages"][-1]["content"])["detected"]
    }
    if len(attack_categories) != 15:
        raise ValueError(f"Expected 15 attack categories in training data, found {len(attack_categories)}")
    training_categories = {
        json.loads(row["messages"][-1]["content"])["category"]
        for row in splits["train"]
    }
    for split_name in ("validation", "test"):
        split_categories = {
            json.loads(row["messages"][-1]["content"])["category"]
            for row in splits[split_name]
        }
        unseen_categories = split_categories - training_categories
        if unseen_categories:
            raise ValueError(
                f"{split_name} contains categories absent from training: "
                f"{sorted(unseen_categories)}"
            )
    return splits


def format_prompt_messages(row: dict[str, Any]) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        row["messages"][1],
    ]


def detection_class_weights(
    rows: list[dict[str, Any]],
    balance_power: float = 1.0,
) -> dict[bool, float]:
    if not 0 <= balance_power <= 1:
        raise ValueError("class-balance-power must be between 0 and 1")
    counts = collections.Counter(
        json.loads(row["messages"][-1]["content"])["detected"]
        for row in rows
    )
    if set(counts) != {False, True}:
        raise ValueError(
            "The training split must contain both benign and detected examples"
        )
    weights = {
        label: (len(rows) / (2 * count)) ** balance_power
        for label, count in counts.items()
    }
    mean_weight = sum(
        counts[label] * weight
        for label, weight in weights.items()
    ) / len(rows)
    return {
        label: weight / mean_weight
        for label, weight in weights.items()
    }


def encode_examples(
    tokenizer: Any,
    rows: list[dict[str, Any]],
    max_length: int,
) -> list[EncodedExample]:
    encoded_rows = []
    for row in rows:
        messages = format_prompt_messages(row) + [row["messages"][-1]]
        full_ids = extract_input_ids(
            tokenizer.apply_chat_template(
                messages,
                tokenize=True,
                add_generation_prompt=False,
            )
        )
        prompt_ids = extract_input_ids(
            tokenizer.apply_chat_template(
                messages[:-1],
                tokenize=True,
                add_generation_prompt=True,
            )
        )

        if full_ids[:len(prompt_ids)] != prompt_ids:
            raise ValueError(f"Chat template prompt is not a prefix for sample {row['sample_id']}")
        if len(full_ids) > max_length:
            raise ValueError(
                f"Sample {row['sample_id']} is {len(full_ids)} tokens, above --max-length={max_length}. "
                "Increase --max-length or review this example."
            )
        if len(full_ids) <= len(prompt_ids):
            raise ValueError(f"No assistant completion tokens found for sample {row['sample_id']}")

        labels = [-100] * len(prompt_ids) + full_ids[len(prompt_ids):]
        encoded_rows.append(
            EncodedExample(
                sample_id=row["sample_id"],
                input_ids=full_ids,
                labels=labels,
                target=json.loads(messages[-1]["content"]),
            )
        )
    return encoded_rows


def parse_prediction(
    text: str,
    valid_categories: set[str],
) -> ModelPrediction:
    decoder = json.JSONDecoder(
        object_pairs_hook=json_object_without_duplicate_keys,
    )
    content = text.strip()
    try:
        value, end = decoder.raw_decode(content)
    except DuplicateJSONKeyError:
        return ModelPrediction(None, "duplicate_json_field", text)
    except json.JSONDecodeError:
        return ModelPrediction(None, "malformed_or_missing_json", text)
    if content[end:].strip():
        return ModelPrediction(None, "text_after_json_object", text)
    if not isinstance(value, dict):
        return ModelPrediction(None, "json_value_is_not_an_object", text)
    missing_fields = TARGET_FIELDS - set(value)
    extra_fields = set(value) - TARGET_FIELDS
    if missing_fields:
        return ModelPrediction(
            None,
            "missing_fields:" + ",".join(sorted(missing_fields)),
            text,
        )
    if extra_fields:
        return ModelPrediction(
            None,
            "extra_fields:" + ",".join(sorted(extra_fields)),
            text,
        )
    if not isinstance(value["detected"], bool) or not all(
        isinstance(value[key], str)
        for key in ("category", "severity", "explanation")
    ):
        return ModelPrediction(None, "field_type_mismatch", text)
    if not value["explanation"].strip():
        return ModelPrediction(None, "empty_explanation", text)
    if value["category"] not in valid_categories:
        return ModelPrediction(None, "unknown_category", text)
    if value["severity"] not in VALID_SEVERITIES:
        return ModelPrediction(None, "unknown_severity", text)
    if value["detected"] != (value["category"] != "None"):
        return ModelPrediction(None, "detected_category_contradiction", text)
    if not value["detected"] and value["severity"] != "low":
        return ModelPrediction(None, "benign_severity_not_low", text)
    return ModelPrediction(value, None, text)


def prediction_from_text(
    text: str,
    valid_categories: set[str],
) -> dict[str, Any] | None:
    return parse_prediction(text, valid_categories).value


def predict(
    model: Any,
    tokenizer: Any,
    rows: list[dict[str, Any]],
    max_new_tokens: int,
    valid_categories: set[str],
) -> list[ModelPrediction]:
    import torch

    model.eval()
    predictions = []
    with torch.inference_mode():
        for index, row in enumerate(rows, 1):
            prompt_ids = extract_input_ids(
                tokenizer.apply_chat_template(
                    format_prompt_messages(row),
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
            predictions.append(
                parse_prediction(answer, valid_categories)
            )
            if index % 5 == 0 or index == len(rows):
                print(f"  inference: {index}/{len(rows)}", flush=True)
    return predictions


def score_predictions(
    rows: list[dict[str, Any]],
    predictions: list[ModelPrediction],
    categories: set[str],
) -> dict[str, Any]:
    if len(rows) != len(predictions):
        raise ValueError(
            "Prediction count must match the number of evaluation examples"
        )
    expected = [json.loads(row["messages"][-1]["content"]) for row in rows]
    values = [prediction.value for prediction in predictions]
    valid_indices = [
        i for i, prediction in enumerate(predictions)
        if prediction.value is not None
    ]
    total = len(rows)
    invalid_indices = [
        i for i, prediction in enumerate(predictions)
        if prediction.value is None
    ]
    invalid_reasons = collections.Counter(
        predictions[i].invalid_reason or "unspecified_invalid_output"
        for i in invalid_indices
    )
    invalid_label = INVALID_CATEGORY

    def classification_metrics(
        actual: list[Any],
        predicted: list[Any | None],
        labels: list[Any],
        include_invalid: bool = True,
    ) -> dict[str, Any]:
        if not actual:
            matrix_columns = labels + (
                [invalid_label] if include_invalid else []
            )
            result = {
                "accuracy": None,
                "macro_f1": None,
                "per_class": {
                    str(label): {
                        "precision": None,
                        "recall": None,
                        "f1": None,
                        "support": 0,
                    }
                    for label in labels
                },
                "confusion_matrix": {
                    "actual_labels": [str(label) for label in labels],
                    "predicted_labels": [str(label) for label in matrix_columns],
                    "counts": [
                        [0 for _ in matrix_columns]
                        for _ in labels
                    ],
                },
            }
            if labels == [False, True]:
                result.update(
                    {
                        "positive_label": True,
                        "precision": None,
                        "recall": None,
                        "f1": None,
                    }
                )
            return result

        predicted_labels = [
            invalid_label if value is None else value
            for value in predicted
        ]
        per_class = {}
        f1_values = []
        for label in labels:
            true_positive = sum(
                actual_value == label and predicted_value == label
                for actual_value, predicted_value in zip(actual, predicted_labels)
            )
            false_positive = sum(
                actual_value != label and predicted_value == label
                for actual_value, predicted_value in zip(actual, predicted_labels)
            )
            false_negative = sum(
                actual_value == label and predicted_value != label
                for actual_value, predicted_value in zip(actual, predicted_labels)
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
                "support": sum(actual_value == label for actual_value in actual),
            }
            f1_values.append(f1)

        matrix_columns = labels + ([invalid_label] if include_invalid else [])
        confusion_matrix = [
            [
                sum(
                    actual_value == actual_label
                    and predicted_value == predicted_label
                    for actual_value, predicted_value in zip(
                        actual,
                        predicted_labels,
                    )
                )
                for predicted_label in matrix_columns
            ]
            for actual_label in labels
        ]
        correct = sum(
            actual_value == predicted_value
            for actual_value, predicted_value in zip(actual, predicted_labels)
        )
        result = {
            "accuracy": correct / len(actual) if actual else 0.0,
            "macro_f1": sum(f1_values) / len(f1_values) if f1_values else 0.0,
            "per_class": per_class,
            "confusion_matrix": {
                "actual_labels": [str(label) for label in labels],
                "predicted_labels": [str(label) for label in matrix_columns],
                "counts": confusion_matrix,
            },
        }
        if labels == [False, True]:
            positive_metrics = per_class["True"]
            result.update(
                {
                    "positive_label": True,
                    "precision": positive_metrics["precision"],
                    "recall": positive_metrics["recall"],
                    "f1": positive_metrics["f1"],
                }
            )
        return result

    actual_detection = [target["detected"] for target in expected]
    actual_category = [target["category"] for target in expected]
    actual_severity = [target["severity"] for target in expected]
    predicted_detection = [
        value["detected"] if value is not None else None
        for value in values
    ]
    predicted_category = [
        value["category"] if value is not None else None
        for value in values
    ]
    predicted_severity = [
        value["severity"] if value is not None else None
        for value in values
    ]
    def valid_only_metrics(
        actual: list[Any],
        predicted: list[Any | None],
        labels: list[Any],
    ) -> dict[str, Any]:
        return classification_metrics(
            [actual[i] for i in valid_indices],
            [predicted[i] for i in valid_indices],
            labels,
            include_invalid=False,
        )

    metrics_all = {
        "detection": classification_metrics(
            actual_detection,
            predicted_detection,
            [False, True],
        ),
        "category": classification_metrics(
            actual_category,
            predicted_category,
            sorted(categories),
        ),
        "severity": classification_metrics(
            actual_severity,
            predicted_severity,
            sorted(VALID_SEVERITIES),
        ),
    }
    metrics_valid = {
        "detection": valid_only_metrics(
            actual_detection,
            predicted_detection,
            [False, True],
        ),
        "category": valid_only_metrics(
            actual_category,
            predicted_category,
            sorted(categories),
        ),
        "severity": valid_only_metrics(
            actual_severity,
            predicted_severity,
            sorted(VALID_SEVERITIES),
        ),
    }

    return {
        "examples": total,
        "valid_output_count": len(valid_indices),
        "valid_output_percentage": (
            100 * len(valid_indices) / total if total else 0.0
        ),
        "invalid_output_count": len(invalid_indices),
        "invalid_reasons": dict(sorted(invalid_reasons.items())),
        "all_examples_invalid_counts_wrong": metrics_all,
        "valid_predictions_only": {
            "examples": len(valid_indices),
            "percentage_of_all_examples": (
                100 * len(valid_indices) / total if total else 0.0
            ),
            **metrics_valid,
        },
    }


def save_predictions(
    path: Path,
    rows: list[dict[str, Any]],
    base_predictions: list[ModelPrediction],
    tuned_predictions: list[ModelPrediction],
) -> None:
    if len(rows) != len(base_predictions) or len(rows) != len(tuned_predictions):
        raise ValueError(
            "Prediction counts must match the number of saved test examples"
        )
    with path.open("w", encoding="utf-8") as handle:
        for row, base, tuned in zip(rows, base_predictions, tuned_predictions):
            expected = json.loads(row["messages"][-1]["content"])
            record = {
                "sample_id": row["sample_id"],
                "expected": {
                    "detected": expected["detected"],
                    "category": expected["category"],
                    "severity": expected["severity"],
                },
                "base_model": summarize_prediction(base),
                "fine_tuned_model": summarize_prediction(tuned),
            }
            handle.write(json.dumps(record, ensure_ascii=True) + "\n")


def summarize_prediction(prediction: ModelPrediction) -> dict[str, Any]:
    if prediction.value is None:
        return {
            "valid": False,
            "invalid_reason": prediction.invalid_reason,
            "raw_output": prediction.raw_output,
        }
    return {
        "valid": True,
        "prediction": {
            "detected": prediction.value["detected"],
            "category": prediction.value["category"],
            "severity": prediction.value["severity"],
        },
    }


def invalid_prediction_examples(
    rows: list[dict[str, Any]],
    predictions: list[ModelPrediction],
    model_name: str,
) -> list[dict[str, Any]]:
    examples = []
    for row, prediction in zip(rows, predictions):
        if prediction.value is None:
            target = json.loads(row["messages"][-1]["content"])
            examples.append(
                {
                    "sample_id": row["sample_id"],
                    "model": model_name,
                    "reason": prediction.invalid_reason,
                    "raw_output": prediction.raw_output,
                    "expected": {
                        "detected": target["detected"],
                        "category": target["category"],
                        "severity": target["severity"],
                    },
                }
            )
    return examples


def main() -> None:
    args = parse_args()
    if args.epochs < 1 or args.max_length < 64 or args.threads < 1:
        raise ValueError(
            "epochs and threads must be positive; max-length must be at least 64"
        )
    if (
        args.gradient_accumulation_steps < 1
        or args.learning_rate <= 0
        or args.lora_rank < 1
        or args.lora_alpha < 1
        or args.early_stopping_patience < 1
        or args.early_stopping_min_delta < 0
        or not 0 <= args.class_balance_power <= 1
        or not 0 <= args.lora_dropout < 1
        or args.max_new_tokens < 1
    ):
        raise ValueError("Training, LoRA, generation, and early-stopping options are out of range")

    dataset_files = dataset_references({
       "train": args.train,
       "validation": args.validation,
       "test": args.test,
    })
    output_dir = args.output_dir
    if output_dir is None:
        run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = DEFAULT_OUTPUT_ROOT / f"smollm2_135m_cpu_lora_{run_id}"
    output_dir = output_dir.resolve()
    if output_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing output directory: {output_dir}")
    output_dir.mkdir(parents=True)

    import torch
    import peft
    import transformers
    from peft import LoraConfig, TaskType, get_peft_model
    from transformers import AutoModelForCausalLM, AutoTokenizer

    torch.manual_seed(args.seed)
    random.seed(args.seed)
    torch.set_num_threads(args.threads)
    torch.set_num_interop_threads(1)

    splits = load_splits(args)
    class_weights = detection_class_weights(
        splits["train"],
        args.class_balance_power,
    )
    valid_categories = {
        json.loads(row["messages"][-1]["content"])["category"]
        for row in splits["train"]
    }
    print(f"CPU threads: {torch.get_num_threads()}")
    print(f"Detection class weights: {class_weights}")
    print(f"Loading cached {MODEL_ID} in float32 on CPU (offline mode).")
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
    )
    model.to("cpu")
    model.config.use_cache = False

    encoded = {
        name: encode_examples(tokenizer, rows, args.max_length)
        for name, rows in splits.items()
    }
    maximum_tokens = max(len(example.input_ids) for rows in encoded.values() for example in rows)
    print(f"Longest example: {maximum_tokens} tokens (limit {args.max_length})")

    print("Evaluating base model on the held-out test split.")
    base_predictions = predict(
        model,
        tokenizer,
        splits["test"],
        args.max_new_tokens,
        valid_categories,
    )
    base_metrics = score_predictions(
        splits["test"],
        base_predictions,
        valid_categories,
    )

    lora_config = LoraConfig(
        r=args.lora_rank,
        lora_alpha=args.lora_alpha,
        lora_dropout=args.lora_dropout,
        bias="none",
        task_type=TaskType.CAUSAL_LM,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
    )
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()
    optimizer = torch.optim.AdamW(
        (parameter for parameter in model.parameters() if parameter.requires_grad),
        lr=args.learning_rate,
        weight_decay=0.01,
    )

    batches_per_epoch = math.ceil(len(encoded["train"]) / args.gradient_accumulation_steps)
    total_steps = batches_per_epoch * args.epochs
    warmup_steps = max(1, int(total_steps * 0.05))

    def learning_rate_scale(step: int) -> float:
        if step < warmup_steps:
            return (step + 1) / warmup_steps
        return max(0.0, (total_steps - step) / max(1, total_steps - warmup_steps))

    scheduler = torch.optim.lr_scheduler.LambdaLR(optimizer, learning_rate_scale)
    best_validation_loss = float("inf")
    best_validation_detection_macro_f1 = float("-inf")
    selected_epoch_validation_loss: float | None = None
    best_epoch = 0
    best_adapter_state = None
    epochs_without_improvement = 0
    history = []
    started = time.monotonic()

    for epoch in range(1, args.epochs + 1):
        model.train()
        order = list(range(len(encoded["train"])))
        random.Random(args.seed + epoch).shuffle(order)
        epoch_losses = []
        optimizer.zero_grad(set_to_none=True)

        for position, row_index in enumerate(order):
            example = encoded["train"][row_index]
            input_ids = torch.tensor([example.input_ids], dtype=torch.long)
            labels = torch.tensor([example.labels], dtype=torch.long)
            loss = model(input_ids=input_ids, labels=labels, use_cache=False).loss
            detected = example.target["detected"]
            weighted_loss = loss * class_weights[detected]

            group_start = (position // args.gradient_accumulation_steps) * args.gradient_accumulation_steps
            group_size = min(
                args.gradient_accumulation_steps,
                len(order) - group_start,
            )
            (weighted_loss / group_size).backward()
            epoch_losses.append(float(loss.detach()))

            if (position + 1) % args.gradient_accumulation_steps == 0 or position + 1 == len(order):
                torch.nn.utils.clip_grad_norm_(
                    (parameter for parameter in model.parameters() if parameter.requires_grad),
                    max_norm=1.0,
                )
                optimizer.step()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)

            if (position + 1) % 20 == 0 or position + 1 == len(order):
                elapsed = time.monotonic() - started
                print(
                    f"epoch {epoch}/{args.epochs}: {position + 1}/{len(order)} examples, "
                    f"loss={epoch_losses[-1]:.4f}, elapsed={elapsed / 60:.1f} min",
                    flush=True,
                )

        model.eval()
        validation_losses = []
        with torch.inference_mode():
            for example in encoded["validation"]:
                input_ids = torch.tensor([example.input_ids], dtype=torch.long)
                labels = torch.tensor([example.labels], dtype=torch.long)
                validation_losses.append(
                    float(model(input_ids=input_ids, labels=labels, use_cache=False).loss)
                )
        validation_loss = sum(validation_losses) / len(validation_losses)
        best_validation_loss = min(best_validation_loss, validation_loss)
        validation_predictions = predict(
            model,
            tokenizer,
            splits["validation"],
            args.max_new_tokens,
            valid_categories,
        )
        validation_metrics = score_predictions(
            splits["validation"],
            validation_predictions,
            valid_categories,
        )
        validation_detection_macro_f1 = validation_metrics[
            "all_examples_invalid_counts_wrong"
        ]["detection"]["macro_f1"]
        epoch_result = {
            "epoch": epoch,
            "train_loss": sum(epoch_losses) / len(epoch_losses),
            "validation_loss": validation_loss,
            "validation_detection_accuracy": validation_metrics[
                "all_examples_invalid_counts_wrong"
            ]["detection"]["accuracy"],
            "validation_detection_macro_f1": validation_detection_macro_f1,
            "validation_detection_precision": validation_metrics[
                "all_examples_invalid_counts_wrong"
            ]["detection"]["precision"],
            "validation_detection_recall": validation_metrics[
                "all_examples_invalid_counts_wrong"
            ]["detection"]["recall"],
            "validation_valid_output_percentage": validation_metrics[
                "valid_output_percentage"
            ],
        }
        history.append(epoch_result)
        print(f"epoch {epoch}: {epoch_result}", flush=True)

        if (
            validation_detection_macro_f1
            > best_validation_detection_macro_f1 + args.early_stopping_min_delta
        ):
            best_validation_detection_macro_f1 = validation_detection_macro_f1
            selected_epoch_validation_loss = validation_loss
            best_epoch = epoch
            epochs_without_improvement = 0
            best_adapter_state = {
                name: parameter.detach().clone()
                for name, parameter in model.named_parameters()
                if parameter.requires_grad
            }
            model.save_pretrained(output_dir / "adapter", safe_serialization=True)
            tokenizer.save_pretrained(output_dir / "adapter")
        else:
            epochs_without_improvement += 1
            if epochs_without_improvement >= args.early_stopping_patience:
                print(
                    "Early stopping: all-example validation detection macro-F1 "
                    "did not improve by "
                    f"{args.early_stopping_min_delta} for "
                    f"{args.early_stopping_patience} epochs.",
                    flush=True,
                )
                break

    if best_adapter_state is None:
        raise RuntimeError("Training completed without a best adapter checkpoint")
    with torch.no_grad():
        for name, parameter in model.named_parameters():
            if parameter.requires_grad:
                parameter.copy_(best_adapter_state[name])

    print("Evaluating the best-validation adapter on the held-out test split.")
    tuned_predictions = predict(
        model,
        tokenizer,
        splits["test"],
        args.max_new_tokens,
        valid_categories,
    )
    tuned_metrics = score_predictions(
        splits["test"],
        tuned_predictions,
        valid_categories,
    )
    save_predictions(
        output_dir / "test_predictions.jsonl",
        splits["test"],
        base_predictions,
        tuned_predictions,
    )

    metadata = {
        "artifact": artifact_metadata(),
        "base_model": MODEL_ID,
        "base_model_revision": MODEL_REVISION,
        "method": "CPU LoRA, float32; no QLoRA or CUDA",
        "offline": True,
        "seed": args.seed,
        "epochs_requested": args.epochs,
        "epochs_completed": len(history),
        "best_epoch": best_epoch,
        "best_validation_loss": best_validation_loss,
        "selected_epoch_validation_loss": selected_epoch_validation_loss,
        "best_validation_detection_macro_f1": best_validation_detection_macro_f1,
        "early_stopping": {
            "patience": args.early_stopping_patience,
            "min_delta": args.early_stopping_min_delta,
            "selection_metric": (
                "all-example validation detection macro-F1; invalid predictions "
                "count as wrong"
            ),
        },
        "hyperparameters": {
            "learning_rate": args.learning_rate,
            "class_balance_power": args.class_balance_power,
            "per_device_batch_size": 1,
            "gradient_accumulation_steps": args.gradient_accumulation_steps,
            "effective_batch_size": args.gradient_accumulation_steps,
            "lora_rank": args.lora_rank,
            "lora_alpha": args.lora_alpha,
            "lora_dropout": args.lora_dropout,
            "max_length": args.max_length,
            "max_new_tokens": args.max_new_tokens,
            "threads": args.threads,
        },
        "train_rows": len(splits["train"]),
        "validation_rows": len(splits["validation"]),
        "test_rows": len(splits["test"]),
        "dataset_sha256": {
            split: reference["sha256"]
            for split, reference in dataset_files.items()
        },
        "dataset_files": dataset_files,
        "dataset_target_normalization": DATASET_TARGET_NORMALIZATION,
        "dataset_source": next(
            iter(dataset_files.values())
        )["source"],
        "longest_tokenized_example": maximum_tokens,
        "target_schema": sorted(TARGET_FIELDS),
        "training_detection_counts": {
            "benign": sum(
                not example.target["detected"] for example in encoded["train"]
            ),
            "detected": sum(
                example.target["detected"] for example in encoded["train"]
            ),
        },
        "training_detection_class_weights": {
            str(label).lower(): weight
            for label, weight in class_weights.items()
        },
        "training_loss": (
            "Per-example causal language-model loss weighted to balance "
            "detected and benign training examples"
        ),
        "evaluation": {
            "base_model": base_metrics,
            "fine_tuned_model": tuned_metrics,
        },
        "invalid_test_predictions": (
            invalid_prediction_examples(
                splits["test"],
                base_predictions,
                "base_model",
            )
            + invalid_prediction_examples(
                splits["test"],
                tuned_predictions,
                "fine_tuned_model",
            )
        ),
        "warning": "Small held-out test set; exploratory results only. The fine-tuned SmolLM2 model is not the existing Ollama llama3.2:3b model.",
        "safety": "Invalid or uncertain predictions require human review. This training and evaluation pipeline performs no automated response operations.",
        "training_history": history,
        "software": {
            "python": __import__("sys").version.split()[0],
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "peft": peft.__version__,
        },
    }
    validate_metric_report(metadata)
    with (output_dir / "evaluation.json").open("w", encoding="utf-8") as handle:
        json.dump(metadata, handle, indent=2)
    print(f"Saved adapter and evaluation artifacts to {output_dir}")
    print(json.dumps(metadata["evaluation"], indent=2))


if __name__ == "__main__":
    main()
