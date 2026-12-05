import argparse
import json
import math
import random
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


MODEL_ID = "HuggingFaceTB/SmolLM2-135M-Instruct"
DEFAULT_DATA_DIR = Path.home() / "Downloads" / "infrasecure_training_data_200"
DEFAULT_OUTPUT_ROOT = Path(__file__).resolve().parent / "outputs"
EXPECTED_MESSAGES = ("system", "user", "assistant")
TARGET_FIELDS = {"detected", "category", "severity", "explanation"}
VALID_SEVERITIES = {"low", "medium", "high"}
INVALID_CATEGORY = "__INVALID_OUTPUT__"


@dataclass
class EncodedExample:
    sample_id: str
    input_ids: list[int]
    labels: list[int]
    target: dict[str, Any]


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
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--max-new-tokens", type=int, default=160)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--gradient-accumulation-steps", type=int, default=4)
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
            rows.append(row)

    if not rows:
        raise ValueError(f"Dataset split is empty: {path}")
    return rows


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


def load_splits(args: argparse.Namespace) -> dict[str, list[dict[str, Any]]]:
    splits = {
        "train": load_jsonl(args.train),
        "validation": load_jsonl(args.validation),
        "test": load_jsonl(args.test),
    }

    seen_ids: set[str] = set()
    for split_name, rows in splits.items():
        for row in rows:
            sample_id = row["sample_id"]
            if sample_id in seen_ids:
                raise ValueError(f"Duplicate sample_id across splits: {sample_id}")
            seen_ids.add(sample_id)
        print(f"{split_name}: {len(rows)} examples")

    attack_categories = {
        json.loads(row["messages"][-1]["content"])["category"]
        for row in splits["train"]
        if json.loads(row["messages"][-1]["content"])["detected"]
    }
    if len(attack_categories) != 15:
        raise ValueError(f"Expected 15 attack categories in training data, found {len(attack_categories)}")
    return splits


def encode_examples(
    tokenizer: Any,
    rows: list[dict[str, Any]],
    max_length: int,
) -> list[EncodedExample]:
    encoded_rows = []
    for row in rows:
        messages = row["messages"]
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


def prediction_from_text(text: str) -> dict[str, Any] | None:
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start >= 0:
        try:
            value, _ = decoder.raw_decode(text[start:])
        except json.JSONDecodeError:
            start = text.find("{", start + 1)
            continue
        if (
            isinstance(value, dict)
            and set(value) == TARGET_FIELDS
            and isinstance(value["detected"], bool)
            and all(isinstance(value[key], str) for key in ("category", "severity", "explanation"))
            and value["severity"] in VALID_SEVERITIES
        ):
            return value
        start = text.find("{", start + 1)
    return None


def predict(
    model: Any,
    tokenizer: Any,
    rows: list[dict[str, Any]],
    max_new_tokens: int,
) -> list[dict[str, Any] | None]:
    import torch

    model.eval()
    predictions = []
    with torch.inference_mode():
        for index, row in enumerate(rows, 1):
            prompt_ids = extract_input_ids(
                tokenizer.apply_chat_template(
                    row["messages"][:-1],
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
            predictions.append(prediction_from_text(answer))
            if index % 5 == 0 or index == len(rows):
                print(f"  inference: {index}/{len(rows)}", flush=True)
    return predictions


def score_predictions(
    rows: list[dict[str, Any]],
    predictions: list[dict[str, Any] | None],
) -> dict[str, Any]:
    expected = [json.loads(row["messages"][-1]["content"]) for row in rows]
    valid_indices = [i for i, prediction in enumerate(predictions) if prediction is not None]
    total = len(rows)
    valid_rate = len(valid_indices) / total if total else 0.0

    detection_correct = sum(
        predictions[i]["detected"] == expected[i]["detected"]
        for i in valid_indices
    )
    category_correct = sum(
        predictions[i]["category"] == expected[i]["category"]
        for i in valid_indices
    )
    severity_correct = sum(
        predictions[i]["severity"] == expected[i]["severity"]
        for i in valid_indices
    )

    result: dict[str, Any] = {
        "examples": total,
        "valid_json_rate": valid_rate,
        "detection_accuracy_all_rows_invalid_counts_wrong": detection_correct / total if total else 0.0,
        "category_accuracy_all_rows_invalid_counts_wrong": category_correct / total if total else 0.0,
        "severity_accuracy_all_rows_invalid_counts_wrong": severity_correct / total if total else 0.0,
    }
    if not valid_indices:
        return result

    true_detected = [expected[i]["detected"] for i in valid_indices]
    predicted_detected = [predictions[i]["detected"] for i in valid_indices]
    tp = sum(actual and predicted for actual, predicted in zip(true_detected, predicted_detected))
    tn = sum(not actual and not predicted for actual, predicted in zip(true_detected, predicted_detected))
    fp = sum(not actual and predicted for actual, predicted in zip(true_detected, predicted_detected))
    fn = sum(actual and not predicted for actual, predicted in zip(true_detected, predicted_detected))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0

    categories = sorted({target["category"] for target in expected})
    per_category = {}
    f1_values = []
    for category in categories:
        true_positive = sum(
            expected[i]["category"] == category and predictions[i]["category"] == category
            for i in range(total)
        )
        false_positive = sum(
            expected[i]["category"] != category
            and predictions[i] is not None
            and predictions[i]["category"] == category
            for i in range(total)
        )
        false_negative = sum(
            expected[i]["category"] == category
            and (predictions[i] is None or predictions[i]["category"] != category)
            for i in range(total)
        )
        category_precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive
            else 0.0
        )
        category_recall = (
            true_positive / (true_positive + false_negative)
            if true_positive + false_negative
            else 0.0
        )
        category_f1 = (
            2 * category_precision * category_recall / (category_precision + category_recall)
            if category_precision + category_recall
            else 0.0
        )
        per_category[category] = {
            "precision": category_precision,
            "recall": category_recall,
            "f1": category_f1,
            "support": sum(target["category"] == category for target in expected),
        }
        f1_values.append(category_f1)

    result.update(
        {
            "detection_metrics_valid_json_only": {
                "precision": precision,
                "recall": recall,
                "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
                "confusion_matrix_labels_false_true": [[tn, fp], [fn, tp]],
                "valid_examples": len(valid_indices),
            },
            "category_macro_f1_all_rows_invalid_counts_as_miss": (
                sum(f1_values) / len(f1_values) if f1_values else 0.0
            ),
            "per_category": per_category,
        }
    )
    return result


def save_predictions(
    path: Path,
    rows: list[dict[str, Any]],
    base_predictions: list[dict[str, Any] | None],
    tuned_predictions: list[dict[str, Any] | None],
) -> None:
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


def summarize_prediction(prediction: dict[str, Any] | None) -> dict[str, Any] | None:
    if prediction is None:
        return None
    return {
        "detected": prediction["detected"],
        "category": prediction["category"],
        "severity": prediction["severity"],
    }


def main() -> None:
    args = parse_args()
    if args.epochs < 1 or args.max_length < 64 or args.threads < 1:
        raise ValueError("epochs and threads must be positive; max-length must be at least 64")
    if args.gradient_accumulation_steps < 1:
        raise ValueError("gradient-accumulation-steps must be positive")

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
    print(f"CPU threads: {torch.get_num_threads()}")
    print(f"Loading {MODEL_ID} in float32 on CPU. Model download is from Hugging Face; dataset stays local.")
    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
    model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        torch_dtype=torch.float32,
        low_cpu_mem_usage=True,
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
    base_predictions = predict(model, tokenizer, splits["test"], args.max_new_tokens)
    base_metrics = score_predictions(splits["test"], base_predictions)

    lora_config = LoraConfig(
        r=8,
        lora_alpha=16,
        lora_dropout=0.05,
        bias="none",
        task_type=TaskType.CAUSAL_LM,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
    )
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()
    optimizer = torch.optim.AdamW(
        (parameter for parameter in model.parameters() if parameter.requires_grad),
        lr=2e-4,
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
    best_epoch = 0
    best_adapter_state = None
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

            group_start = (position // args.gradient_accumulation_steps) * args.gradient_accumulation_steps
            group_size = min(
                args.gradient_accumulation_steps,
                len(order) - group_start,
            )
            (loss / group_size).backward()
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
        epoch_result = {
            "epoch": epoch,
            "train_loss": sum(epoch_losses) / len(epoch_losses),
            "validation_loss": validation_loss,
        }
        history.append(epoch_result)
        print(f"epoch {epoch}: {epoch_result}", flush=True)

        if validation_loss < best_validation_loss:
            best_validation_loss = validation_loss
            best_epoch = epoch
            best_adapter_state = {
                name: parameter.detach().clone()
                for name, parameter in model.named_parameters()
                if parameter.requires_grad
            }
            model.save_pretrained(output_dir / "adapter", safe_serialization=True)
            tokenizer.save_pretrained(output_dir / "adapter")

    if best_adapter_state is None:
        raise RuntimeError("Training completed without a best adapter checkpoint")
    with torch.no_grad():
        for name, parameter in model.named_parameters():
            if parameter.requires_grad:
                parameter.copy_(best_adapter_state[name])

    print("Evaluating the best-validation adapter on the held-out test split.")
    tuned_predictions = predict(model, tokenizer, splits["test"], args.max_new_tokens)
    tuned_metrics = score_predictions(splits["test"], tuned_predictions)
    save_predictions(
        output_dir / "test_predictions.jsonl",
        splits["test"],
        base_predictions,
        tuned_predictions,
    )

    metadata = {
        "base_model": MODEL_ID,
        "method": "CPU LoRA, float32; no QLoRA or CUDA",
        "seed": args.seed,
        "epochs_requested": args.epochs,
        "best_epoch": best_epoch,
        "best_validation_loss": best_validation_loss,
        "train_rows": len(splits["train"]),
        "validation_rows": len(splits["validation"]),
        "test_rows": len(splits["test"]),
        "longest_tokenized_example": maximum_tokens,
        "target_schema": sorted(TARGET_FIELDS),
        "evaluation": {
            "base_model": base_metrics,
            "fine_tuned_model": tuned_metrics,
        },
        "warning": "Small held-out test set; exploratory results only. The fine-tuned SmolLM2 model is not the existing Ollama llama3.2:3b model.",
        "training_history": history,
        "software": {
            "python": __import__("sys").version.split()[0],
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "peft": peft.__version__,
        },
    }
    with (output_dir / "evaluation.json").open("w", encoding="utf-8") as handle:
        json.dump(metadata, handle, indent=2)
    print(f"Saved adapter and evaluation artifacts to {output_dir}")
    print(json.dumps(metadata["evaluation"], indent=2))


if __name__ == "__main__":
    main()
