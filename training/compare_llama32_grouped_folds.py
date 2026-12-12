#!/usr/bin/env python3
"""Compare Llama 3.2 base and per-fold PEFT adapters on identical run groups."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from training.grouped_cross_validation import (
    LABELS,
    load_export,
    group_labels,
)


MODEL_ID = "meta-llama/Llama-3.2-3B-Instruct"
EXPECTED_MANIFEST_FIELDS = {
    "schema_version",
    "model_id",
    "export_path",
    "export_sha256",
    "folds",
    "seed",
    "fold_assignments",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_fold_manifest(path: Path) -> dict[str, Any]:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Unable to read fold manifest: {path}") from error
    if (
        not isinstance(manifest, dict)
        or set(manifest) != EXPECTED_MANIFEST_FIELDS
        or manifest["schema_version"] != 1
        or manifest["model_id"] != MODEL_ID
        or not isinstance(manifest["fold_assignments"], list)
    ):
        raise ValueError("Fold manifest has an unsupported schema or model")
    return manifest


def _validate_manifest_folds(
    manifest: dict[str, Any],
    folds: list[tuple[set[str], set[str]]],
    adapter_root: Path,
) -> None:
    assignments = manifest["fold_assignments"]
    if len(assignments) != len(folds):
        raise ValueError("Fold manifest count does not match grouped split")
    for index, (assignment, (_, expected_test)) in enumerate(
        zip(assignments, folds),
        start=1,
    ):
        if (
            not isinstance(assignment, dict)
            or assignment.get("fold") != index
            or set(assignment.get("test_group_ids", []))
            != expected_test
        ):
            raise ValueError(
                f"Fold {index} test groups do not match the manifest"
            )
        adapter = adapter_root / f"fold-{index}" / "adapter"
        if not adapter.is_dir():
            raise FileNotFoundError(
                f"Missing adapter for fold {index}: {adapter}"
            )


def parse_prediction(text: str, categories: set[str]) -> dict[str, str] | None:
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return None
    if (
        not isinstance(value, dict)
        or set(value) != {"label", "category"}
        or not isinstance(value["label"], str)
        or value["label"] not in LABELS
        or not isinstance(value["category"], str)
    ):
        return None
    if value["label"] == "benign" and value["category"] != "None":
        return None
    if value["label"] == "attack" and value["category"] not in categories:
        return None
    return value


def make_category_grouped_folds(
    rows: list[dict[str, Any]],
    n_splits: int,
    seed: int,
) -> list[tuple[set[str], set[str]]]:
    if n_splits < 3:
        raise ValueError("At least 3 folds are required for grouped CV")
    labels = group_labels(rows)
    categories_by_group: dict[str, set[str]] = {}
    for row in rows:
        categories_by_group.setdefault(str(row["group_id"]), set()).add(
            row["category"]
        )
    if any(len(values) != 1 for values in categories_by_group.values()):
        raise ValueError("A run group has conflicting category provenance")

    strata: dict[tuple[str, str], list[str]] = {}
    for group_id, label in labels.items():
        category = next(iter(categories_by_group[group_id]))
        strata.setdefault((label, category), []).append(group_id)
    undersized = {
        f"{label}/{category}": len(groups)
        for (label, category), groups in strata.items()
        if label == "attack" and len(groups) < 2
    }
    if undersized:
        raise ValueError(
            "Each attack category needs at least two independent run "
            f"groups for category-aware CV: {undersized}"
        )

    import random

    rng = random.Random(seed)
    fold_groups = [set() for _ in range(n_splits)]
    offset = 0
    for stratum in sorted(strata):
        groups = list(strata[stratum])
        rng.shuffle(groups)
        for index, group_id in enumerate(groups):
            fold_groups[(offset + index) % n_splits].add(group_id)
        offset = (offset + len(groups)) % n_splits

    all_groups = set(labels)
    folds = []
    for test_groups in fold_groups:
        train_groups = all_groups - test_groups
        if not train_groups or not test_groups or train_groups & test_groups:
            raise ValueError("Category-aware grouped split produced an empty fold")
        for label in LABELS:
            if not any(labels[group] == label for group in test_groups):
                raise ValueError("A test fold is missing a provenance label")
            if not any(labels[group] == label for group in train_groups):
                raise ValueError("A training fold is missing a provenance label")
        train_categories = {
            next(iter(categories_by_group[group]))
            for group in train_groups
            if labels[group] == "attack"
        }
        test_categories = {
            next(iter(categories_by_group[group]))
            for group in test_groups
            if labels[group] == "attack"
        }
        if not test_categories.issubset(train_categories):
            raise ValueError(
                "A test fold contains an attack category absent from training"
            )
        folds.append((train_groups, test_groups))
    return folds


def classification_metrics(
    rows: list[dict[str, Any]],
    predictions: list[dict[str, str] | None],
) -> dict[str, Any]:
    if not rows or len(rows) != len(predictions):
        raise ValueError("Metrics require nonempty aligned predictions")
    label_correct = 0
    category_correct = 0
    invalid = 0
    for row, prediction in zip(rows, predictions):
        if prediction is None:
            invalid += 1
            continue
        label_correct += prediction["label"] == row["label"]
        category_correct += prediction["category"] == row["category"]
    return {
        "examples": len(rows),
        "label_accuracy": label_correct / len(rows),
        "category_accuracy": category_correct / len(rows),
        "invalid_output_count": invalid,
        "invalid_output_rate": invalid / len(rows),
    }


def predict_rows(
    model: Any,
    tokenizer: Any,
    rows: list[dict[str, Any]],
    categories: set[str],
    torch: Any,
) -> list[dict[str, str] | None]:
    system_prompt = (
        "Classify this real system event using only the supplied evidence. "
        'Return exactly one JSON object with exactly these fields: '
        '{"label":"attack" or "benign","category":"<category>"}. '
        'For benign, category must be "None". For attack, category must '
        "be one of these run-provenance technique IDs: "
        + ", ".join(sorted(categories))
        + ". Do not output additional keys, explanation, markdown, or text."
    )
    predictions = []
    model.eval()
    for row in rows:
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": row["raw_event_text"]},
        ]
        prompt = tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=True,
        )
        inputs = tokenizer(prompt, return_tensors="pt")
        inputs = {
            key: value.to(model.device)
            for key, value in inputs.items()
        }
        with torch.inference_mode():
            generated = model.generate(
                **inputs,
                max_new_tokens=40,
                do_sample=False,
                pad_token_id=tokenizer.eos_token_id,
            )
        completion = generated[0, inputs["input_ids"].shape[1]:]
        text = tokenizer.decode(completion, skip_special_tokens=True).strip()
        predictions.append(parse_prediction(text, categories))
    return predictions


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Compare the Llama 3.2 base checkpoint with fold-specific PEFT "
            "adapters using identical run-grouped held-out folds."
        )
    )
    parser.add_argument("--export", type=Path, required=True)
    parser.add_argument("--fold-manifest", type=Path, required=True)
    parser.add_argument("--adapters-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--folds", type=int, default=5)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--hf-token-env", default="HF_TOKEN")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.output.exists():
        raise FileExistsError(f"Refusing to overwrite: {args.output}")
    if not args.export.is_file():
        raise FileNotFoundError(f"Export not found: {args.export}")
    if not args.fold_manifest.is_file():
        raise FileNotFoundError(
            f"Fold manifest not found: {args.fold_manifest}"
        )
    manifest = load_fold_manifest(args.fold_manifest)
    export_hash = sha256_file(args.export)
    if manifest["export_sha256"] != export_hash:
        raise ValueError("Export SHA-256 does not match fold manifest")
    if manifest["folds"] != args.folds or manifest["seed"] != args.seed:
        raise ValueError("Fold count or seed does not match fold manifest")

    rows = load_export(args.export)
    folds = make_category_grouped_folds(rows, args.folds, args.seed)
    _validate_manifest_folds(manifest, folds, args.adapters_dir)
    categories = {
        row["category"] for row in rows if row["label"] == "attack"
    }
    if not categories:
        raise ValueError("Export contains no attack categories")

    import os

    token = os.environ.get(args.hf_token_env)
    if not token:
        raise ValueError(
            f"Set the licensed Hugging Face token in {args.hf_token_env}"
        )
    import torch
    from peft import PeftModel
    from transformers import (
        AutoModelForCausalLM,
        AutoTokenizer,
        BitsAndBytesConfig,
    )

    if not torch.cuda.is_available():
        raise RuntimeError("A CUDA GPU is required for 4-bit Llama inference")
    tokenizer = AutoTokenizer.from_pretrained(
        MODEL_ID,
        token=token,
        use_fast=True,
    )
    quantization = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16
        if torch.cuda.is_bf16_supported()
        else torch.float16,
        bnb_4bit_use_double_quant=True,
    )
    results = []
    prediction_records = []
    for fold_number, (_, test_groups) in enumerate(folds, start=1):
        test_rows = [
            row for row in rows
            if str(row["group_id"]) in test_groups
        ]
        base = AutoModelForCausalLM.from_pretrained(
            MODEL_ID,
            token=token,
            quantization_config=quantization,
            device_map="auto",
        )
        base_predictions = predict_rows(
            base, tokenizer, test_rows, categories, torch
        )
        fold_result = {
            "fold": fold_number,
            "test_group_ids": sorted(test_groups),
            "base": classification_metrics(test_rows, base_predictions),
        }
        prediction_records.extend(
            _prediction_rows(fold_number, "base", test_rows, base_predictions)
        )
        del base
        torch.cuda.empty_cache()

        adapted_base = AutoModelForCausalLM.from_pretrained(
            MODEL_ID,
            token=token,
            quantization_config=quantization,
            device_map="auto",
        )
        adapter_path = (
            args.adapters_dir / f"fold-{fold_number}" / "adapter"
        )
        adapted = PeftModel.from_pretrained(
            adapted_base,
            adapter_path,
            is_trainable=False,
        )
        adapter_predictions = predict_rows(
            adapted, tokenizer, test_rows, categories, torch
        )
        fold_result["adapter"] = classification_metrics(
            test_rows,
            adapter_predictions,
        )
        results.append(fold_result)
        prediction_records.extend(
            _prediction_rows(
                fold_number,
                "adapter",
                test_rows,
                adapter_predictions,
            )
        )
        del adapted, adapted_base
        torch.cuda.empty_cache()

    summary = {
        "schema_version": 1,
        "model_id": MODEL_ID,
        "ollama_model_family_match": (
            "Same Llama 3.2 3B Instruct family as the app's default "
            "llama3.2:3b; exact Ollama quantization/template equivalence "
            "is not established."
        ),
        "export_sha256": export_hash,
        "folds": results,
        "invalid_output_rate_is_reported_separately": True,
        "ollama_adapter_imported": False,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.mkdir()
    (args.output / "comparison.json").write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )
    (args.output / "predictions.jsonl").write_text(
        "".join(
            json.dumps(row, separators=(",", ":")) + "\n"
            for row in prediction_records
        ),
        encoding="utf-8",
    )
    print(f"Saved comparison reports to {args.output}")
    return 0


def _prediction_rows(
    fold: int,
    model_name: str,
    rows: list[dict[str, Any]],
    predictions: list[dict[str, str] | None],
) -> list[dict[str, Any]]:
    return [
        {
            "fold": fold,
            "model": model_name,
            "record_index": row["record_index"],
            "run_id": row["run_id"],
            "expected_label": row["label"],
            "predicted_label": (
                prediction["label"] if prediction else None
            ),
            "expected_category": row["category"],
            "predicted_category": (
                prediction["category"] if prediction else None
            ),
            "invalid": prediction is None,
        }
        for row, prediction in zip(rows, predictions)
    ]


if __name__ == "__main__":
    raise SystemExit(main())
