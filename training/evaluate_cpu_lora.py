import argparse
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any


MODEL_ID = "HuggingFaceTB/SmolLM2-135M-Instruct"
MODEL_REVISION = "12fd25f77366fa6b3b4b768ec3050bf629380bac"

if __package__:
    from .train_cpu_lora import (
        invalid_prediction_examples,
        load_splits,
        predict,
        save_predictions,
        score_predictions,
        sha256_file,
    )
else:
    from train_cpu_lora import (
        invalid_prediction_examples,
        load_splits,
        predict,
        save_predictions,
        score_predictions,
        sha256_file,
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Offline base-versus-LoRA evaluation on the configured held-out split."
    )
    parser.add_argument("--adapter-dir", type=Path, required=True)
    parser.add_argument(
        "--train",
        type=Path,
        default=Path.home() / "Downloads" / "infrasecure_training_data_200" / "train.jsonl",
    )
    parser.add_argument(
        "--validation",
        type=Path,
        default=Path.home() / "Downloads" / "infrasecure_training_data_200" / "validation.jsonl",
    )
    parser.add_argument(
        "--test",
        type=Path,
        default=Path.home() / "Downloads" / "infrasecure_training_data_200" / "test.jsonl",
    )
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--max-new-tokens", type=int, default=96)
    parser.add_argument("--threads", type=int, default=4)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.max_new_tokens < 1 or args.threads < 1:
        raise ValueError("max-new-tokens and threads must be positive")

    adapter_dir = args.adapter_dir.resolve()
    if not adapter_dir.is_dir():
        raise FileNotFoundError(f"Adapter directory not found: {adapter_dir}")
    output_dir = args.output_dir
    if output_dir is None:
        run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = adapter_dir.parent / f"evaluation_{run_id}"
    output_dir = output_dir.resolve()
    if output_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing evaluation directory: {output_dir}"
        )
    output_dir.mkdir(parents=True)

    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"

    import torch
    import peft
    import transformers
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    torch.set_num_threads(args.threads)
    torch.set_num_interop_threads(1)
    splits = load_splits(args)
    categories = {
        json.loads(row["messages"][-1]["content"])["category"]
        for row in splits["train"]
    }

    print(f"Loading cached {MODEL_ID} and adapter from local disk only.")
    base_tokenizer = AutoTokenizer.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        local_files_only=True,
    )
    base_model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        torch_dtype=torch.float32,
        low_cpu_mem_usage=True,
        local_files_only=True,
    )
    base_model.to("cpu")
    base_model.eval()

    print("Evaluating base model on held-out test data.")
    base_predictions = predict(
        base_model,
        base_tokenizer,
        splits["test"],
        args.max_new_tokens,
        categories,
    )
    base_metrics = score_predictions(
        splits["test"],
        base_predictions,
        categories,
    )

    # This is a local adapter artifact, not a Hub download.
    adapter_tokenizer = AutoTokenizer.from_pretrained(  # nosec B615
        adapter_dir,
        local_files_only=True,
    )
    tuned_model = PeftModel.from_pretrained(
        base_model,
        adapter_dir,
        is_trainable=False,
    )
    tuned_model.eval()
    print("Evaluating fine-tuned adapter on the same held-out test data.")
    tuned_predictions = predict(
        tuned_model,
        adapter_tokenizer,
        splits["test"],
        args.max_new_tokens,
        categories,
    )
    tuned_metrics = score_predictions(
        splits["test"],
        tuned_predictions,
        categories,
    )
    save_predictions(
        output_dir / "test_predictions.jsonl",
        splits["test"],
        base_predictions,
        tuned_predictions,
    )

    report: dict[str, Any] = {
        "base_model": MODEL_ID,
        "base_model_revision": MODEL_REVISION,
        "adapter_directory": str(adapter_dir),
        "device": "cpu",
        "offline": True,
        "test_examples": len(splits["test"]),
        "max_new_tokens": args.max_new_tokens,
        "threads": args.threads,
        "dataset_sha256": {
            "train": sha256_file(args.train),
            "validation": sha256_file(args.validation),
            "test": sha256_file(args.test),
        },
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
        "software": {
            "python": __import__("sys").version.split()[0],
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "peft": peft.__version__,
        },
        "safety": (
            "Predictions are for review only. This evaluator performs no "
            "firewall, blocking, attack, or recovery operations."
        ),
        "limitations": (
            "Metrics are descriptive for this held-out split and are not "
            "independent confirmation of source-label correctness."
        ),
    }
    with (output_dir / "evaluation.json").open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    print(f"Saved evaluation report and predictions to {output_dir}")
    print(json.dumps(report["evaluation"], indent=2))


if __name__ == "__main__":
    main()
