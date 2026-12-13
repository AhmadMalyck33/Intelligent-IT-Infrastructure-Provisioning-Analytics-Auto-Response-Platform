"""Isolated Llama 3.2 3B QLoRA experiment for the synthetic-600 package.

This script is intentionally separate from the application's Ollama inference
and the existing SmolLM2 training workflow.
"""

import argparse
import gc
import hashlib
import importlib.metadata
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _get_hf_token() -> str | None:
    """Retrieve HF_TOKEN from environment or Google Colab Secrets.

    Priority:
    1. HF_TOKEN environment variable (for local/CLI runs)
    2. Google Colab Secrets via userdata.get() (for Colab runs)
    Returns None if neither source provides a token.
    """
    token = os.environ.get("HF_TOKEN")
    if token:
        return token
    try:
        from google.colab import userdata
    except Exception:
        return None
    try:
        return userdata.get("HF_TOKEN")
    except Exception:
        return None


if __package__:
    from .dataset_provenance import (
        REPOSITORY_ROOT,
        dataset_references,
        load_manifest,
    )
else:
    from dataset_provenance import (
        REPOSITORY_ROOT,
        dataset_references,
        load_manifest,
    )


MODEL_ID = "meta-llama/Llama-3.2-3B-Instruct"
MODEL_REVISION = "0cb88a4f764b7a12671c53f0838cd831a0843b95"
DATASET_ID = "infrasecure_synthetic_600"
DATASET_SOURCE = "SYNTHETIC"
EXPECTED_SOURCE_ROWS = 200
EXPECTED_ROWS = {"train": 480, "validation": 60, "test": 60}
EXPECTED_GROUPS = {"train": 160, "validation": 20, "test": 20}
EXPECTED_VARIANTS_PER_GROUP = 3
SOURCE_ID_PATTERN = re.compile(r"(EVT\d+)_V([1-3])\Z")
EXPECTED_ROLES = ("system", "user", "assistant")
TARGET_FIELDS = {"detected", "category", "severity", "explanation"}
VALID_SEVERITIES = {"low", "medium", "high"}
BENIGN_CATEGORY = "benign"
NORMALIZED_BENIGN_CATEGORY = "None"
DEFAULT_DATA_DIR = (
    Path(__file__).resolve().parent
    / "datasets"
    / DATASET_ID
)
DEFAULT_MANIFEST = Path(__file__).resolve().parent / "dataset_manifest.json"
DEFAULT_OUTPUT_DIR = (
    Path(__file__).resolve().parent
    / "outputs"
    / "llama32_synthetic600"
)
DEFAULT_OLLAMA_MODEL = "llama3.2:3b"
SUPPORTED_PYTHON_RANGE = ((3, 10), (3, 13))
EXPECTED_TRAINING_PACKAGES = {
    "transformers": "4.51.3",
    "peft": "0.15.2",
    "accelerate": "1.6.0",
    "bitsandbytes": "0.51.0",
    "safetensors": "0.5.3",
    "huggingface-hub": "0.36.0",
    "tokenizers": "0.21.1",
}
REQUIRED_TORCH_RANGE = ((2, 6), (3, 0))
EXPECTED_HF_ARCHITECTURE = {
    "architectures": ["LlamaForCausalLM"],
    "model_type": "llama",
    "hidden_size": 3072,
    "num_hidden_layers": 28,
    "num_attention_heads": 24,
    "num_key_value_heads": 8,
    "vocab_size": 128256,
}
OLLAMA_BASELINE_METADATA = {
    "model_tag": DEFAULT_OLLAMA_MODEL,
    "model_manifest_sha256": (
        "sha256:a52a4a87c5affc63e344f4974f75bcc5b478b40e641df57d0f40941dfc406c94"
    ),
    "model_config_digest": (
        "sha256:34bb5ab01051a11372a91f95f3fbbc51173eed8e7f13ec395b9ae9b8bd0e242b"
    ),
    "model_layer_digest": (
        "sha256:dde5aa3fc5ffc17176b5e8bdc82f587b24b2678c6c66101bf7da77af9f7ccdff"
    ),
    "model_format": "gguf",
    "model_family": "llama",
    "model_type": "3.2B",
    "quantization": "Q4_K_M",
    "upstream_hugging_face_revision": None,
    "upstream_revision_note": (
        "The installed Ollama manifest does not identify an upstream HF commit."
    ),
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_model_architecture(config: Any) -> dict[str, Any]:
    actual = {
        key: getattr(config, key, None)
        for key in EXPECTED_HF_ARCHITECTURE
    }
    if actual != EXPECTED_HF_ARCHITECTURE:
        raise ValueError(
            "Pinned Hugging Face model config does not match the verified "
            f"Llama 3.2 3B architecture: {actual}"
        )
    return actual


def validate_source_group_integrity(
    source_variants: dict[str, dict[int, str]],
    source_groups: dict[str, set[str]],
    source_ids: set[str],
) -> None:
    if set(source_groups) != source_ids:
        raise ValueError("Some source records have no variants in the splits")
    groups_crossing_splits = {
        source_id: sorted(roles)
        for source_id, roles in source_groups.items()
        if len(roles) != 1
    }
    if groups_crossing_splits:
        raise ValueError(
            "Original source records cross split boundaries: "
            f"{groups_crossing_splits}"
        )
    if len(source_groups) != EXPECTED_SOURCE_ROWS:
        raise ValueError(
            f"Expected {EXPECTED_SOURCE_ROWS} source groups, "
            f"found {len(source_groups)}"
        )
    for source_id, variants in source_variants.items():
        if set(variants) != {1, 2, 3}:
            raise ValueError(
                f"Source {source_id} must have exactly three variants"
            )
        if len(set(variants.values())) != 1:
            raise ValueError(
                f"Variants from {source_id} cross split boundaries"
            )


def _assert_output_directory_available(output_dir: Path) -> None:
    if not output_dir.exists():
        return
    status_path = output_dir / "run_status.json"
    if status_path.is_file():
        try:
            status = json.loads(status_path.read_text(encoding="utf-8")).get(
                "status"
            )
        except (OSError, json.JSONDecodeError):
            status = "unknown"
        if status == "completed":
            raise FileExistsError(
                f"Completed experiment is preserved at {output_dir}; "
                "select a new --output-dir"
            )
        raise FileExistsError(
            f"Previous experiment is incomplete or has unknown status "
            f"({status}) at {output_dir}; it was preserved. Select a new "
            "--output-dir"
        )
    raise FileExistsError(
        f"Output directory already exists without a run status marker: "
        f"{output_dir}. It was preserved; select a new --output-dir"
    )


def _create_run_directory(output_dir: Path) -> Path:
    _assert_output_directory_available(output_dir)
    output_dir.mkdir(parents=True)
    status_path = output_dir / "run_status.json"
    status_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "status": "in_progress",
                "started_at_utc": datetime.now(timezone.utc).isoformat(),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return status_path


def _mark_run_completed(status_path: Path) -> None:
    status_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "status": "completed",
                "completed_at_utc": datetime.now(timezone.utc).isoformat(),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def _validate_python_runtime(python_version: tuple[int, int]) -> None:
    minimum, maximum = SUPPORTED_PYTHON_RANGE
    if not minimum <= python_version <= maximum:
        raise RuntimeError(
            "This pinned training stack supports Python "
            f"{minimum[0]}.{minimum[1]} through "
            f"{maximum[0]}.{maximum[1]}; found "
            f"{python_version[0]}.{python_version[1]}"
        )


def _validate_torch_runtime_version(torch_version: str) -> None:
    match = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", torch_version)
    if not match:
        raise RuntimeError(f"Unable to parse the installed PyTorch version: {torch_version}")
    version = tuple(int(part or 0) for part in match.groups())
    minimum = (*REQUIRED_TORCH_RANGE[0], 0)
    maximum = (*REQUIRED_TORCH_RANGE[1], 0)
    if not minimum <= version < maximum:
        raise RuntimeError(
            "bitsandbytes 0.51.0 requires PyTorch >=2.6,<3; "
            f"found {torch_version}"
        )


def _validate_training_package_versions() -> dict[str, str]:
    _validate_python_runtime(sys.version_info[:2])
    versions = {}
    for package, expected in EXPECTED_TRAINING_PACKAGES.items():
        try:
            actual = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError as error:
            raise RuntimeError(
                f"Required training package is missing: {package}=={expected}"
            ) from error
        if actual != expected:
            raise RuntimeError(
                f"Expected {package}=={expected}; found {actual}. "
                "Install the pinned experiment requirements in this runtime."
            )
        versions[package] = actual
    try:
        torch_version = importlib.metadata.version("torch")
    except importlib.metadata.PackageNotFoundError as error:
        raise RuntimeError(
            "A CUDA-enabled PyTorch installation supplied by Colab is required"
        ) from error
    _validate_torch_runtime_version(torch_version)
    versions["torch"] = torch_version
    for package in (
        "numpy",
        "packaging",
        "PyYAML",
        "regex",
        "requests",
        "filelock",
        "tqdm",
        "psutil",
        "typing_extensions",
    ):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError as error:
            raise RuntimeError(
                f"Required training dependency is missing: {package}"
            ) from error
    for package in ("triton", "sentencepiece", "fsspec"):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = "not-installed"
    return versions


def _import_bitsandbytes() -> Any:
    try:
        return importlib.import_module("bitsandbytes")
    except ImportError as error:
        raise RuntimeError(
            "bitsandbytes could not be imported in this runtime; stop before "
            "loading model weights"
        ) from error


def _validate_bitsandbytes_cuda_backend(
    bitsandbytes: Any,
    cuda_runtime: str,
) -> dict[str, Any]:
    extension = getattr(bitsandbytes, "cextension", None)
    if extension is None:
        try:
            extension = importlib.import_module("bitsandbytes.cextension")
        except ImportError as error:
            raise RuntimeError(
                "Unable to load the bitsandbytes native CUDA extension"
            ) from error
    native_library = getattr(extension, "lib", None)
    if (
        getattr(extension, "BNB_BACKEND", None) != "CUDA"
        or not getattr(native_library, "compiled_with_cuda", False)
    ):
        raise RuntimeError(
            "bitsandbytes did not load a CUDA-compiled native backend"
        )
    available_versions_function = getattr(
        extension,
        "get_available_cuda_binary_versions",
        None,
    )
    if not callable(available_versions_function):
        raise RuntimeError(
            "bitsandbytes cannot report its installed CUDA binary versions"
        )
    available_versions = available_versions_function()
    runtime_version = ".".join(cuda_runtime.split(".")[:2])
    if runtime_version not in available_versions:
        raise RuntimeError(
            f"bitsandbytes has no CUDA {runtime_version} binary; available "
            f"binaries: {available_versions}"
        )
    override = os.environ.get("BNB_CUDA_VERSION")
    if override is not None:
        normalized_override = (
            f"{override[:2]}.{override[2:]}"
            if override.isdigit() and len(override) >= 3
            else override
        )
        if normalized_override != runtime_version:
            raise RuntimeError(
                "BNB_CUDA_VERSION selects a different CUDA binary; unset it "
                "or match the PyTorch CUDA runtime"
            )
    return {
        "backend": "CUDA",
        "runtime_version": runtime_version,
        "available_cuda_binary_versions": sorted(available_versions),
    }


def _validate_cuda_qlora_runtime(
    torch: Any,
    bitsandbytes: Any,
    compute_dtype: Any,
) -> dict[str, Any]:
    _validate_torch_runtime_version(str(torch.__version__))
    if not torch.version.cuda:
        raise RuntimeError(
            "PyTorch is not a CUDA build; use Colab's CUDA-enabled PyTorch."
        )
    if not torch.cuda.is_available():
        raise RuntimeError(
            "A CUDA GPU is required for this Llama 3.2 3B QLoRA experiment."
        )
    backend = _validate_bitsandbytes_cuda_backend(
        bitsandbytes,
        str(torch.version.cuda),
    )
    if torch.cuda.device_count() != 1:
        raise RuntimeError(
            "This experiment profile requires exactly one visible CUDA GPU."
        )
    capability = tuple(torch.cuda.get_device_capability(0))
    if capability < (6, 0):
        raise RuntimeError(
            "bitsandbytes NF4 requires NVIDIA compute capability 6.0 or newer; "
            f"found {capability}"
        )
    device = torch.device("cuda:0")
    probe_layer = bitsandbytes.nn.Linear4bit(
        16,
        16,
        bias=False,
        compute_dtype=compute_dtype,
        compress_statistics=False,
        quant_type="nf4",
    ).to(device)
    probe_input = torch.randn(
        2,
        16,
        device=device,
        dtype=compute_dtype,
    )
    with torch.inference_mode():
        probe_output = probe_layer(probe_input)
    torch.cuda.synchronize()
    if tuple(probe_output.shape) != (2, 16):
        raise RuntimeError("bitsandbytes NF4 CUDA smoke test returned bad shape")
    if (
        getattr(probe_layer.weight, "quant_type", None) != "nf4"
        or getattr(probe_layer.weight, "quant_state", None) is None
    ):
        raise RuntimeError(
            "bitsandbytes NF4 smoke test did not quantize the CUDA layer"
        )
    del probe_layer, probe_input, probe_output
    torch.cuda.empty_cache()
    properties = torch.cuda.get_device_properties(0)
    return {
        "name": properties.name,
        "total_memory_bytes": properties.total_memory,
        "compute_capability": list(capability),
        "device_count": torch.cuda.device_count(),
        "torch_version": str(torch.__version__),
        "cuda_runtime": str(torch.version.cuda),
        "bitsandbytes_backend": backend,
        "nf4_smoke_test": "passed",
    }


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {path}")
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON in {path.name} at line {line_number}"
                ) from error
            if not isinstance(row, dict):
                raise ValueError(
                    f"Dataset row must be an object in {path.name} "
                    f"at line {line_number}"
                )
            rows.append(row)
    if not rows:
        raise ValueError(f"Dataset file is empty: {path}")
    return rows


def _validate_target(
    target: Any,
    *,
    sample_id: str,
) -> dict[str, Any]:
    if not isinstance(target, dict) or set(target) != TARGET_FIELDS:
        raise ValueError(f"Unexpected target schema for {sample_id}")
    if not isinstance(target["detected"], bool):
        raise ValueError(f"detected must be boolean for {sample_id}")
    if not all(
        isinstance(target[key], str)
        for key in ("category", "severity", "explanation")
    ):
        raise ValueError(f"Target text fields must be strings for {sample_id}")
    if target["severity"] not in VALID_SEVERITIES:
        raise ValueError(f"Unsupported severity for {sample_id}")
    if target["category"] == BENIGN_CATEGORY:
        if target["detected"] or target["severity"] != "low":
            raise ValueError(f"Invalid benign target for {sample_id}")
        return {
            **target,
            "category": NORMALIZED_BENIGN_CATEGORY,
        }
    if not target["category"] or not target["detected"]:
        raise ValueError(f"Attack category and detection disagree for {sample_id}")
    return target


def _source_group(sample_id: str) -> tuple[str, int]:
    match = SOURCE_ID_PATTERN.fullmatch(sample_id)
    if match is None:
        raise ValueError(
            "Cannot derive original source group from sample_id "
            f"{sample_id!r}; expected EVT###_V1/V2/V3"
        )
    return match.group(1), int(match.group(2))


def _load_source_index(source_path: Path) -> dict[str, dict[str, Any]]:
    source_rows = read_jsonl(source_path)
    if len(source_rows) != EXPECTED_SOURCE_ROWS:
        raise ValueError(
            f"Expected {EXPECTED_SOURCE_ROWS} source records; "
            f"found {len(source_rows)}"
        )
    source_by_id = {}
    for row in source_rows:
        source_id = row.get("id")
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("Source record has no valid id")
        if source_id in source_by_id:
            raise ValueError(f"Duplicate source record id: {source_id}")
        if row.get("label") not in {"attack", "benign"}:
            raise ValueError(f"Unsupported source label for {source_id}")
        if not isinstance(row.get("event"), str) or not row["event"]:
            raise ValueError(f"Source event is missing for {source_id}")
        source_by_id[source_id] = row
    return source_by_id


def validate_dataset(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    manifest_path: Path = DEFAULT_MANIFEST,
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    data_dir = data_dir.resolve()
    split_dir = data_dir / "splits"
    split_paths = {
        role: split_dir / f"{role}.jsonl"
        for role in ("train", "validation", "test")
    }
    references = dataset_references(
        split_paths,
        manifest_path=manifest_path,
    )
    manifest = load_manifest(manifest_path)
    if manifest["package"].get("name") != "InfraSecure Synthetic Security Event Dataset":
        raise ValueError("Dataset manifest does not identify the expected package")
    if manifest["package"].get("training_performed") is not False:
        raise ValueError("Expected the package to be marked as not yet trained")
    if manifest["package"].get("split_seed") != 20261210:
        raise ValueError("Dataset package split seed does not match the expected value")

    source_path = data_dir / "source" / "cybersecurity_event_dataset_200.jsonl"
    source_reference = next(
        (
            record
            for record in manifest["files"]
            if record["role"] == "source"
            and (REPOSITORY_ROOT / record["path"]).resolve()
            == source_path.resolve()
        ),
        None,
    )
    if source_reference is None:
        raise ValueError("Source JSONL is missing from the dataset manifest")
    if sha256_file(source_path) != source_reference["sha256"]:
        raise ValueError("Source JSONL SHA-256 does not match the manifest")
    source_rows = read_jsonl(source_path)
    if len(source_rows) != source_reference["row_count"]:
        raise ValueError("Source JSONL row count does not match the manifest")
    source_by_id = _load_source_index(source_path)

    splits: dict[str, list[dict[str, Any]]] = {}
    all_sample_ids: dict[str, str] = {}
    source_groups: dict[str, set[str]] = defaultdict(set)
    source_variants: dict[str, dict[str, int]] = defaultdict(dict)
    split_details = {}

    for role, path in split_paths.items():
        rows = read_jsonl(path)
        if len(rows) != EXPECTED_ROWS[role]:
            raise ValueError(
                f"Expected {EXPECTED_ROWS[role]} {role} rows, found {len(rows)}"
            )
        normalized_rows = []
        labels = Counter()
        category_counts = Counter()
        split_sample_ids = set()
        for row in rows:
            sample_id = row.get("sample_id")
            if not isinstance(sample_id, str) or not sample_id:
                raise ValueError(f"Missing sample_id in {role} split")
            if set(row) != {"sample_id", "messages"}:
                raise ValueError(f"Unexpected row keys for {sample_id}")
            if sample_id in split_sample_ids:
                raise ValueError(f"Duplicate sample_id in {role}: {sample_id}")
            if sample_id in all_sample_ids:
                raise ValueError(
                    f"Sample {sample_id} occurs in {role} and "
                    f"{all_sample_ids[sample_id]}"
                )
            split_sample_ids.add(sample_id)
            all_sample_ids[sample_id] = role
            original_id, variant = _source_group(sample_id)
            source = source_by_id.get(original_id)
            if source is None:
                raise ValueError(
                    f"Variant {sample_id} has no matching source record"
                )
            if variant in source_variants[original_id]:
                raise ValueError(f"Duplicate source variant: {sample_id}")
            source_variants[original_id][variant] = role
            source_groups[original_id].add(role)

            messages = row.get("messages")
            if (
                not isinstance(messages, list)
                or not all(isinstance(message, dict) for message in messages)
                or tuple(
                    message.get("role")
                    for message in messages
                )
                != EXPECTED_ROLES
                or len(messages) != len(EXPECTED_ROLES)
                or not all(
                    isinstance(message.get("content"), str)
                    for message in messages
                )
            ):
                raise ValueError(f"Unexpected chat schema for {sample_id}")
            try:
                target = json.loads(messages[-1]["content"])
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid target JSON for {sample_id}"
                ) from error
            normalized_target = _validate_target(
                target,
                sample_id=sample_id,
            )
            source_label = source["label"]
            if source_label == "benign":
                if normalized_target["detected"] or (
                    normalized_target["category"]
                    != NORMALIZED_BENIGN_CATEGORY
                ):
                    raise ValueError(
                        f"Variant label disagrees with source {original_id}"
                    )
                normalized_label = "benign"
            else:
                if not normalized_target["detected"] or (
                    normalized_target["category"] != source.get("technique")
                ):
                    raise ValueError(
                        f"Variant category disagrees with source {original_id}"
                    )
                normalized_label = "attack"
            labels[normalized_label] += 1
            category_counts[normalized_target["category"]] += 1
            normalized_row = {
                **row,
                "messages": [
                    *messages[:-1],
                    {
                        "role": "assistant",
                        "content": json.dumps(
                            normalized_target,
                            ensure_ascii=False,
                            separators=(",", ":"),
                        ),
                    },
                ],
                "_source_group_id": original_id,
                "_target": normalized_target,
            }
            normalized_rows.append(normalized_row)
        group_ids = {
            row["_source_group_id"]
            for row in normalized_rows
        }
        if len(group_ids) != EXPECTED_GROUPS[role]:
            raise ValueError(
                f"Expected {EXPECTED_GROUPS[role]} {role} source groups; "
                f"found {len(group_ids)}"
            )
        split_details[role] = {
            "rows": len(rows),
            "source_groups": len(group_ids),
            "source_label_counts": dict(sorted(labels.items())),
            "category_counts": dict(sorted(category_counts.items())),
            "sha256": references[role]["sha256"],
        }
        splits[role] = normalized_rows

    validate_source_group_integrity(
        source_variants,
        source_groups,
        set(source_by_id),
    )

    report = {
        "schema_version": 1,
        "experiment_id": DATASET_ID,
        "provenance": DATASET_SOURCE,
        "real_lab_performance_claim": False,
        "model": {
            "hugging_face_id": MODEL_ID,
            "hugging_face_revision": MODEL_REVISION,
            "architecture": "LlamaForCausalLM",
            "model_type": "llama",
            "ollama_application_tag": OLLAMA_BASELINE_METADATA["model_tag"],
            "ollama_model_manifest_sha256": (
                OLLAMA_BASELINE_METADATA["model_manifest_sha256"]
            ),
            "ollama_model_config_digest": (
                OLLAMA_BASELINE_METADATA["model_config_digest"]
            ),
            "ollama_model_layer_digest": (
                OLLAMA_BASELINE_METADATA["model_layer_digest"]
            ),
            "ollama_quantization": OLLAMA_BASELINE_METADATA["quantization"],
            "exact_upstream_checkpoint_match_verified": False,
        },
        "dataset": {
            "manifest_path": (
                manifest_path.resolve().relative_to(REPOSITORY_ROOT.resolve())
            ).as_posix(),
            "dataset_version": manifest["package"].get("version"),
            "package_split_seed": manifest["package"].get("split_seed"),
            "expected_source_records": len(source_by_id),
            "source_records_with_all_variants": len(source_variants),
            "variants_per_source_record": EXPECTED_VARIANTS_PER_GROUP,
            "cross_split_source_groups": 0,
            "splits": split_details,
            "source_sha256": source_reference["sha256"],
            "limitations": list(manifest["package"].get("limitations", [])),
        },
        "validation": {
            "manifest_hashes_and_row_counts_verified": True,
            "source_ids_and_variants_verified": True,
            "chat_schema_and_targets_verified": True,
            "all_source_variants_confined_to_one_split": True,
            "test_rows_used_for_training_or_selection": False,
        },
    }
    return report, splits


def _confusion_matrix(
    expected: list[str],
    predicted: list[str],
    labels: list[str],
) -> list[list[int]]:
    index = {label: position for position, label in enumerate(labels)}
    matrix = [[0 for _ in labels] for _ in labels]
    for actual, guess in zip(expected, predicted):
        matrix[index[actual]][index[guess]] += 1
    return matrix


def _binary_scores(
    expected: list[bool],
    predicted: list[bool],
) -> dict[str, Any]:
    tp = sum(actual and guess for actual, guess in zip(expected, predicted))
    tn = sum(not actual and not guess for actual, guess in zip(expected, predicted))
    fp = sum(not actual and guess for actual, guess in zip(expected, predicted))
    fn = sum(actual and not guess for actual, guess in zip(expected, predicted))
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None
        and recall is not None
        and precision + recall
        else 0.0
        if precision is not None and recall is not None
        else None
    )
    total = len(expected)
    return {
        "accuracy_valid_predictions_only": (
            (tp + tn) / total if total else None
        ),
        "precision_valid_predictions_only": precision,
        "recall_valid_predictions_only": recall,
        "f1_valid_predictions_only": f1,
        "confusion_matrix_labels_false_true": [[tn, fp], [fn, tp]],
    }


def _category_scores(
    expected: list[str],
    predicted: list[str],
    labels: list[str],
) -> dict[str, Any]:
    matrix = _confusion_matrix(expected, predicted, labels)
    total = len(expected)
    correct = sum(matrix[index][index] for index in range(len(labels)))
    per_class = {}
    class_f1 = []
    for index, label in enumerate(labels):
        tp = matrix[index][index]
        fp = sum(matrix[row][index] for row in range(len(labels)) if row != index)
        fn = sum(matrix[index][column] for column in range(len(labels)) if column != index)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall
            else 0.0
        )
        if label != "__INVALID__":
            class_f1.append(f1)
        per_class[label] = {
            "support": sum(matrix[index]),
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
    return {
        "accuracy": correct / total if total else None,
        "macro_f1": (
            sum(class_f1) / len(class_f1) if class_f1 else None
        ),
        "confusion_matrix_labels": labels,
        "confusion_matrix": matrix,
        "per_class": per_class,
    }


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def score_predictions(
    rows: list[dict[str, Any]],
    predictions: list[dict[str, Any] | None],
    categories: list[str],
) -> dict[str, Any]:
    if len(rows) != len(predictions):
        raise ValueError("Prediction count does not match evaluation rows")
    expected_detection = [row["_target"]["detected"] for row in rows]
    expected_categories = [row["_target"]["category"] for row in rows]
    valid_predictions = []
    valid_expected_detection = []
    valid_predicted_detection = []
    valid_expected_categories = []
    valid_predicted_categories = []
    predicted_detection_all = []
    predicted_category_all = []
    invalid_count = 0
    for row, prediction in zip(rows, predictions):
        if prediction is None:
            invalid_count += 1
            predicted_detection_all.append("__INVALID__")
            predicted_category_all.append("__INVALID__")
            continue
        valid_predictions.append(prediction)
        valid_expected_detection.append(row["_target"]["detected"])
        valid_predicted_detection.append(prediction["detected"])
        valid_expected_categories.append(row["_target"]["category"])
        valid_predicted_categories.append(prediction["category"])
        predicted_detection_all.append(
            "true" if prediction["detected"] else "false"
        )
        predicted_category_all.append(prediction["category"])

    detection_valid = _binary_scores(
        valid_expected_detection,
        valid_predicted_detection,
    )
    detection_matrix = _confusion_matrix(
        ["true" if value else "false" for value in expected_detection],
        predicted_detection_all,
        ["false", "true", "__INVALID__"],
    )
    category_labels = [*categories, NORMALIZED_BENIGN_CATEGORY, "__INVALID__"]
    category_valid = _category_scores(
        valid_expected_categories,
        valid_predicted_categories,
        category_labels[:-1],
    )
    category_all = _category_scores(
        expected_categories,
        predicted_category_all,
        category_labels,
    )
    category_valid["accuracy_valid_predictions_only"] = (
        category_valid.pop("accuracy")
    )
    category_all["accuracy_all_examples_invalid_counts_wrong"] = (
        category_all.pop("accuracy")
    )
    correct_detection_all = sum(
        prediction is not None
        and prediction["detected"] == row["_target"]["detected"]
        for row, prediction in zip(rows, predictions)
    )
    return {
        "examples": len(rows),
        "valid_output_count": len(valid_predictions),
        "invalid_output_count": invalid_count,
        "invalid_output_rate": invalid_count / len(rows) if rows else None,
        "detection_accuracy_all_examples_invalid_counts_wrong": (
            correct_detection_all / len(rows) if rows else None
        ),
        "detection_valid_only": detection_valid,
        "detection_confusion_matrix_labels_false_true_invalid": {
            "labels": ["false", "true", "__INVALID__"],
            "matrix": detection_matrix,
        },
        "category_valid_only": category_valid,
        "category_all_examples_invalid_counts_wrong": category_all,
    }


def parse_model_output(text: str, categories: set[str]) -> dict[str, Any] | None:
    try:
        value = json.loads(text, object_pairs_hook=_unique_json_object)
    except (TypeError, ValueError):
        return None
    if not isinstance(value, dict) or set(value) != TARGET_FIELDS:
        return None
    if (
        not isinstance(value["detected"], bool)
        or not isinstance(value["category"], str)
        or not isinstance(value["severity"], str)
        or not isinstance(value["explanation"], str)
        or value["severity"] not in VALID_SEVERITIES
    ):
        return None
    if value["category"] not in categories | {NORMALIZED_BENIGN_CATEGORY}:
        return None
    if value["detected"] != (
        value["category"] != NORMALIZED_BENIGN_CATEGORY
    ):
        return None
    if (
        value["category"] == NORMALIZED_BENIGN_CATEGORY
        and value["severity"] != "low"
    ):
        return None
    return value


def _predict(
    model: Any,
    tokenizer: Any,
    rows: list[dict[str, Any]],
    categories: set[str],
    *,
    max_new_tokens: int,
) -> list[dict[str, Any] | None]:
    import torch

    model.eval()
    predictions = []
    for row in rows:
        messages = row["messages"][:-1]
        encoded = tokenizer.apply_chat_template(
            messages,
            tokenize=True,
            add_generation_prompt=True,
            return_tensors="pt",
            return_dict=True,
        )
        encoded = {
            key: value.to(model.device)
            for key, value in encoded.items()
        }
        with torch.inference_mode():
            generated = model.generate(
                **encoded,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                pad_token_id=tokenizer.eos_token_id,
            )
        prompt_length = encoded["input_ids"].shape[1]
        output = tokenizer.decode(
            generated[0][prompt_length:],
            skip_special_tokens=True,
        )
        predictions.append(parse_model_output(output, categories))
    return predictions


def _training_arguments(
    *,
    output_dir: Path,
    seed: int,
    epochs: int,
    learning_rate: float,
    max_length: int,
    gradient_accumulation_steps: int,
    bf16: bool,
) -> Any:
    from transformers import TrainingArguments

    return TrainingArguments(
        output_dir=str(output_dir / "checkpoints"),
        num_train_epochs=epochs,
        per_device_train_batch_size=1,
        per_device_eval_batch_size=1,
        gradient_accumulation_steps=gradient_accumulation_steps,
        learning_rate=learning_rate,
        warmup_ratio=0.05,
        logging_steps=10,
        eval_strategy="epoch",
        save_strategy="epoch",
        save_total_limit=2,
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        greater_is_better=False,
        max_steps=-1,
        fp16=not bf16,
        bf16=bf16,
        gradient_checkpointing=True,
        optim="paged_adamw_8bit",
        report_to="none",
        seed=seed,
        data_seed=seed,
        full_determinism=False,
        remove_unused_columns=False,
    )


def _encode_rows(
    tokenizer: Any,
    rows: list[dict[str, Any]],
    *,
    max_length: int,
) -> list[dict[str, list[int]]]:
    encoded_rows = []
    for row in rows:
        messages = row["messages"]
        full_ids = tokenizer.apply_chat_template(
            messages,
            tokenize=True,
            add_generation_prompt=False,
        )
        prompt_ids = tokenizer.apply_chat_template(
            messages[:-1],
            tokenize=True,
            add_generation_prompt=True,
        )
        if full_ids[:len(prompt_ids)] != prompt_ids:
            raise ValueError(
                f"Prompt is not a token prefix for {row['sample_id']}"
            )
        if len(full_ids) > max_length:
            raise ValueError(
                f"Sample {row['sample_id']} exceeds max_length={max_length}"
            )
        if len(full_ids) <= len(prompt_ids):
            raise ValueError(
                f"No assistant completion tokens for {row['sample_id']}"
            )
        encoded_rows.append({
            "input_ids": full_ids,
            "attention_mask": [1] * len(full_ids),
            "labels": [-100] * len(prompt_ids) + full_ids[len(prompt_ids):],
        })
    return encoded_rows


def _data_collator(tokenizer: Any) -> Any:
    import torch

    class CompletionOnlyCollator:
        def __call__(self, features: list[dict[str, list[int]]]) -> dict[str, Any]:
            max_length = max(len(item["input_ids"]) for item in features)
            pad_token_id = tokenizer.pad_token_id
            if pad_token_id is None:
                raise ValueError("Tokenizer does not define a pad token")
            input_ids = []
            attention_masks = []
            labels = []
            for item in features:
                padding = max_length - len(item["input_ids"])
                input_ids.append(
                    item["input_ids"] + [pad_token_id] * padding
                )
                attention_masks.append(
                    item["attention_mask"] + [0] * padding
                )
                labels.append(item["labels"] + [-100] * padding)
            return {
                "input_ids": torch.tensor(input_ids, dtype=torch.long),
                "attention_mask": torch.tensor(
                    attention_masks,
                    dtype=torch.long,
                ),
                "labels": torch.tensor(labels, dtype=torch.long),
            }

    return CompletionOnlyCollator()


def run_training(
    *,
    splits: dict[str, list[dict[str, Any]]],
    output_dir: Path,
    seed: int,
    epochs: int,
    learning_rate: float,
    max_length: int,
    max_new_tokens: int,
    gradient_accumulation_steps: int,
) -> dict[str, Any]:
    _assert_output_directory_available(output_dir)
    package_versions = _validate_training_package_versions()
    hf_token = _get_hf_token()
    if not hf_token:
        raise RuntimeError(
            "Set HF_TOKEN in the GPU runtime secret store (environment variable "
            "or Google Colab Secret); never put it in code."
        )

    import torch
    import peft
    import transformers
    import accelerate
    bitsandbytes = _import_bitsandbytes()
    from peft import (
        LoraConfig,
        PeftModel,
        TaskType,
        get_peft_model,
        prepare_model_for_kbit_training,
    )
    from transformers import (
        AutoConfig,
        AutoModelForCausalLM,
        AutoTokenizer,
        BitsAndBytesConfig,
        Trainer,
        set_seed,
    )

    if not torch.cuda.is_available():
        raise RuntimeError(
            "A CUDA GPU is required for this Llama 3.2 3B QLoRA experiment."
        )
    set_seed(seed)
    bf16 = torch.cuda.is_bf16_supported()
    compute_dtype = torch.bfloat16 if bf16 else torch.float16
    gpu = _validate_cuda_qlora_runtime(
        torch,
        bitsandbytes,
        compute_dtype,
    )
    run_status_path = _create_run_directory(output_dir)
    hf_config = AutoConfig.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        token=hf_token,
    )
    verified_architecture = validate_model_architecture(hf_config)
    tokenizer = AutoTokenizer.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        token=hf_token,
        use_fast=True,
    )
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    encoded = {
        role: _encode_rows(tokenizer, splits[role], max_length=max_length)
        for role in ("train", "validation")
    }
    categories = {
        row["_target"]["category"]
        for row in splits["train"]
        if row["_target"]["detected"]
    }
    if not categories:
        raise ValueError("Training split has no attack categories")

    quantization_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=compute_dtype,
    )
    base_model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        token=hf_token,
        quantization_config=quantization_config,
        device_map="auto",
        torch_dtype=compute_dtype,
    )
    base_model.config.use_cache = False
    base_model = prepare_model_for_kbit_training(
        base_model,
        use_gradient_checkpointing=True,
    )
    adapter_config = LoraConfig(
        r=16,
        lora_alpha=32,
        lora_dropout=0.05,
        bias="none",
        task_type=TaskType.CAUSAL_LM,
        target_modules=[
            "q_proj",
            "k_proj",
            "v_proj",
            "o_proj",
            "gate_proj",
            "up_proj",
            "down_proj",
        ],
    )
    model = get_peft_model(base_model, adapter_config)
    config = {
        "schema_version": 1,
        "experiment_id": DATASET_ID,
        "provenance": DATASET_SOURCE,
        "real_lab_performance_claim": False,
        "model_id": MODEL_ID,
        "model_revision": MODEL_REVISION,
        "model_architecture": "LlamaForCausalLM",
        "model_type": "llama",
        "verified_model_config": verified_architecture,
        "quantization": {
            "method": "QLoRA",
            "load_in_4bit": True,
            "type": "nf4",
            "double_quant": True,
            "compute_dtype": str(compute_dtype),
        },
        "adapter": {
            "type": "PEFT LoRA",
            "rank": 16,
            "alpha": 32,
            "dropout": 0.05,
            "bias": "none",
            "target_modules": adapter_config.target_modules,
        },
        "training": {
            "seed": seed,
            "epochs": epochs,
            "learning_rate": learning_rate,
            "warmup_ratio": 0.05,
            "per_device_train_batch_size": 1,
            "gradient_accumulation_steps": gradient_accumulation_steps,
            "global_effective_batch_size": (
                gradient_accumulation_steps * gpu["device_count"]
            ),
            "max_length": max_length,
            "max_new_tokens": max_new_tokens,
            "optimizer": "paged_adamw_8bit",
            "eval_strategy": "epoch",
            "save_strategy": "epoch",
            "save_total_limit": 2,
            "gradient_checkpointing": True,
            "logging_steps": 10,
            "completion_only_loss": True,
            "checkpoint_selection": "lowest validation loss",
            "test_accessed_during_training_or_selection": False,
            "test_evaluation_occurs_after_training_only": True,
            "full_determinism": False,
            "nondeterminism_note": (
                "The seed fixes Python/NumPy/PyTorch random seeds, but CUDA "
                "kernels and library/runtime differences can still change "
                "results between runs."
            ),
        },
        "runtime": {
            "python": sys.version.split()[0],
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "peft": peft.__version__,
            "accelerate": accelerate.__version__,
            "bitsandbytes": bitsandbytes.__version__,
            "package_versions": package_versions,
            "cuda_runtime": torch.version.cuda,
            "gpu": gpu,
        },
        "dataset_hashes": {
            role: splits["_dataset_validation"]["dataset"]["splits"][role][
                "sha256"
            ]
            for role in ("train", "validation", "test")
        },
        "dataset_source_sha256": (
            splits["_dataset_validation"]["dataset"]["source_sha256"]
        ),
        "application_ollama_reference": OLLAMA_BASELINE_METADATA,
        "ollama_import_verified": False,
    }
    (output_dir / "training_config.json").write_text(
        json.dumps(config, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (output_dir / "dataset_validation.json").write_text(
        json.dumps(
            splits["_dataset_validation"],
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    arguments = _training_arguments(
        output_dir=output_dir,
        seed=seed,
        epochs=epochs,
        learning_rate=learning_rate,
        max_length=max_length,
        gradient_accumulation_steps=gradient_accumulation_steps,
        bf16=bf16,
    )
    trainer = Trainer(
        model=model,
        args=arguments,
        train_dataset=encoded["train"],
        eval_dataset=encoded["validation"],
        data_collator=_data_collator(tokenizer),
    )
    trainer.train()
    validation_metrics = trainer.evaluate()
    trainer.model.config.use_cache = True
    adapter_dir = output_dir / "adapter"
    trainer.model.save_pretrained(adapter_dir, safe_serialization=True)
    tokenizer.save_pretrained(adapter_dir)

    # The test rows are first passed to inference only after checkpoint
    # selection and adapter saving are complete.
    del trainer, model, base_model
    gc.collect()
    torch.cuda.empty_cache()
    base_model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        revision=MODEL_REVISION,
        token=hf_token,
        quantization_config=quantization_config,
        device_map="auto",
        torch_dtype=compute_dtype,
    )
    base_predictions = _predict(
        base_model,
        tokenizer,
        splits["test"],
        categories,
        max_new_tokens=max_new_tokens,
    )
    base_metrics = score_predictions(
        splits["test"],
        base_predictions,
        sorted(categories),
    )
    tuned_model = PeftModel.from_pretrained(
        base_model,
        adapter_dir,
        is_trainable=False,
    )
    tuned_predictions = _predict(
        tuned_model,
        tokenizer,
        splits["test"],
        categories,
        max_new_tokens=max_new_tokens,
    )
    tuned_metrics = score_predictions(
        splits["test"],
        tuned_predictions,
        sorted(categories),
    )
    prediction_path = output_dir / "test_predictions.jsonl"
    with prediction_path.open("x", encoding="utf-8") as handle:
        for row, base_prediction, tuned_prediction in zip(
            splits["test"],
            base_predictions,
            tuned_predictions,
        ):
            handle.write(
                json.dumps(
                    {
                        "sample_id": row["sample_id"],
                        "source_group_id": row["_source_group_id"],
                        "expected": row["_target"],
                        "base_prediction": base_prediction,
                        "fine_tuned_prediction": tuned_prediction,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
                + "\n"
            )
    evaluation = {
        "schema_version": 1,
        "experiment_id": DATASET_ID,
        "provenance": DATASET_SOURCE,
        "warning": (
            "Synthetic pipeline experiment only; these results do not "
            "demonstrate real-lab or real-world detection performance."
        ),
        "model_id": MODEL_ID,
        "model_revision": MODEL_REVISION,
        "test_split_sha256": (
            splits["_dataset_validation"]["dataset"]["splits"]["test"]["sha256"]
        ),
        "test_examples": len(splits["test"]),
        "independent_test_source_groups": EXPECTED_GROUPS["test"],
        "validation_metrics": validation_metrics,
        "evaluation": {
            "base_model": base_metrics,
            "fine_tuned_adapter": tuned_metrics,
        },
        "status": "completed",
        "ollama_base_model": {
            **OLLAMA_BASELINE_METADATA,
            "evaluation_status": "not_run_in_gpu_training_runtime",
            "note": (
                "Run the separate local Ollama evaluator on the exact same "
                "test split to include the app's quantized model baseline."
            ),
        },
        "ollama_adapter_import": {
            "status": "not_tested",
            "note": (
                "The saved artifact is a Hugging Face PEFT adapter. It has "
                "not been converted to or imported into Ollama."
            ),
        },
    }
    (output_dir / "evaluation.json").write_text(
        json.dumps(evaluation, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _mark_run_completed(run_status_path)
    return evaluation


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Validate the synthetic-600 package or run an isolated "
            "Llama 3.2 3B QLoRA experiment on a CUDA GPU."
        )
    )
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--validation-report", type=Path)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--seed", type=int, default=20261212)
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--learning-rate", type=float, default=1e-4)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--max-new-tokens", type=int, default=128)
    parser.add_argument("--gradient-accumulation-steps", type=int, default=8)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.seed < 0:
        raise ValueError("seed must be non-negative")
    if args.epochs < 1 or args.learning_rate <= 0:
        raise ValueError("epochs and learning rate must be positive")
    if (
        args.max_length < 1
        or args.max_new_tokens < 1
        or args.gradient_accumulation_steps < 1
    ):
        raise ValueError("sequence and accumulation settings must be positive")

    report, splits = validate_dataset(
        data_dir=args.data_dir,
        manifest_path=args.manifest,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.validation_report:
        report_path = args.validation_report.resolve()
        if report_path.exists():
            raise FileExistsError(
                f"Refusing to overwrite validation report: {report_path}"
            )
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    if args.validate_only:
        return
    splits["_dataset_validation"] = report
    result = run_training(
        splits=splits,
        output_dir=args.output_dir.resolve(),
        seed=args.seed,
        epochs=args.epochs,
        learning_rate=args.learning_rate,
        max_length=args.max_length,
        max_new_tokens=args.max_new_tokens,
        gradient_accumulation_steps=args.gradient_accumulation_steps,
    )
    print(json.dumps({
        "output_dir": str(args.output_dir.resolve()),
        "evaluation": result["evaluation"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
