from argparse import Namespace
import importlib.util
import json

import pytest

import training.dataset_provenance as provenance
from training.train_cpu_lora import (
    DATASET_TARGET_NORMALIZATION,
    DEFAULT_DATA_DIR,
    load_splits,
)
from training.dataset_provenance import (
    REPOSITORY_ROOT,
    append_manifest_records,
    check_metric_reports,
    dataset_references,
    jsonl_row_count,
    load_manifest,
    sha256_file,
    validate_metric_report,
)


DATASET_ROOT = (
    REPOSITORY_ROOT
    / "training"
    / "datasets"
    / "infrasecure_synthetic_600"
)
MANIFEST_PATH = REPOSITORY_ROOT / "training" / "dataset_manifest.json"
GENERATOR_PATH = DATASET_ROOT / "scripts" / "generate_dataset.py"


def test_manifest_hashes_and_row_counts_match_all_dataset_files():
    manifest = load_manifest(MANIFEST_PATH)

    assert len(manifest["files"]) == 4
    assert {record["source"] for record in manifest["files"]} == {
        "SYNTHETIC",
    }
    for record in manifest["files"]:
        path = REPOSITORY_ROOT / record["path"]
        assert sha256_file(path) == record["sha256"]
        assert jsonl_row_count(path) == record["row_count"]


def test_training_loader_loads_the_manifested_splits():
    manifest = load_manifest(MANIFEST_PATH)
    assert DEFAULT_DATA_DIR == DATASET_ROOT / "splits"
    assert (
        manifest["package"]["training_label_normalization"]["mapping"]
        == DATASET_TARGET_NORMALIZATION
    )
    split_paths = {
        name: DEFAULT_DATA_DIR / f"{name}.jsonl"
        for name in ("train", "validation", "test")
    }
    original_hashes = {
        name: sha256_file(path) for name, path in split_paths.items()
    }
    splits = load_splits(
        Namespace(
            train=split_paths["train"],
            validation=split_paths["validation"],
            test=split_paths["test"],
        )
    )

    assert {name: len(rows) for name, rows in splits.items()} == {
        "train": 480,
        "validation": 60,
        "test": 60,
    }
    for rows in splits.values():
        for row in rows:
            target = json.loads(row["messages"][-1]["content"])
            assert target["category"] != "benign"
            assert target["detected"] == (target["category"] != "None")
    assert {
        name: sha256_file(path) for name, path in split_paths.items()
    } == original_hashes


def test_manifest_rejects_unsafe_creation_script_path(tmp_path):
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest["files"][1]["creation_script"] = "../generate_dataset.py"
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid creation script"):
        load_manifest(manifest_path)


def test_manifest_rejects_malformed_creation_commit(tmp_path):
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest["files"][1]["commit"] = "not-a-commit"
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid creation commit"):
        load_manifest(manifest_path)


def test_manifest_rejects_non_string_provenance_and_duplicate_roles(tmp_path):
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    malformed = json.loads(json.dumps(manifest))
    malformed["files"][0]["source"] = []
    malformed_path = tmp_path / "malformed.json"
    malformed_path.write_text(json.dumps(malformed), encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid dataset provenance"):
        load_manifest(malformed_path)

    duplicate = json.loads(json.dumps(manifest))
    duplicate["files"].append({
        **duplicate["files"][0],
        "path": "training/datasets/duplicate.jsonl",
    })
    duplicate_path = tmp_path / "duplicate.json"
    duplicate_path.write_text(json.dumps(duplicate), encoding="utf-8")

    with pytest.raises(ValueError, match="Duplicate dataset role"):
        load_manifest(duplicate_path)


def test_metric_report_rejects_a_dataset_file_missing_from_manifest():
    report = {
        "dataset_files": {
            "test": {
                "path": "training/data/unregistered/test.jsonl",
                "role": "test",
                "source": "SYNTHETIC",
                "row_count": 1,
                "sha256": "a" * 64,
                "creation_script": "prepare.py",
                "commit": "b" * 40,
            },
        },
        "dataset_sha256": {"test": "a" * 64},
    }

    with pytest.raises(ValueError, match="missing from the dataset manifest"):
        validate_metric_report(report, manifest_path=MANIFEST_PATH)


def test_metric_input_must_be_registered_before_evaluation():
    unregistered = (
        REPOSITORY_ROOT / "training" / "data" / "unregistered.jsonl"
    )

    with pytest.raises(ValueError, match="not in the dataset manifest"):
        dataset_references(
            {"test": unregistered},
            manifest_path=MANIFEST_PATH,
        )


def test_manifest_append_refuses_to_replace_an_existing_file_record(
    tmp_path,
):
    manifest_path = tmp_path / "manifest.json"
    original = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest_path.write_text(json.dumps(original), encoding="utf-8")
    existing = original["files"][0]
    changed = {**existing, "row_count": existing["row_count"] + 1}
    before = manifest_path.read_text(encoding="utf-8")

    with pytest.raises(ValueError, match="Refusing to replace"):
        append_manifest_records(
            [changed],
            manifest_path=manifest_path,
        )

    assert manifest_path.read_text(encoding="utf-8") == before


def test_metric_report_rejects_missing_manifest_references(tmp_path):
    report_path = tmp_path / "evaluation.json"
    report_path.write_text(
        json.dumps({"evaluation": {"accuracy": 0.9}}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="must reference dataset files"):
        check_metric_reports(tmp_path, manifest_path=MANIFEST_PATH)


def test_current_split_metric_references_are_manifested():
    split_files = {
        role: DATASET_ROOT / "splits" / f"{role}.jsonl"
        for role in ("train", "validation", "test")
    }
    references = dataset_references(
        split_files,
        manifest_path=MANIFEST_PATH,
    )
    report = {
        "dataset_files": references,
        "dataset_sha256": {
            role: reference["sha256"]
            for role, reference in references.items()
        },
    }

    validate_metric_report(report, manifest_path=MANIFEST_PATH)
    assert all(
        reference["dataset_id"]
        for reference in references.values()
    )


def test_metric_report_validation_rechecks_manifested_file_hashes(
    tmp_path,
    monkeypatch,
):
    repository_root = tmp_path / "repository"
    repository_root.mkdir()
    dataset_path = repository_root / "events.jsonl"
    dataset_path.write_text('{"event":"one"}\n', encoding="utf-8")
    manifest_path = tmp_path / "manifest.json"
    record = provenance.manifest_record_for_file(
        dataset_path,
        dataset_id="lab-events",
        role="test",
        source="SYNTHETIC",
        creation_script="export.py",
        commit="a" * 40,
        repository_root=repository_root,
    )
    manifest_path.write_text(
        json.dumps({"schema_version": 1, "files": [record]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(provenance, "REPOSITORY_ROOT", repository_root)
    references = provenance.dataset_references(
        {"test": dataset_path},
        manifest_path=manifest_path,
        repository_root=repository_root,
    )
    report = {
        "dataset_files": references,
        "dataset_sha256": {
            "test": references["test"]["sha256"],
        },
    }

    provenance.validate_metric_report(report, manifest_path=manifest_path)
    dataset_path.write_text('{"event":"changed"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 is invalid"):
        provenance.validate_metric_report(report, manifest_path=manifest_path)


def test_packaged_generator_recreates_the_manifested_splits(tmp_path):
    spec = importlib.util.spec_from_file_location(
        "packaged_dataset_generator",
        GENERATOR_PATH,
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    source = DATASET_ROOT / "source" / "cybersecurity_event_dataset_200.jsonl"

    source_rows = generator.load_source(source)
    splits = generator.split_source_groups(source_rows, seed=20261210)
    manifest = load_manifest(MANIFEST_PATH)
    expected_hashes = {
        record["role"]: record["sha256"]
        for record in manifest["files"]
        if record["role"] in {"train", "validation", "test"}
    }
    assert {name: len(rows) for name, rows in splits.items()} == {
        "train": 480,
        "validation": 60,
        "test": 60,
    }

    for role, rows in splits.items():
        path = tmp_path / f"{role}.jsonl"
        generator.write_jsonl(path, rows)
        assert sha256_file(path) == expected_hashes[role]
