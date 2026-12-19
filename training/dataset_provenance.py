"""Dataset manifest validation shared by offline training and evaluation."""

import hashlib
import json
import re
from pathlib import Path
from typing import Any


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST_PATH = (
    Path(__file__).resolve().parent / "dataset_manifest.json"
)
VALID_SOURCES = {"REAL lab", "SYNTHETIC"}
VALID_ROLES = {"source", "train", "validation", "test", "input"}
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
COMMIT_PATTERN = re.compile(r"[0-9a-f]{40}\Z")
DATASET_ID_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,80}\Z")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def jsonl_row_count(path: Path) -> int:
    row_count = 0
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSONL row in {path.name} at line {line_number}"
                ) from error
            if not isinstance(row, dict):
                raise ValueError(
                    f"JSONL row must be an object in {path.name} "
                    f"at line {line_number}"
                )
            row_count += 1
    if row_count == 0:
        raise ValueError(f"Dataset file is empty: {path.name}")
    return row_count


def _relative_path(path: str) -> str:
    if not isinstance(path, str) or not path:
        raise ValueError("Manifest file path is required")
    candidate = Path(path)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError(f"Manifest path must be repository-relative: {path}")
    return candidate.as_posix()


def _validate_manifest_record(record, seen_paths, seen_dataset_roles):
    if not isinstance(record, dict):
        raise ValueError("Dataset manifest file records must be objects")
    for field in (
        "dataset_id",
        "path",
        "role",
        "source",
        "row_count",
        "sha256",
        "creation_script",
        "commit",
    ):
        if field not in record:
            raise ValueError(f"Dataset manifest record missing {field}")

    dataset_id = record["dataset_id"]
    if (
        not isinstance(dataset_id, str)
        or DATASET_ID_PATTERN.fullmatch(dataset_id) is None
    ):
        raise ValueError("Invalid dataset identifier")
    file_path = _relative_path(record["path"])
    role = record["role"]
    if not isinstance(role, str) or role not in VALID_ROLES:
        raise ValueError(f"Invalid dataset role for {file_path}")
    if not isinstance(record["source"], str) or record["source"] not in VALID_SOURCES:
        raise ValueError(f"Invalid dataset provenance for {file_path}")
    if file_path in seen_paths:
        raise ValueError(f"Duplicate dataset manifest path: {file_path}")
    dataset_role = (dataset_id, role)
    if dataset_role in seen_dataset_roles:
        raise ValueError(
            f"Duplicate dataset role {role} for dataset {dataset_id}"
        )
    if (
        isinstance(record["row_count"], bool)
        or not isinstance(record["row_count"], int)
        or record["row_count"] < 1
    ):
        raise ValueError(f"Invalid dataset row count for {file_path}")
    if (
        not isinstance(record["sha256"], str)
        or not SHA256_PATTERN.fullmatch(record["sha256"])
    ):
        raise ValueError(f"Invalid SHA-256 for {file_path}")
    if record["creation_script"] is not None:
        if (
            not isinstance(record["creation_script"], str)
            or not record["creation_script"].strip()
        ):
            raise ValueError(f"Invalid creation script for {file_path}")
        script_path = Path(record["creation_script"])
        if script_path.is_absolute() or ".." in script_path.parts:
            raise ValueError(f"Invalid creation script for {file_path}")
    if record["commit"] is not None:
        if (
            not isinstance(record["commit"], str)
            or not COMMIT_PATTERN.fullmatch(record["commit"])
        ):
            raise ValueError(f"Invalid creation commit for {file_path}")

    record["path"] = file_path
    seen_paths.add(file_path)
    seen_dataset_roles.add(dataset_role)
    return record


def load_manifest(path: Path = DEFAULT_MANIFEST_PATH) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Unable to read dataset manifest: {path}") from error

    if (
        not isinstance(manifest, dict)
        or manifest.get("schema_version") != 1
        or not isinstance(manifest.get("files"), list)
    ):
        raise ValueError("Dataset manifest has an unsupported schema")

    seen_paths = set()
    seen_dataset_roles = set()
    for record in manifest["files"]:
        _validate_manifest_record(
            record,
            seen_paths,
            seen_dataset_roles,
        )
    return manifest


def _repository_relative_path(path: Path, repository_root: Path) -> str:
    resolved = path.resolve()
    root = repository_root.resolve()
    try:
        relative = resolved.relative_to(root)
    except ValueError as error:
        raise ValueError(
            "Dataset files must be inside the repository to be referenced "
            "by a metric report"
        ) from error
    return relative.as_posix()


def dataset_references(
    files: dict[str, Path],
    *,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    repository_root: Path = REPOSITORY_ROOT,
) -> dict[str, dict[str, Any]]:
    manifest = load_manifest(manifest_path)
    manifest_by_path = {
        record["path"]: record for record in manifest["files"]
    }
    references = {}
    sources = set()

    for role, file_path in files.items():
        relative_path = _repository_relative_path(
            file_path,
            repository_root,
        )
        record = manifest_by_path.get(relative_path)
        if record is None:
            raise ValueError(
                f"Metric input is not in the dataset manifest: {relative_path}"
            )
        if record["role"] != role:
            raise ValueError(
                f"Dataset manifest role mismatch for {relative_path}"
            )
        actual_hash = sha256_file(file_path)
        actual_rows = jsonl_row_count(file_path)
        if actual_hash != record["sha256"]:
            raise ValueError(
                f"Dataset SHA-256 does not match the manifest: {relative_path}"
            )
        if actual_rows != record["row_count"]:
            raise ValueError(
                f"Dataset row count does not match the manifest: "
                f"{relative_path}"
            )
        sources.add(record["source"])
        references[role] = {
            field: record[field]
            for field in (
                "dataset_id",
                "path",
                "role",
                "source",
                "row_count",
                "sha256",
                "creation_script",
                "commit",
            )
        }

    if len(sources) > 1:
        raise ValueError("A metric report cannot mix dataset provenance")
    return references


def manifest_record_for_file(
    path: Path,
    *,
    dataset_id: str,
    role: str,
    source: str,
    creation_script: str | None,
    commit: str | None,
    repository_root: Path = REPOSITORY_ROOT,
) -> dict[str, Any]:
    relative_path = _repository_relative_path(path, repository_root)
    record = {
        "dataset_id": dataset_id,
        "path": relative_path,
        "role": role,
        "source": source,
        "row_count": jsonl_row_count(path),
        "sha256": sha256_file(path),
        "creation_script": creation_script,
        "commit": commit,
    }
    _validate_manifest_record(record, set(), set())
    return record


def append_manifest_records(
    records: list[dict[str, Any]],
    *,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
) -> None:
    manifest = load_manifest(manifest_path)
    existing = {record["path"]: record for record in manifest["files"]}
    seen_paths = set(existing)
    seen_dataset_roles = {
        (record["dataset_id"], record["role"])
        for record in manifest["files"]
    }
    additions = []
    for record in records:
        path = _relative_path(record.get("path"))
        prior = existing.get(path)
        if prior is not None:
            if prior != record:
                raise ValueError(
                    f"Refusing to replace existing manifest record: {path}"
                )
            continue
        _validate_manifest_record(
            record,
            seen_paths,
            seen_dataset_roles,
        )
        additions.append(record)
        existing[path] = record

    if not additions:
        return
    manifest["files"].extend(additions)
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def validate_metric_report(
    report: dict[str, Any],
    *,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
) -> None:
    references = report.get("dataset_files")
    if not isinstance(references, dict) or not references:
        raise ValueError(
            "Metric report must reference dataset files from the manifest"
        )
    manifest_by_path = {
        record["path"]: record
        for record in load_manifest(manifest_path)["files"]
    }

    for role, reference in references.items():
        if not isinstance(reference, dict):
            raise ValueError(f"Invalid metric dataset reference: {role}")
        file_path = _relative_path(reference.get("path"))
        record = manifest_by_path.get(file_path)
        if record is None:
            raise ValueError(
                f"Metric report references a file missing from the "
                f"dataset manifest: {file_path}"
            )
        if role != record["role"]:
            raise ValueError(
                f"Metric report dataset role is not manifested: {file_path}"
            )
        for field in (
            "dataset_id",
            "source",
            "row_count",
            "sha256",
            "creation_script",
            "commit",
        ):
            if reference.get(field) != record[field]:
                raise ValueError(
                    f"Metric report {field} does not match the manifest: "
                    f"{file_path}"
                )
        dataset_path = (REPOSITORY_ROOT / file_path).resolve()
        try:
            dataset_path.relative_to(REPOSITORY_ROOT.resolve())
        except ValueError as error:
            raise ValueError(
                f"Metric dataset path is outside the repository: {file_path}"
            ) from error
        if not dataset_path.is_file():
            raise ValueError(f"Manifested dataset file is missing: {file_path}")
        if sha256_file(dataset_path) != record["sha256"]:
            raise ValueError(
                f"Manifested dataset SHA-256 is invalid: {file_path}"
            )
        if jsonl_row_count(dataset_path) != record["row_count"]:
            raise ValueError(
                f"Manifested dataset row count is invalid: {file_path}"
            )

    hashes = report.get("dataset_sha256")
    if isinstance(hashes, dict):
        if set(hashes) != set(references):
            raise ValueError(
                "Metric SHA-256 fields do not match manifested dataset files"
            )
        for role, reference in references.items():
            if hashes[role] != reference["sha256"]:
                raise ValueError(
                    f"Metric SHA-256 does not match manifested {role} file"
                )

    input_hash = report.get("input_sha256")
    if input_hash is not None:
        reference = references.get("input")
        if reference is None or input_hash != reference["sha256"]:
            raise ValueError(
                "Metric input SHA-256 does not match a manifested file"
            )


def metric_report_paths(reports_directory: Path) -> list[Path]:
    report_names = {
        "evaluation.json",
        "grouped_cv_report.json",
        "confusion_matrices.json",
    }
    return sorted(
        path
        for path in reports_directory.rglob("*.json")
        if path.name in report_names
    )


def check_metric_reports(
    reports_directory: Path,
    *,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
) -> list[Path]:
    reports = metric_report_paths(reports_directory)
    if not reports:
        raise ValueError(
            f"No metric reports found under {reports_directory}"
        )
    for report_path in reports:
        try:
            with report_path.open(encoding="utf-8") as handle:
                report = json.load(handle)
        except (OSError, json.JSONDecodeError) as error:
            raise ValueError(
                f"Unable to read metric report: {report_path.name}"
            ) from error
        if not isinstance(report, dict):
            raise ValueError(
                f"Metric report must be a JSON object: {report_path.name}"
            )
        validate_metric_report(report, manifest_path=manifest_path)
    return reports
