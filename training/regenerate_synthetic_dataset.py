#!/usr/bin/env python3
"""Recreate synthetic splits into a new directory and register their hashes."""

import argparse
import subprocess
import sys
from pathlib import Path

if __package__:
    from .dataset_provenance import (
        append_manifest_records,
        dataset_references,
        manifest_record_for_file,
    )
else:
    from dataset_provenance import (
        append_manifest_records,
        dataset_references,
        manifest_record_for_file,
    )


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = (
    ROOT / "training" / "datasets" / "infrasecure_synthetic_600"
)
DEFAULT_SOURCE = (
    PACKAGE_ROOT / "source" / "cybersecurity_event_dataset_200.jsonl"
)
GENERATOR = PACKAGE_ROOT / "scripts" / "generate_dataset.py"
PACKAGE_COMMIT = "0c09b3cf41d16da7100cdd5ebc6327905b409599"
DATASET_ID = "infrasecure_synthetic_600"


def regenerate_splits(
    source: Path,
    output_dir: Path,
    *,
    seed: int,
) -> dict[str, dict[str, object]]:
    source = source.resolve()
    output_dir = output_dir.resolve()
    try:
        output_dir.relative_to(ROOT.resolve())
    except ValueError as error:
        raise ValueError(
            "Output directory must remain inside the repository"
        ) from error
    if output_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite dataset output directory: {output_dir}"
        )
    if not GENERATOR.is_file():
        raise FileNotFoundError("Packaged dataset generation script is missing")

    source_reference = dataset_references({"source": source})["source"]
    if source_reference["source"] != "SYNTHETIC":
        raise ValueError("This generator accepts only a manifested synthetic source")

    subprocess.run(
        [
            sys.executable,
            str(GENERATOR),
            "--source",
            str(source),
            "--output-dir",
            str(output_dir),
            "--seed",
            str(seed),
        ],
        check=True,
        cwd=ROOT,
    )

    creation_script = GENERATOR.relative_to(ROOT).as_posix()
    dataset_id = f"{DATASET_ID}_seed_{seed}"
    records = [
        manifest_record_for_file(
            output_dir / f"{role}.jsonl",
            dataset_id=dataset_id,
            role=role,
            source="SYNTHETIC",
            creation_script=creation_script,
            commit=PACKAGE_COMMIT,
        )
        for role in ("train", "validation", "test")
    ]
    append_manifest_records(records)
    return {
        record["role"]: record
        for record in records
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Recreate the deterministic synthetic train/validation/test "
            "splits without overwriting existing files."
        )
    )
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261210)
    args = parser.parse_args(argv)
    if args.seed < 0:
        parser.error("--seed must be non-negative")

    try:
        references = regenerate_splits(
            args.source,
            args.output_dir,
            seed=args.seed,
        )
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 1

    print("Registered regenerated dataset files:")
    for role, record in references.items():
        print(
            f"{role}: {record['path']} "
            f"rows={record['row_count']} sha256={record['sha256']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
