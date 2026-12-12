#!/usr/bin/env python3
"""Register an existing JSONL dataset file without copying its contents."""

import argparse
import re
import sys
from pathlib import Path

if __package__:
    from .dataset_provenance import (
        DEFAULT_MANIFEST_PATH,
        append_manifest_records,
        manifest_record_for_file,
    )
else:
    from dataset_provenance import (
        DEFAULT_MANIFEST_PATH,
        append_manifest_records,
        manifest_record_for_file,
    )


COMMIT_PATTERN = re.compile(r"[0-9a-f]{40}\Z")
DATASET_ROLES = {"source", "train", "validation", "test", "input"}
DATASET_SOURCES = {"REAL lab", "SYNTHETIC"}
IDENTIFIER_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,80}\Z")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Add a JSONL file's provenance, row count, and SHA-256 to the "
            "dataset manifest; never copies or modifies the data file."
        )
    )
    parser.add_argument("--file", type=Path, required=True)
    parser.add_argument("--dataset-id", required=True)
    parser.add_argument("--role", choices=sorted(DATASET_ROLES), required=True)
    parser.add_argument(
        "--source",
        choices=sorted(DATASET_SOURCES),
        required=True,
    )
    parser.add_argument("--creation-script", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
    )
    args = parser.parse_args(argv)
    if not COMMIT_PATTERN.fullmatch(args.commit):
        parser.error("--commit must be a full 40-character lowercase SHA")
    if not IDENTIFIER_PATTERN.fullmatch(args.dataset_id):
        parser.error("--dataset-id must contain only letters, digits, dot, _ or -")
    script_path = Path(args.creation_script)
    if (
        not args.creation_script.strip()
        or script_path.is_absolute()
        or ".." in script_path.parts
    ):
        parser.error(
            "--creation-script must be a safe repository-relative path or name"
        )

    try:
        record = manifest_record_for_file(
            args.file,
            dataset_id=args.dataset_id,
            role=args.role,
            source=args.source,
            creation_script=script_path.as_posix(),
            commit=args.commit,
        )
        append_manifest_records(
            [record],
            manifest_path=args.manifest,
        )
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(
        f"Registered {record['path']}: source={record['source']} "
        f"rows={record['row_count']} sha256={record['sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
