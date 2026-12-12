#!/usr/bin/env python3
"""Fail when a saved metrics report references unmanifested dataset files."""

import argparse
import sys
from pathlib import Path

if __package__:
    from .dataset_provenance import (
        DEFAULT_MANIFEST_PATH,
        check_metric_reports,
    )
else:
    from dataset_provenance import DEFAULT_MANIFEST_PATH, check_metric_reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Check that saved training/evaluation reports refer only to "
            "files registered in training/dataset_manifest.json."
        )
    )
    parser.add_argument("--reports-dir", type=Path, required=True)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
    )
    args = parser.parse_args(argv)
    try:
        reports = check_metric_reports(
            args.reports_dir,
            manifest_path=args.manifest,
        )
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(f"Verified dataset references in {len(reports)} metric reports.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
