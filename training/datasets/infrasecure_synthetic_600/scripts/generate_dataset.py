#!/usr/bin/env python3
"""
Generate the InfraSecure synthetic trainer dataset and deterministic grouped splits.

Input:
  source/cybersecurity_event_dataset_200.jsonl

Output:
  splits/train.jsonl       480 rows
  splits/validation.jsonl   60 rows
  splits/test.jsonl         60 rows

This is deterministic template augmentation, NOT newly observed lab telemetry.
All three variants of each source record are kept in the same split to prevent
source-record leakage across train/validation/test.
"""
from pathlib import Path
import argparse
import json
import random
from collections import defaultdict

SYSTEM_MESSAGE = (
    "You are a cybersecurity event classification assistant. "
    "Classify only the activity described in the event. Return exactly one "
    "JSON object with keys detected (boolean), category (string), severity "
    "(low, medium, or high), and explanation (string). Do not invent evidence."
)
USER_TEMPLATES = (
    "Classify this security event:\n{event}",
    "Analyze the following recorded activity and classify it:\n{event}",
    "Review this telemetry observation and determine its classification:\n{event}",
)

def load_source(path):
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            item = json.loads(line)
            required = {"id", "event", "label", "technique", "severity", "reason"}
            missing = required - item.keys()
            if missing:
                raise ValueError(f"Line {line_number}: missing {sorted(missing)}")
            rows.append(item)
    ids = [row["id"] for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("Source IDs are not unique")
    return rows

def convert_record(source_row, variant):
    detected = source_row["label"].strip().lower() == "attack"
    category = source_row["technique"] if detected else "benign"
    target = {
        "detected": detected,
        "category": category,
        "severity": source_row["severity"].lower(),
        "explanation": source_row["reason"].strip(),
    }
    return {
        "sample_id": f'{source_row["id"]}_V{variant + 1}',
        "messages": [
            {"role": "system", "content": SYSTEM_MESSAGE},
            {"role": "user", "content": USER_TEMPLATES[variant].format(event=source_row["event"].strip())},
            {"role": "assistant", "content": json.dumps(target, ensure_ascii=False, separators=(",", ":"))},
        ],
    }

def split_source_groups(source_rows, seed):
    # Group/stratify by the source target category. Every source record and all
    # its augmented variants are assigned together to exactly one split.
    groups = defaultdict(list)
    for row in source_rows:
        detected = row["label"].strip().lower() == "attack"
        category = row["technique"] if detected else "benign"
        groups[(detected, category)].append(row)

    rng = random.Random(seed)
    assignments = {"train": [], "validation": [], "test": []}
    for stratum in sorted(groups, key=lambda item: (str(item[0]), item[1])):
        members = list(groups[stratum])
        rng.shuffle(members)
        n = len(members)
        if n == 50:       # benign stratum: 40 / 5 / 5 source groups
            n_train, n_val = 40, 5
        elif n == 10:     # each attack category: 8 / 1 / 1 source groups
            n_train, n_val = 8, 1
        else:
            raise ValueError(f"Unexpected stratum size {n} for {stratum}")
        assignments["train"].extend(members[:n_train])
        assignments["validation"].extend(members[n_train:n_train+n_val])
        assignments["test"].extend(members[n_train+n_val:])

    for split_name, members in assignments.items():
        rng.shuffle(members)
        assignments[split_name] = [
            convert_record(row, variant)
            for row in members
            for variant in range(3)
        ]
        rng.shuffle(assignments[split_name])
    return assignments

def write_jsonl(path, records):
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", default="source/cybersecurity_event_dataset_200.jsonl")
    parser.add_argument("--output-dir", default="splits")
    parser.add_argument("--seed", type=int, default=20261210)
    args = parser.parse_args()

    source_rows = load_source(Path(args.source))
    if len(source_rows) != 200:
        raise ValueError(f"Expected 200 source rows, found {len(source_rows)}")
    splits = split_source_groups(source_rows, args.seed)
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, records in splits.items():
        write_jsonl(out / f"{name}.jsonl", records)

    all_ids = []
    for records in splits.values():
        all_ids.extend(record["sample_id"] for record in records)
    if len(all_ids) != len(set(all_ids)):
        raise RuntimeError("Duplicate sample_id across splits")
    if {name: len(rows) for name, rows in splits.items()} != {
        "train": 480, "validation": 60, "test": 60
    }:
        raise RuntimeError("Unexpected split row counts")
    print("Generated:", {name: len(rows) for name, rows in splits.items()})
    print("Total:", len(all_ids), "| unique sample IDs:", len(set(all_ids)))
    print("Seed:", args.seed, "| grouped stratification: detected + category")

if __name__ == "__main__":
    main()
