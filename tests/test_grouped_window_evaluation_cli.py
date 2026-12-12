import csv
import importlib.util
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


SCRIPT_PATH = (
    Path(__file__).resolve().parents[1]
    / "backend"
    / "scripts"
    / "evaluate_grouped_windows.py"
)
SPEC = importlib.util.spec_from_file_location(
    "evaluate_grouped_windows_cli",
    SCRIPT_PATH,
)
EVALUATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVALUATOR)


TECHNIQUE_ID = "T1059.004"
HOST = "fyp-linux-target"
SOURCE = "systemd:journal:auditd"


def export_rows(attack_groups=5, benign_groups=5):
    rows = []
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ordinal = 0
    for label, count in (("attack", attack_groups), ("benign", benign_groups)):
        for index in range(count):
            run_id = (100 if label == "attack" else 200) + index
            window_start = start + timedelta(minutes=ordinal * 3)
            ordinal += 1
            rows.append({
                "window_id": f"window-{run_id}",
                "group_id": run_id,
                "run_id": run_id,
                "host": HOST,
                "event_host": HOST,
                "source": SOURCE,
                "journal_unit": "auditd",
                "journal_facility": "22",
                "event_id": f"cursor-{run_id}",
                "raw_event_text": f"record for run {run_id}",
                "label": label,
                "provenance": (
                    "attack_run" if label == "attack"
                    else "benign_workload_run"
                ),
                "scenario_markers": (
                    [TECHNIQUE_ID.casefold()] if label == "attack" else []
                ),
                "host_catalog": [HOST],
                "scenario_marker_catalog": [],
                "window_started_at": window_start.isoformat(),
                "window_completed_at": (
                    window_start + timedelta(minutes=1)
                ).isoformat(),
                "leakage_flags": [],
            })
    return rows


def write_export(path, rows):
    path.write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )
    return path


def saved_rule():
    return {
        "rule_id": 41,
        "rule_name": "AI candidate",
        "rule_text": f'search index=fyp_security source="{SOURCE}" host="{HOST}" "Invalid user"',
        "phrase": "Invalid user",
        "index_name": "fyp_security",
        "source_run_id": 100,
        "host": HOST,
        "source": SOURCE,
    }


def baseline_catalogs():
    return {
        "splunk_style_rule": {
            TECHNIQUE_ID: {
                "rule_name": "Splunk style",
                "search_expression": '("a0=logger")',
                "authoring_time_seconds": None,
            },
        },
        "manual_rule": {
            TECHNIQUE_ID: {
                "rule_name": "Manual",
                "search_expression": '("type=EXECVE" "a0=logger")',
                "authoring_time_seconds": None,
            },
        },
    }


def build_valid_plan(tmp_path, rows=None):
    rows = rows or export_rows()
    groups_file = write_export(tmp_path / "grouped-evaluation.jsonl", rows)
    groups = EVALUATOR.load_grouped_windows(groups_file)
    technique_ids, plans, issues = EVALUATOR._prepare_technique_plans(
        groups,
        {TECHNIQUE_ID: saved_rule()},
        baseline_catalogs(),
    )
    assert technique_ids == [TECHNIQUE_ID]
    assert not issues
    return plans


def test_source_run_is_pinned_to_training_and_test_groups_do_not_overlap(
    tmp_path,
):
    plan = build_valid_plan(tmp_path)[TECHNIQUE_ID]

    assert plan["rule"]["source_run_id"] in plan["train_ids"]
    assert plan["rule"]["source_run_id"] not in plan["test_ids"]
    assert plan["train_ids"].isdisjoint(plan["test_ids"])
    assert {plan["groups"][run_id]["label"] for run_id in plan["test_ids"]} == {
        "attack",
        "benign",
    }


def test_too_few_independent_runs_are_reported_before_any_splunk_query(
    tmp_path,
):
    rows = export_rows(attack_groups=4, benign_groups=5)
    groups_file = write_export(tmp_path / "grouped-evaluation-small.jsonl", rows)
    groups = EVALUATOR.load_grouped_windows(groups_file)

    _, plans, issues = EVALUATOR._prepare_technique_plans(
        groups,
        {TECHNIQUE_ID: saved_rule()},
        baseline_catalogs(),
    )

    assert "Requires at least 5" in issues[TECHNIQUE_ID]
    assert plans[TECHNIQUE_ID]["attack_runs"] == 4
    assert plans[TECHNIQUE_ID]["benign_runs"] == 5


def test_mocked_splunk_results_create_per_technique_and_pooled_reports(
    monkeypatch,
    tmp_path,
):
    plans = build_valid_plan(tmp_path)
    calls = []

    def mock_count(query, result_field):
        calls.append((query, result_field))
        if result_field == "event_count":
            return 10
        if '"Invalid user"' in query:
            return 5
        if '"type=EXECVE"' in query:
            return 3
        if '"a0=logger"' in query:
            return 4
        pytest.fail(f"Unexpected detector query: {query}")

    def mock_min_time(query):
        if '"Invalid user"' in query:
            return None
        match = re.search(r"\| where _time >= ([0-9.]+)", query)
        assert match
        return float(match.group(1)) + 5

    monkeypatch.setattr(
        EVALUATOR.EvaluationWorkflowService,
        "_execute_count_query",
        mock_count,
    )
    monkeypatch.setattr(
        EVALUATOR.EvaluationWorkflowService,
        "_execute_min_time_query",
        mock_min_time,
    )

    rows = EVALUATOR.evaluate_plans(
        plans,
        baseline_catalogs(),
        replicates=100,
        seed=17,
    )

    technique_rows = {
        row["detector"]: row
        for row in rows
        if row["scope"] == "technique"
    }
    assert set(technique_rows) == set(EVALUATOR.DETECTORS)
    assert all(row["status"] == "measured" for row in technique_rows.values())
    assert technique_rows["ai_rule"]["TP"] == 5
    assert technique_rows["ai_rule"]["FP"] == 10
    assert technique_rows["splunk_style_rule"]["TP"] == 4
    assert technique_rows["manual_rule"]["TP"] == 3
    assert technique_rows["always_negative_sanity_check"]["TP"] == 0
    assert technique_rows["always_negative_sanity_check"]["FN"] == 10
    assert technique_rows["always_negative_sanity_check"][
        "mean_detection_delay_seconds"
    ] is None
    assert technique_rows["ai_rule"]["recall_ci_lower"] is not None
    assert technique_rows["ai_rule"]["delay_ci_upper"] == ""
    assert "Rule hits had no first-detection timestamp" in (
        technique_rows["ai_rule"]["unmeasured_detection_delay_windows"]
    )
    assert technique_rows["manual_rule"]["delay_ci_upper"] is not None
    assert "100" in technique_rows["ai_rule"]["train_attack_run_ids"]
    assert "100" not in technique_rows["ai_rule"]["test_attack_run_ids"]
    tested_windows = json.loads(technique_rows["ai_rule"]["test_windows_json"])
    assert 100 not in {window["run_id"] for window in tested_windows}
    assert all(
        window["started_at"] and window["completed_at"]
        for window in tested_windows
    )
    pooled_ai = next(
        row for row in rows
        if row["scope"] == "pooled" and row["detector"] == "ai_rule"
    )
    assert pooled_ai["status"] == "measured"
    assert pooled_ai["TP"] == 5
    assert pooled_ai["FP"] == 10
    assert sum(row["scope"] == "pooled" for row in rows) == len(
        EVALUATOR.DETECTORS
    )
    assert calls
    assert all(
        "earliest=" in query and "| where _time >=" in query
        for query, _ in calls
    )


def test_dry_run_writes_validation_only_and_never_queries_splunk(
    app,
    monkeypatch,
    tmp_path,
    capsys,
):
    input_path = write_export(tmp_path / "windows.jsonl", export_rows())
    output_dir = tmp_path / "report"
    monkeypatch.setattr(EVALUATOR, "create_app", lambda: app)
    monkeypatch.setattr(
        EVALUATOR,
        "load_saved_ai_rules",
        lambda _techniques: ({TECHNIQUE_ID: saved_rule()}, {}),
    )
    monkeypatch.setattr(
        EVALUATOR,
        "load_baseline_catalogs",
        baseline_catalogs,
    )
    monkeypatch.setattr(
        EVALUATOR.EvaluationWorkflowService,
        "_execute_count_query",
        lambda *args: pytest.fail("Dry run must not query Splunk"),
    )
    monkeypatch.setattr(
        EVALUATOR.EvaluationWorkflowService,
        "_execute_min_time_query",
        lambda *args: pytest.fail("Dry run must not query Splunk"),
    )

    exit_code = EVALUATOR.main([
        "--input",
        str(input_path),
        "--output-dir",
        str(output_dir),
        "--dry-run",
    ])

    assert exit_code == 0
    assert "no Splunk queries were issued" in capsys.readouterr().out
    report = (output_dir / "evaluation.csv").read_text(encoding="utf-8")
    assert "dry_run_valid" in report
    assert "always_negative_sanity_check" in report
    assert "TP" in report
    assert not any(
        "measured" == row["status"]
        for row in csv.DictReader(report.splitlines())
    )


def test_cli_fails_with_insufficient_run_counts_without_querying_splunk(
    app,
    monkeypatch,
    tmp_path,
    capsys,
):
    input_path = write_export(
        tmp_path / "short-windows.jsonl",
        export_rows(attack_groups=4, benign_groups=5),
    )
    output_dir = tmp_path / "insufficient-report"
    monkeypatch.setattr(EVALUATOR, "create_app", lambda: app)
    monkeypatch.setattr(
        EVALUATOR,
        "load_saved_ai_rules",
        lambda _techniques: ({TECHNIQUE_ID: saved_rule()}, {}),
    )
    monkeypatch.setattr(
        EVALUATOR,
        "load_baseline_catalogs",
        baseline_catalogs,
    )
    monkeypatch.setattr(
        EVALUATOR.EvaluationWorkflowService,
        "_execute_count_query",
        lambda *args: pytest.fail(
            "Insufficient groups must fail before any Splunk query"
        ),
    )
    monkeypatch.setattr(
        EVALUATOR.EvaluationWorkflowService,
        "_execute_min_time_query",
        lambda *args: pytest.fail(
            "Insufficient groups must fail before any Splunk query"
        ),
    )

    exit_code = EVALUATOR.main([
        "--input",
        str(input_path),
        "--output-dir",
        str(output_dir),
    ])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "found 4 attack and 5 benign groups" in captured.out
    with (output_dir / "evaluation.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        rows = list(csv.DictReader(handle))
    ai_row = next(
        row for row in rows
        if row["scope"] == "technique" and row["detector"] == "ai_rule"
    )
    assert ai_row["status"] == "insufficient_runs"
    assert ai_row["attack_runs"] == "4"
    assert ai_row["benign_runs"] == "5"
    assert ai_row["recall"] == ""
