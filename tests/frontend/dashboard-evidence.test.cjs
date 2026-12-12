const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const {
    buildPerTechniqueBaselineComparisons,
    buildTechniqueTacticHeatmap,
    formatEvidenceMetric,
    buildAIEventOutcomes,
    summarizeEvaluationReadiness
} = require("../../frontend/js/evidence_views.js");
const dashboardHtml = readFileSync(
    join(__dirname, "../../frontend/index.html"),
    "utf8"
);
const dashboardController = readFileSync(
    join(__dirname, "../../frontend/js/dashboard.js"),
    "utf8"
);
const dashboardApi = readFileSync(
    join(__dirname, "../../frontend/js/api.js"),
    "utf8"
);

const TACTICS = [["TA0002", "Execution"]];

function run(id, techniqueId) {
    return {
        id,
        technique_id: techniqueId,
        technique_name: techniqueId,
        execution_status: "completed"
    };
}

function window(runId, label, hits, misses) {
    return {
        attack_run_id: runId,
        label,
        event_count: hits + misses,
        hit_count: hits,
        miss_count: misses
    };
}

function evaluation(id, sourceRunId, windows, details = {}) {
    return {
        id,
        attack_run_id: sourceRunId,
        evaluation_status: "completed",
        evaluated_at: "2026-12-10T00:00:00Z",
        evaluation_details: {
            evaluation_method: "splunk_rest_attack_run_window_holdout",
            evaluation_scope: "attack_run_grouped_train_test",
            generalization_claim: false,
            actual_lab_events: true,
            test_only: false,
            windows,
            ...details
        }
    };
}

test("heatmap distinguishes detected, missed, partial, and untested", () => {
    const techniques = [
        { id: "T-D", name: "Detected", tactic_ids: ["TA0002"] },
        { id: "T-M", name: "Missed", tactic_ids: ["TA0002"] },
        { id: "T-P", name: "Partial", tactic_ids: ["TA0002"] },
        { id: "T-F", name: "False positive", tactic_ids: ["TA0002"] },
        { id: "T-U", name: "Untested", tactic_ids: ["TA0002"] }
    ];
    const attackRuns = [
        run(10, "T-D"), run(11, "T-D"), run(12, "BENIGN"),
        run(20, "T-M"), run(21, "T-M"), run(22, "BENIGN"),
        run(30, "T-P"), run(31, "T-P"), run(32, "BENIGN"),
        run(40, "T-F"), run(41, "T-F"), run(42, "BENIGN"),
        run(100, "T-D"), run(200, "T-M"), run(300, "T-P"),
        run(400, "T-F"), run(500, "T-U")
    ];
    const evaluations = [
        evaluation(1, 100, [window(10, "attack", 2, 0), window(12, "benign", 0, 2)]),
        evaluation(2, 200, [window(20, "attack", 0, 2), window(22, "benign", 0, 2)]),
        evaluation(3, 300, [window(30, "attack", 1, 1), window(32, "benign", 0, 2)]),
        evaluation(4, 400, [window(40, "attack", 2, 0), window(42, "benign", 1, 1)])
    ];

    const rows = buildTechniqueTacticHeatmap({
        techniques,
        tactics: TACTICS,
        attackRuns,
        evaluations
    });

    assert.deepEqual(
        rows.map((row) => row.cells.TA0002.status),
        ["detected", "missed", "partial", "partial", "untested"]
    );
    assert.deepEqual(rows[0].cells.TA0002, {
        status: "detected",
        attack_runs: 1,
        benign_runs: 1
    });
    assert.equal(rows[1].cells.TA0002.status, "missed");
    assert.equal(rows[3].cells.TA0002.status, "partial");
});

test("heatmap marks unrelated tactics and unavailable evidence explicitly", () => {
    const technique = { id: "T-D", name: "Detected", tactic_ids: ["TA0002"] };
    const [row] = buildTechniqueTacticHeatmap({
        techniques: [technique],
        tactics: [["TA0002", "Execution"], ["TA0007", "Discovery"]],
        attackRuns: [],
        evaluations: [],
        evidenceUnavailable: true
    });

    assert.equal(row.cells.TA0002.status, "unavailable");
    assert.equal(row.cells.TA0002.attack_runs, null);
    assert.equal(row.cells.TA0007.status, "not_applicable");

    const [testOnlyRow] = buildTechniqueTacticHeatmap({
        techniques: [technique],
        tactics: TACTICS,
        attackRuns: [run(10, "T-D"), run(100, "T-D")],
        evaluations: [
            evaluation(
                2,
                100,
                [window(10, "attack", 2, 0)],
                { actual_lab_events: false }
            )
        ]
    });
    assert.equal(testOnlyRow.cells.TA0002.status, "untested");
});

test("baseline rows use paired stored metrics and exclude sanity checks", () => {
    const aiEvaluation = evaluation(
        7,
        70,
        [window(71, "attack", 2, 1), window(72, "benign", 1, 3)],
        {
            confusion_matrix: {
                true_positive: 2,
                false_positive: 1,
                true_negative: 3,
                false_negative: 1
            },
            metrics: {
                recall: 2 / 3,
                false_positive_rate: 0.25
            },
            time_to_detect: {
                mean_seconds: 5,
                measured_attack_windows: 1
            },
            time_to_detect_measured: true
        }
    );
    const comparison = (id, kind, matrix, delay) => ({
        id,
        evaluation_id: 7,
        comparison_details: {
            baseline_kind: kind,
            technique_id: "T1110",
            confusion_matrix: matrix,
            metrics: {},
            detection_delay: delay
        }
    });
    const rows = buildPerTechniqueBaselineComparisons({
        evaluations: [aiEvaluation],
        comparisons: [
            comparison(1, "splunk_style_rule", {
                true_positive: 2,
                false_positive: 0,
                true_negative: 4,
                false_negative: 1
            }, {
                mean_seconds: 2,
                measured_attack_windows: 1
            }),
            comparison(2, "manual_rule", null, {
                mean_seconds: null,
                measured_attack_windows: 0
            }),
            comparison(3, "sanity_check_only", null, null)
        ],
        attackRuns: [
            run(70, "T1110"),
            run(71, "T1110"),
            run(72, "BENIGN")
        ]
    });

    assert.equal(rows.length, 2);
    assert.equal(rows[0].baseline_kind, "splunk_style_rule");
    assert.equal(rows[0].ai_recall, 2 / 3);
    assert.equal(rows[0].baseline_recall, 2 / 3);
    assert.equal(rows[0].ai_false_positive_rate, 0.25);
    assert.equal(rows[0].baseline_false_positive_rate, 0);
    assert.equal(rows[0].ai_delay_seconds, 5);
    assert.equal(rows[0].baseline_delay_seconds, 2);
    assert.equal(rows[1].baseline_recall, null);
    assert.equal(rows[1].baseline_delay_seconds, null);
});

test("missing metrics render as Not measured without hiding recorded zeroes", () => {
    assert.equal(formatEvidenceMetric(null, "percentage"), "Not measured");
    assert.equal(formatEvidenceMetric(Number.NaN, "seconds"), "Not measured");
    assert.equal(formatEvidenceMetric(0, "percentage"), "0.00%");
    assert.equal(formatEvidenceMetric(0, "seconds"), "0.00 s");
});

test("AI event outcomes connect model and Splunk status to their source run", () => {
    const outcomes = buildAIEventOutcomes({
        rules: [{
            id: 8,
            attack_run_id: 12,
            source_log_sample_id: 25,
            rule_name: "Candidate",
            status: "candidate",
            created_at: "2026-12-10T00:00:00Z",
            analysis_result: {
                detected: false,
                severity: "informational",
                rule_validation: {
                    splunk_syntax_verified: true,
                    sample_event_matched: true,
                    matching_event_count: 1
                }
            }
        }],
        attackRuns: [{
            ...run(12, "T1110"),
            test_name: "controlled_ssh_test"
        }],
        logs: [{
            id: 25,
            attack_run_id: 12,
            source: "journald:auth",
            parsed_data: { journal_event: { MESSAGE: "test event" } }
        }]
    });

    assert.equal(outcomes.length, 1);
    assert.equal(outcomes[0].run.technique_id, "T1110");
    assert.equal(outcomes[0].model_detected, false);
    assert.equal(outcomes[0].syntax_verified, true);
    assert.equal(outcomes[0].source_event_matched, true);
    assert.equal(outcomes[0].matching_event_count, 1);
});

test("AI event outcomes distinguish an unchecked source event from no match", () => {
    const [outcome] = buildAIEventOutcomes({
        rules: [{
            id: 9,
            source_log_sample_id: 26,
            analysis_result: {
                rule_validation: {
                    splunk_syntax_verified: false,
                    sample_event_matched: null
                }
            }
        }],
        attackRuns: [],
        logs: [{ id: 26, attack_run_id: 13 }]
    });

    assert.equal(outcome.source_event_matched, null);
    assert.equal(outcome.syntax_verified, false);
});

test("readiness counts verified attack and explicit benign provenance groups", () => {
    const readiness = summarizeEvaluationReadiness({
        rules: [{
            id: 1,
            attack_run_id: 11,
            source_log_sample_id: 21
        }],
        attackRuns: [
            {
                ...run(11, "T1110"),
                evidence_status: "verified"
            },
            {
                ...run(12, "BENIGN"),
                test_name: "benign_admin_workload",
                attack_name: "benign_admin_workload:abc"
            }
        ],
        logs: [
            {
                id: 21,
                attack_run_id: 11,
                source: "journald:ssh",
                parsed_data: {
                    event_origin: "controlled_lab_simulation",
                    journal_event: { MESSAGE: "verified event" }
                }
            },
            {
                id: 22,
                attack_run_id: 12,
                source: "journald:ssh",
                parsed_data: {
                    label: "benign",
                    sample_type: "benign_admin_workload",
                    event_origin: "native_systemd_journal",
                    test_only: false
                }
            },
            {
                id: 23,
                attack_run_id: 12,
                source: "journald:ssh",
                parsed_data: {
                    label: "benign",
                    sample_type: "benign_admin_workload",
                    event_origin: "native_systemd_journal",
                    test_only: true
                }
            }
        ]
    });

    assert.equal(readiness.verified_attack_run_groups, 1);
    assert.equal(readiness.benign_workload_run_groups, 1);
    assert.equal(readiness.minimum_counts_met, false);
});

test("dashboard loads and renders both evidence views", () => {
    const evidenceScript = dashboardHtml.indexOf("js/evidence_views.js");
    const controllerScript = dashboardHtml.indexOf("js/dashboard.js");
    assert.ok(evidenceScript >= 0 && controllerScript > evidenceScript);
    assert.match(dashboardHtml, /id="mitre-heatmap-table"/);
    assert.match(dashboardHtml, /id="technique-comparisons-table"/);
    assert.match(dashboardHtml, /id="ai-event-outcomes-table"/);
    assert.match(
        dashboardController,
        /buildTechniqueTacticHeatmap/
    );
    assert.match(
        dashboardController,
        /buildPerTechniqueBaselineComparisons/
    );
    assert.match(dashboardController, /renderAIEventOutcomes/);
    assert.match(
        dashboardController,
        /AI outcome view needs newer dashboard files/
    );
});

test("dashboard exposes the local AI analysis and Splunk validation workflow", () => {
    assert.match(dashboardHtml, /id="ai-model-status"/);
    assert.match(dashboardHtml, /id="ai-model-refresh-btn"/);
    assert.match(dashboardHtml, /<th>AI Analysis<\/th>/);
    assert.match(dashboardHtml, /<th>Journal Marker\/Action<\/th>/);
    assert.match(dashboardHtml, /<th>Held-Out Splunk Detection<\/th>/);
    assert.match(dashboardApi, /getAIModelStatus\(\)/);
    assert.match(dashboardApi, /analyzeLogSample\(logSampleId\)/);
    assert.match(dashboardApi, /validateAIRule\(ruleId\)/);
    assert.match(dashboardController, /function isAIAnalysisEligible/);
    assert.match(dashboardController, /function handleLogAIAction/);
    assert.match(dashboardController, /queryUpdated/);
    assert.match(
        dashboardController,
        /scenario-specific auditd evidence was verified separately/
    );
    assert.match(dashboardController, /validateAIRule\(ruleId\)/);
});
