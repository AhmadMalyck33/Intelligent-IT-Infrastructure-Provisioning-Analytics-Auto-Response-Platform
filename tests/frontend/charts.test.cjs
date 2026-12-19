const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const chartsSource = readFileSync(
    join(__dirname, "../../frontend/js/charts.js"),
    "utf8"
);

test("charts show a useful message when Chart.js is unavailable", () => {
    const emptyMessages = new Map();
    const canvases = new Map();
    const document = {
        getElementById(id) {
            if (!canvases.has(id)) {
                const container = {
                    querySelector() {
                        return emptyMessages.get(id) || null;
                    },
                    appendChild(message) {
                        emptyMessages.set(id, message);
                    }
                };
                canvases.set(id, {
                    parentElement: container,
                    style: {}
                });
            }
            return canvases.get(id);
        },
        createElement() {
            return {
                style: {},
                remove() {}
            };
        }
    };
    const window = {};

    vm.runInNewContext(chartsSource, { window, document });
    window.DashboardCharts.renderAttackStatus([
        { execution_status: "completed" }
    ]);
    window.DashboardCharts.renderFailedRunReasons([
        { execution_status: "failed", failure_reason: "scenario_error" }
    ]);
    window.DashboardCharts.renderEvaluationMetrics([{
        evaluation_status: "completed",
        evaluated_at: "2026-01-01T00:00:00Z",
        evaluation_details: {
            evaluation_method: "splunk_rest_attack_run_window_holdout",
            evaluation_scope: "attack_run_grouped_train_test",
            generalization_claim: false,
            metrics: { recall: 0 }
        }
    }]);

    assert.equal(emptyMessages.size, 3);
    for (const message of emptyMessages.values()) {
        assert.match(
            message.textContent,
            /Chart\.js is unavailable; chart data could not be displayed/
        );
    }
});
