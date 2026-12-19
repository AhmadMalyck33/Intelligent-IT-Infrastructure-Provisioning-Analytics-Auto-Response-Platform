
/*
 * InfraSecure - Dashboard Charts
 *
 * Uses Chart.js to visualize actual backend records.
 * No demonstration or fabricated performance values are used.
 */

window.DashboardCharts = (() => {
    const charts = {};

    const chartColors = {
        blue: "#3b82f6",
        cyan: "#06b6d4",
        green: "#22c55e",
        orange: "#f59e0b",
        red: "#ef4444",
        purple: "#a78bfa",
        gray: "#64748b"
    };

    const palette = [
        chartColors.blue,
        chartColors.cyan,
        chartColors.green,
        chartColors.orange,
        chartColors.red,
        chartColors.purple,
        chartColors.gray
    ];

    const commonOptions = {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                labels: {
                    color: "#cbd5e1",
                    padding: 16,
                    usePointStyle: true
                }
            }
        }
    };

    /**
     * Destroys an existing chart before recreating it.
     */
    function destroyChart(name) {
        if (charts[name]) {
            charts[name].destroy();
            delete charts[name];
        }
    }

    /**
     * Displays a chart or an empty-data message.
     */
    function showEmptyMessage(canvas, message) {
        if (!canvas) return;

        const container = canvas.parentElement;

        if (!container) return;

        let emptyMessage = container.querySelector(
            ".chart-empty-message"
        );

        if (!emptyMessage) {
            emptyMessage = document.createElement("div");
            emptyMessage.className = "chart-empty-message";
            emptyMessage.style.color = "#94a3b8";
            emptyMessage.style.textAlign = "center";
            emptyMessage.style.padding = "24px";
            container.appendChild(emptyMessage);
        }

        emptyMessage.textContent = message;
        canvas.style.display = "none";
    }

    /**
     * Restores the canvas when real data becomes available.
     */
    function showCanvas(canvas) {
        if (!canvas) return;

        canvas.style.display = "block";

        const message = canvas.parentElement?.querySelector(
            ".chart-empty-message"
        );

        if (message) {
            message.remove();
        }
    }

    function chartLibraryAvailable(canvas) {
        if (typeof window.Chart === "function") return true;
        showEmptyMessage(
            canvas,
            "Chart.js is unavailable; chart data could not be displayed."
        );
        return false;
    }

    /**
     * Creates an attack execution status doughnut chart.
     *
     * @param {Array} attackRuns - Backend attack records
     */
    function renderAttackStatus(attackRuns = [], unavailable = false) {
        const canvas = document.getElementById(
            "attack-status-chart"
        );

        destroyChart("attackStatus");

        if (!canvas) return;

        if (unavailable) {
            showEmptyMessage(canvas, "Attack-run data could not be loaded.");
            return;
        }

        if (!Array.isArray(attackRuns) || attackRuns.length === 0) {
            showEmptyMessage(
                canvas,
                "No attack simulation records available yet."
            );
            return;
        }

        const statusCounts = {};

        attackRuns.forEach((attack) => {
            const status = String(
                attack.execution_status || "unknown"
            ).toLowerCase();

            statusCounts[status] =
                (statusCounts[status] || 0) + 1;
        });

        const labels = Object.keys(statusCounts);
        const values = Object.values(statusCounts);

        if (values.every((value) => value === 0)) {
            showEmptyMessage(
                canvas,
                "No valid attack status data available."
            );
            return;
        }

        if (!chartLibraryAvailable(canvas)) return;
        showCanvas(canvas);

        charts.attackStatus = new window.Chart(canvas, {
            type: "doughnut",

            data: {
                labels: labels.map((status) =>
                    status.replace(/_/g, " ")
                ),

                datasets: [{
                    data: values,
                    backgroundColor: labels.map(
                        (_, index) => palette[index % palette.length]
                    ),
                    borderColor: "#111827",
                    borderWidth: 3,
                    hoverOffset: 8
                }]
            },

            options: {
                ...commonOptions,
                cutout: "65%",

                plugins: {
                    ...commonOptions.plugins,

                    legend: {
                        ...commonOptions.plugins.legend,
                        position: "bottom"
                    }
                }
            }
        });
    }

    /**
     * Creates a bar chart of failed runs grouped by recorded reason code.
     *
     * Runs with multiple distinct reason codes contribute once to each code.
     *
     * @param {Array} attackRuns - Backend attack records
     */
    function renderFailedRunReasons(attackRuns = [], unavailable = false) {
        const canvas = document.getElementById(
            "attack-failure-reasons-chart"
        );

        destroyChart("failedRunReasons");

        if (!canvas) return;

        if (unavailable) {
            showEmptyMessage(canvas, "Attack-run data could not be loaded.");
            return;
        }

        const failedRuns = Array.isArray(attackRuns)
            ? attackRuns.filter(
                (attack) =>
                    String(attack.execution_status || "").toLowerCase()
                    === "failed"
            )
            : [];

        if (failedRuns.length === 0) {
            showEmptyMessage(canvas, "No failed attack runs recorded yet.");
            return;
        }

        const counts = new Map();
        failedRuns.forEach((attack) => {
            const codes = typeof attack.failure_reason === "string"
                ? [...new Set(
                    attack.failure_reason
                        .split(";")
                        .map((code) => code.trim())
                        .filter(Boolean)
                )]
                : [];
            const reasonCodes = codes.length ? codes : ["unrecorded"];

            reasonCodes.forEach((code) => {
                counts.set(code, (counts.get(code) || 0) + 1);
            });
        });

        const labels = [...counts.keys()].map((code) => {
            if (code === "unrecorded") {
                return "Unspecified reason";
            }
            const reasons = window.ATTACK_FAILURE_REASONS || {};
            return Object.prototype.hasOwnProperty.call(reasons, code)
                ? reasons[code].label
                : `Unknown failure (${code})`;
        });

        if (!chartLibraryAvailable(canvas)) return;
        showCanvas(canvas);

        charts.failedRunReasons = new window.Chart(canvas, {
            type: "bar",
            data: {
                labels,
                datasets: [{
                    label: "Failed runs",
                    data: [...counts.values()],
                    backgroundColor: labels.map(
                        (_, index) => palette[index % palette.length]
                    ),
                    borderRadius: 6,
                    borderSkipped: false
                }]
            },
            options: {
                ...commonOptions,
                indexAxis: "y",
                scales: {
                    x: {
                        beginAtZero: true,
                        ticks: {
                            color: "#94a3b8",
                            precision: 0,
                            stepSize: 1
                        },
                        grid: {
                            color: "rgba(148, 163, 184, 0.12)"
                        }
                    },
                    y: {
                        ticks: {
                            color: "#cbd5e1"
                        },
                        grid: {
                            display: false
                        }
                    }
                },
                plugins: {
                    ...commonOptions.plugins,
                    legend: {
                        display: false
                    },
                    tooltip: {
                        callbacks: {
                            label: (context) =>
                                `${context.parsed.x} failed run(s)`
                        }
                    }
                }
            }
        });
    }

    /**
     * Creates an evaluation metrics bar chart.
     *
     * Evaluation rates are stored as normalized values (0-1).
     * They are converted into percentages for display.
     *
     * @param {Array} evaluations - Backend evaluation records
     */
    function renderEvaluationMetrics(evaluations = [], unavailable = false) {
        const canvas = document.getElementById(
            "evaluation-chart"
        );

        destroyChart("evaluationMetrics");

        if (!canvas) return;

        if (unavailable) {
            showEmptyMessage(canvas, "Evaluation data could not be loaded.");
            return;
        }

        const completedEvaluations = Array.isArray(evaluations)
            ? evaluations.filter(
                (item) =>
    String(item.evaluation_status || "").toLowerCase() === "completed" &&
    Boolean(item.evaluated_at)
            )
            : [];

        if (completedEvaluations.length === 0) {
            showEmptyMessage(
                canvas,
                "No completed evaluation metrics available yet."
            );
            return;
        }

        const metricDefinitions = [
            {
                key: "precision",
                label: "Precision"
            },
            {
                key: "recall",
                label: "Recall"
            },
            {
                key: "f1_score",
                label: "F1 Score"
            },
            {
                key: "accuracy",
                label: "Accuracy"
            },
            {
                key: "false_positive_rate",
                label: "False Positive Rate"
            }
        ];

        const datasets = metricDefinitions.map(
            (metric, index) => {
                const validRecords = completedEvaluations.filter(
                    (item) => {
                        const details = item.evaluation_details || {};
                        const value = details.metrics?.[metric.key];
                        return (
                            details.evaluation_method ===
                               "splunk_rest_attack_run_window_holdout" &&
                           details.evaluation_scope ===
                               "attack_run_grouped_train_test" &&
                            details.generalization_claim === false &&
                            typeof value === "number" &&
                            Number.isFinite(value)
                        );
                    }
                );

                const average = validRecords.length
                    ? validRecords.reduce(
                        (sum, item) =>
                            sum + item.evaluation_details.metrics[metric.key],
                        0
                    ) / validRecords.length
                    : null;

                return {
                    label: metric.label,

                    data: [
                        average === null
                            ? null
                            : average * 100
                    ],

                    backgroundColor: palette[index],
                    borderRadius: 6,
                    borderSkipped: false
                };
            }
        );

        if (datasets.every((dataset) => dataset.data[0] === null)) {
            showEmptyMessage(
                canvas,
                "Completed evaluations have no usable metric values."
            );
            return;
        }

        if (!chartLibraryAvailable(canvas)) return;
        showCanvas(canvas);

        charts.evaluationMetrics = new window.Chart(canvas, {
            type: "bar",

            data: {
                labels: ["Average Evaluation Metrics"],
                datasets
            },

            options: {
                ...commonOptions,

                indexAxis: "y",

                scales: {
                    x: {
                        beginAtZero: true,
                        min: 0,
                        max: 100,

                        ticks: {
                            color: "#94a3b8",
                            callback: (value) => `${value}%`
                        },

                        grid: {
                            color: "rgba(148, 163, 184, 0.12)"
                        }
                    },

                    y: {
                        ticks: {
                            color: "#cbd5e1"
                        },

                        grid: {
                            display: false
                        }
                    }
                },

                plugins: {
                    ...commonOptions.plugins,

                    legend: {
                        ...commonOptions.plugins.legend,
                        position: "bottom"
                    },

                    tooltip: {
                        callbacks: {
                            label: (context) => {
                                const value = context.parsed.x;

                                return `${context.dataset.label}: ${
                                    value === null
                                        ? "Not available"
                                        : value.toFixed(2) + "%"
                                }`;
                            }
                        }
                    }
                }
            }
        });
    }

    /**
     * Public chart methods.
     */
    return Object.freeze({
        renderAttackStatus,
        renderFailedRunReasons,
        renderEvaluationMetrics,

        destroyAll() {
            Object.keys(charts).forEach(destroyChart);
        }
    });
})();
