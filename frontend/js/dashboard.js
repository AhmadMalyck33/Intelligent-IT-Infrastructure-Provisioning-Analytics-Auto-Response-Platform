
/*
 * InfraSecure - Main Dashboard Controller
 *
 * Responsibilities:
 * 1. Fetch records from the Flask REST API.
 * 2. Update dashboard statistics.
 * 3. Populate tables using actual backend records.
 * 4. Display MITRE ATT&CK technique coverage.
 * 5. Render dashboard charts.
 * 6. Handle navigation and refresh.
 * 7. Display backend and Splunk connection status.
 *
 * No fabricated security metrics or records are generated.
 */

window.Dashboard = (() => {
    "use strict";

    // --------------------------------------------------
    // Dashboard state
    // --------------------------------------------------

    const state = {
        systems: [],
        attacks: [],
        logs: [],
        rules: [],
        evaluations: [],
        comparisons: [],
        responses: [],
        recoveries: [],
        splunk: null,
        health: null,
        errors: []
    };

    const viewInformation = {
        overview: {
            title: "Dashboard Overview",
            description: "Monitor your IT infrastructure and security operations."
        },

        infrastructure: {
            title: "Infrastructure",
            description: "View registered infrastructure systems and their status."
        },

        mitre: {
            title: "MITRE ATT&CK Coverage",
            description: "Explore techniques represented by recorded attack simulations."
        },

        "ai-rules": {
            title: "AI Detection Rules",
            description: "Review generated detection rules and their details."
        },

        evaluation: {
            title: "Evaluation & Comparison",
            description: "Review AI detection evaluation and baseline comparison records."
        },

        response: {
            title: "Auto-Response & Recovery",
            description: "Monitor recorded response and recovery operations."
        },

        logs: {
            title: "Security Logs",
            description: "Review collected security log samples."
        }
    };

    // --------------------------------------------------
    // General DOM helpers
    // --------------------------------------------------

    function getElement(id) {
        return document.getElementById(id);
    }

    function setText(id, value) {
        const element = getElement(id);

        if (element) {
            element.textContent = value ?? "--";
        }
    }

    function safeValue(value, fallback = "—") {
        if (value === null || value === undefined || value === "") {
            return fallback;
        }

        return String(value);
    }

    function formatDate(value) {
        if (!value) return "—";

        const date = new Date(value);

        if (Number.isNaN(date.getTime())) {
            return safeValue(value);
        }

        return date.toLocaleString();
    }

    function formatPercentage(value) {
        if (
            value === null ||
            value === undefined ||
            value === "" ||
            !Number.isFinite(Number(value))
        ) {
            return "—";
        }

        return `${(Number(value) * 100).toFixed(2)}%`;
    }

    function formatDifference(value, percentage = true) {
        if (
            value === null ||
            value === undefined ||
            value === "" ||
            !Number.isFinite(Number(value))
        ) {
            return "—";
        }

        const number = Number(value);

        const formatted = percentage
            ? `${(number * 100).toFixed(2)}%`
            : number.toFixed(2);

        return number > 0 ? `+${formatted}` : formatted;
    }

    function normalizeStatus(value) {
        return safeValue(value, "Unknown")
            .toLowerCase()
            .replace(/_/g, " ");
    }

    function formatStatus(value) {
        const status = normalizeStatus(value);

        return status.charAt(0).toUpperCase() + status.slice(1);
    }

    // --------------------------------------------------
    // Safe table rendering
    // --------------------------------------------------

    function renderTable(tableId, records, columns, emptyMessage) {
        const tbody = getElement(tableId);

        if (!tbody) return;

        tbody.replaceChildren();

        if (!Array.isArray(records) || records.length === 0) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = columns.length;
            cell.textContent = emptyMessage;
            cell.className = "empty-table-message";

            row.appendChild(cell);
            tbody.appendChild(row);

            return;
        }

        records.forEach((record) => {
            const row = document.createElement("tr");

            columns.forEach((column) => {
                const cell = document.createElement("td");

                const value = column.render
                    ? column.render(record)
                    : record[column.key];

                if (value instanceof Node) {
                    cell.appendChild(value);
                } else {
                    cell.textContent = safeValue(value);
                }

                row.appendChild(cell);
            });

            tbody.appendChild(row);
        });
    }

    function createStatusElement(value) {
        const badge = document.createElement("span");
        const status = normalizeStatus(value);

        badge.className = `status-badge status-${status.replace(/\s+/g, "-")}`;
        badge.textContent = formatStatus(value);

        return badge;
    }

    // --------------------------------------------------
    // API response extraction
    // --------------------------------------------------

    function extractRecords(payload, property) {
        if (Array.isArray(payload)) {
            return payload;
        }

        if (
            payload &&
            Array.isArray(payload[property])
        ) {
            return payload[property];
        }

        return [];
    }

    async function loadResource(name, method, property) {
        try {
            const payload = await window.API[method]();

            state[name] = property
                ? extractRecords(payload, property)
                : payload;

            return true;

        } catch (error) {
            state.errors.push({
                resource: name,
                message: error.message
            });

            console.error(`Failed to load ${name}:`, error);

            if (property) {
                state[name] = [];
            } else {
                state[name] = null;
            }

            return false;
        }
    }

    // --------------------------------------------------
    // Load all backend resources
    // --------------------------------------------------

    async function loadAllData() {
        state.errors = [];

        const requests = [
            loadResource("systems", "getSystems", "systems"),
            loadResource("attacks", "getAttackRuns", "attack_runs"),
            loadResource("logs", "getLogSamples", "log_samples"),
            loadResource("rules", "getAIRules", "ai_rules"),
            loadResource("evaluations", "getEvaluations", "evaluations"),
            loadResource("comparisons", "getBaselineComparisons", "comparisons"),
            loadResource("responses", "getAutoResponses", "responses"),
            loadResource("recoveries", "getRecoveries", "recoveries"),
            loadResource("splunk", "getSplunkConnection", null),
            loadResource("health", "getHealth", null)
        ];

        await Promise.all(requests);
    }

    // --------------------------------------------------
    // Overview statistics
    // --------------------------------------------------

    function updateOverviewStatistics() {
        setText("total-systems", state.systems.length);
        setText("total-attacks", state.attacks.length);
        setText("total-logs", state.logs.length);
        setText("total-rules", state.rules.length);
        setText("total-evaluations", state.evaluations.length);
        setText("total-comparisons", state.comparisons.length);
        setText("total-responses", state.responses.length);
        setText("total-recoveries", state.recoveries.length);
    }

    // --------------------------------------------------
    // Infrastructure table
    // --------------------------------------------------

    function renderInfrastructure() {
        renderTable(
            "systems-table",
            state.systems,
            [
                { key: "id" },
                { key: "name" },
                { key: "hostname" },
                { key: "ip_address" },
                { key: "os_type" },
                { key: "environment" },
                {
                    render: (item) => {
                        const badge = createStatusElement(
                            item.connectivity_status
                        );

                        if (item.connectivity_detail) {
                            badge.title = item.connectivity_detail;
                        }

                        return badge;
                    }
                },
                {
                    key: "last_checked_at",
                    render: (item) => formatDate(item.last_checked_at)
                },
                {
                    key: "last_successful_check_at",
                    render: (item) =>
                        formatDate(item.last_successful_check_at)
                }
            ],
            "No registered infrastructure systems found."
        );
    }

    function setSystemRegistrationMessage(text, status) {
        const message = getElement("system-registration-message");

        if (!message) return;

        message.textContent = text;
        message.className = `dashboard-message show ${status}`;
    }

    function setSystemMonitoringMessage(text, status) {
        const message = getElement("system-monitoring-message");

        if (!message) return;

        message.textContent = text;
        message.className = text
            ? `dashboard-message show ${status}`
            : "dashboard-message";
    }

    async function checkSystemConnectivity() {
        const button = getElement("check-systems-btn");

        if (!button) return;

        button.disabled = true;
        button.textContent = "Checking...";
        setSystemMonitoringMessage("Checking registered lab systems...", "");

        try {
            const result = await window.API.monitorSystems();
            await refreshDashboard();
            setSystemMonitoringMessage(
                `Check complete: ${result.reachable} reachable, ` +
                `${result.unreachable} unreachable, ${result.unknown} unknown, ` +
                `${result.not_monitored} not monitored.`,
                "success"
            );
        } catch (error) {
            console.error("System connectivity check failed:", error);
            setSystemMonitoringMessage(error.message, "error");
        } finally {
            button.disabled = false;
            button.textContent = "Check connectivity";
        }
    }

    function setupSystemRegistration() {
        const form = getElement("system-registration-form");
        const rows = getElement("system-registration-rows");
        const rowTemplate = getElement("system-registration-row-template");
        const addButton = getElement("add-system-row");
        const submitButton = getElement("submit-system-registration");

        if (!form || !rows || !rowTemplate || !addButton || !submitButton) {
            return;
        }

        function updateSystemRows() {
            const systemRows = rows.querySelectorAll(".system-registration-row");

            systemRows.forEach((row, index) => {
                row.querySelector("legend").textContent = `System ${index + 1}`;
                row.querySelector(".remove-system-row").disabled =
                    systemRows.length === 1;
            });
        }

        function addSystemRow() {
            rows.appendChild(
                rowTemplate.content.firstElementChild.cloneNode(true)
            );
            updateSystemRows();
        }

        addSystemRow();

        addButton.addEventListener("click", addSystemRow);

        rows.addEventListener("click", (event) => {
            const removeButton = event.target.closest(".remove-system-row");

            if (!removeButton || rows.children.length === 1) return;

            removeButton.closest(".system-registration-row").remove();
            updateSystemRows();
        });

        form.addEventListener("submit", async (event) => {
            event.preventDefault();

            const systemRows = Array.from(
                rows.querySelectorAll(".system-registration-row")
            );

            systemRows.forEach((row) => {
                const nameInput = row.querySelector('[name="name"]');
                nameInput.setCustomValidity(
                    nameInput.value.trim() ? "" : "Enter a system name."
                );
            });

            if (!form.reportValidity()) return;

            const systems = systemRows.map((row) => {
                const readValue = (name) =>
                    row.querySelector(`[name="${name}"]`).value.trim();

                return {
                    name: readValue("name"),
                    hostname: readValue("hostname") || null,
                    ip_address: readValue("ip_address") || null,
                    os_type: readValue("os_type") || null,
                    environment: readValue("environment") || "lab"
                };
            });

            const controls = Array.from(
                form.querySelectorAll("input, button")
            );

            controls.forEach((control) => {
                control.disabled = true;
            });
            submitButton.textContent = "Registering...";
            setSystemRegistrationMessage("Registering systems...", "");

            let registrationSucceeded = false;

            try {
                const result = await window.API.createSystems(systems);
                registrationSucceeded = true;

                rows.replaceChildren();
                addSystemRow();

                setSystemRegistrationMessage(
                    result.message || `${systems.length} systems registered successfully.`,
                    "success"
                );
            } catch (error) {
                console.error("Failed to register systems:", error);
                setSystemRegistrationMessage(error.message, "error");
            } finally {
                controls.forEach((control) => {
                    control.disabled = false;
                });
                submitButton.textContent = "Register systems";
                updateSystemRows();
            }

            if (registrationSucceeded) {
                refreshDashboard().catch((error) => {
                    console.error(
                        "Systems were registered, but the dashboard refresh failed:",
                        error
                    );
                    setSystemRegistrationMessage(
                        `Systems were registered, but the dashboard could not refresh: ${error.message}`,
                        "error"
                    );
                });
            }
        });
    }

    // --------------------------------------------------
    // Attack records
    // --------------------------------------------------

    function renderRecentAttacks() {
        const recentAttacks = [...state.attacks]
            .sort((a, b) => {
                return new Date(b.started_at || b.created_at || 0)
                    - new Date(a.started_at || a.created_at || 0);
            })
            .slice(0, 5);

        renderTable(
            "recent-attacks-table",
            recentAttacks,
            [
                { key: "id" },

                {
                    render: (item) =>
                        item.technique_id
                            ? `${item.technique_id} - ${safeValue(item.technique_name)}`
                            : safeValue(item.technique_name)
                },

                { key: "attack_name" },

                {
                    render: (item) =>
                        createStatusElement(item.execution_status)
                },

                {
                    render: (item) =>
                        formatDate(item.started_at)
                }
            ],
            "No attack simulation records available."
        );
    }

    function renderControlledSimulationTargets() {
        const select = getElement("controlled-simulation-target");
        const runButton = getElement("run-controlled-simulation");

        if (!select || !runButton) return;

        select.replaceChildren();

        const supportedTargets = state.systems.filter(
            (system) =>
                system.environment === "lab"
                && system.ip_address === "192.168.56.30"
        );

        if (supportedTargets.length === 0) {
            const option = document.createElement("option");
            option.value = "";
            option.textContent =
                "Register the supported lab target (192.168.56.30)";
            select.appendChild(option);
            runButton.disabled = true;
            return;
        }

        supportedTargets.forEach((system) => {
            const option = document.createElement("option");
            option.value = String(system.id);
            option.textContent = `${system.name} (${system.ip_address})`;
            select.appendChild(option);
        });

        runButton.disabled = false;
    }

    function setupControlledSimulation() {
        const form = getElement("controlled-simulation-form");

        if (!form) return;

        form.addEventListener("submit", async (event) => {
            event.preventDefault();

            const select = getElement("controlled-simulation-target");
            const scenarioSelect = getElement(
                "controlled-simulation-scenario"
            );
            const runButton = getElement("run-controlled-simulation");
            const message = getElement("controlled-simulation-message");
            const systemId = Number(select.value);
            const scenario = scenarioSelect.value;
            const simulationName = scenarioSelect.selectedOptions[0].textContent;

            if (
                !Number.isInteger(systemId)
                || !window.confirm(
                    `Run "${simulationName}" on the selected lab target?`
                )
            ) {
                return;
            }

            runButton.disabled = true;
            message.textContent =
                "Running the controlled simulation and collecting target logs...";
            message.className = "dashboard-message";

            try {
                const result = await window.API.runControlledSimulation(
                    systemId,
                    scenario
                );
                const splunkStatus = result.splunk_delivery
                    ? result.splunk_delivery.status
                    : "unknown";

                message.textContent =
                    `Run #${result.attack_run.id} completed; `
                    + `${result.logs_collected} target log(s) stored. `
                    + `Splunk HEC: ${splunkStatus}.`;
                message.className = splunkStatus === "failed"
                    ? "dashboard-message error"
                    : "dashboard-message success";

                await refreshDashboard();
            } catch (error) {
                message.textContent =
                    `Simulation did not complete: ${error.message}`;
                message.className = "dashboard-message error";
            } finally {
                renderControlledSimulationTargets();
            }
        });
    }

    // --------------------------------------------------
    // MITRE ATT&CK technique coverage
    // --------------------------------------------------


function renderMitreCoverage() {
    const techniques = new Map();

    state.attacks.forEach((attack) => {
        const techniqueId = String(
            attack.technique_id || ""
        ).trim().toUpperCase();

        // Only include valid MITRE ATT&CK technique IDs.
        // Example: T1059 or T1059.001.
        if (!/^T\d{4}(?:\.\d{3})?$/.test(techniqueId)) {
            return;
        }

        if (!techniques.has(techniqueId)) {
            techniques.set(techniqueId, {
                technique_id: techniqueId,
                technique_name: attack.technique_name || "Unknown",
                attack_count: 0
            });
        }

        const entry = techniques.get(techniqueId);

        entry.attack_count += 1;

        if (
            entry.technique_name === "Unknown" &&
            attack.technique_name
        ) {
            entry.technique_name = attack.technique_name;
        }
    });

    const techniqueRecords = Array.from(techniques.values())
        .sort((a, b) =>
            a.technique_id.localeCompare(b.technique_id)
        );

    setText("mitre-technique-count", techniqueRecords.length);
    setText("mitre-attack-count", state.attacks.length);

    renderTable(
        "mitre-table",
        techniqueRecords,
        [
            { key: "technique_id" },
            { key: "technique_name" },
            { key: "attack_count" }
        ],
        "No MITRE ATT&CK technique IDs found in recorded attack simulations."
    );
}

    // --------------------------------------------------
    // AI detection rules
    // --------------------------------------------------

    function renderAIRules() {
        const candidateRules = state.rules.filter((rule) =>
            String(rule.status || "").toLowerCase() === "candidate"
        );

        setText("rules-total", state.rules.length);
        setText("rules-candidate", candidateRules.length);

        renderTable(
            "ai-rules-table",
            state.rules,
            [
                { key: "id" },
                { key: "rule_name" },
                { key: "rule_type" },
                { key: "generated_by" },
                { key: "model_name" },

                {
                    render: (item) =>
                        createStatusElement(item.status)
                },

                {
                    render: (item) =>
                        formatDate(item.created_at)
                }
            ],
            "No AI detection rules available."
        );

        // Add a selectable rule detail action to each row.
        const tbody = getElement("ai-rules-table");

        if (tbody) {
            Array.from(tbody.rows).forEach((row, index) => {
                const rule = state.rules[index];

                if (!rule) return;

                row.dataset.ruleId = rule.id;
                row.style.cursor = "pointer";
                row.title = "Select to view rule details";
            });
        }

        showRuleDetail(null);
    }

    function showRuleDetail(rule) {
        const panel = getElement("rule-detail-panel");
        const content = getElement("rule-detail-content");

        if (!panel || !content) return;

        content.replaceChildren();

        if (!rule) {
            const message = document.createElement("p");

            message.textContent =
                "Select a detection rule from the table to view its details.";

            content.appendChild(message);
            return;
        }

        const fields = [
            ["Rule Name", rule.rule_name],
            ["Rule Type", rule.rule_type],
            ["Status", rule.status],
            ["Generated By", rule.generated_by],
            ["Model", rule.model_name],
            ["Detection Query", rule.detection_query],
            ["Explanation", rule.explanation],
            ["Attack Run ID", rule.attack_run_id],
            ["Created At", formatDate(rule.created_at)]
        ];

        fields.forEach(([label, value]) => {
            const wrapper = document.createElement("div");
            const heading = document.createElement("strong");
            const paragraph = document.createElement("p");

            heading.textContent = label;
            paragraph.textContent = safeValue(value);

            wrapper.appendChild(heading);
            wrapper.appendChild(paragraph);

            content.appendChild(wrapper);
        });
    }

    // --------------------------------------------------
    // Evaluation and baseline comparison
    // --------------------------------------------------


function renderEvaluations() {
    // An evaluation is complete only when its status and
    // actual evaluation timestamp confirm completion.
    const isEvaluationCompleted = (item) =>
        String(item.evaluation_status || "").toLowerCase() === "completed" &&
        Boolean(item.evaluated_at);

    const completed = state.evaluations.filter(
        isEvaluationCompleted
    );
    const hasComputedMetrics = (item) =>
        isEvaluationCompleted(item) &&
        item.evaluation_details?.evaluation_method ===
            "validated_spl_filter_replayed_on_labeled_journal_samples" &&
        item.evaluation_details?.generalization_claim === false;
    const metric = (item, key) => {
        const value = item.evaluation_details?.metrics?.[key];
        return hasComputedMetrics(item) &&
            typeof value === "number" &&
            Number.isFinite(value)
            ? formatPercentage(value)
            : "Not measured";
    };

    setText("evaluation-total", state.evaluations.length);
    setText("evaluation-completed", completed.length);
    setText("comparison-total", state.comparisons.length);

    renderTable(
        "evaluations-table",
        state.evaluations,
        [
            { key: "id" },
            { key: "attack_run_id" },
            { key: "ai_rule_id" },

            {
                render: (item) =>
                    metric(item, "recall")
            },

            {
                render: (item) =>
                    metric(item, "false_positive_rate")
            },

            {
                render: (item) => metric(item, "precision")
            },

            {
                render: (item) => metric(item, "recall")
            },

            {
                render: (item) => metric(item, "f1_score")
            },

            {
                render: (item) => metric(item, "accuracy")
            },

            {
                render: (item) => {
                    if (!hasComputedMetrics(item)) return "Unverified";

                    return String(
                        item.evaluation_details.evaluation_scope || "Smoke test"
                    ).replace(/_/g, " ");
                }
            },

            {
                render: (item) => {
                    if (!hasComputedMetrics(item)) return "Unverified";

                    const matrix =
                        item.evaluation_details.confusion_matrix || {};
                    return `TP ${safeValue(matrix.true_positive)}, ` +
                        `FP ${safeValue(matrix.false_positive)}, ` +
                        `TN ${safeValue(matrix.true_negative)}, ` +
                        `FN ${safeValue(matrix.false_negative)}`;
                }
            },

            {
                render: (item) => {
                    const details = item.evaluation_details || {};
                    const value = details.confidence_score;
                    return hasComputedMetrics(item) &&
                        details.confidence_score_measured === true &&
                        typeof value === "number" &&
                        Number.isFinite(value)
                        ? formatPercentage(value)
                        : "Not measured";
                }
            },

            {
                render: (item) =>
                    !isEvaluationCompleted(item) ||
                    item.evaluation_details?.time_to_detect_measured !== true ||
                    item.time_to_detect == null
                        ? "Not measured"
                        : `${item.time_to_detect} s`
            },

            {
                render: (item) =>
                    createStatusElement(item.evaluation_status)
            }
        ],
        "No evaluation records available."
    );

    renderTable(
        "comparisons-table",
        state.comparisons,
        [
            { key: "baseline_rule_name" },

            {
                render: (item) => {
                    const details = item.comparison_details || {};

                    return (
                        details.actual_attack_executed === false ||
                        String(details.purpose || "").toLowerCase()
                            .includes("api testing")
                    )
                        ? "Not validated"
                        : formatDifference(item.detection_rate_difference);
                }
            },

            {
                render: (item) => {
                    const details = item.comparison_details || {};

                    return (
                        details.actual_attack_executed === false ||
                        String(details.purpose || "").toLowerCase()
                            .includes("api testing")
                    )
                        ? "Not validated"
                        : formatDifference(item.false_positive_rate_difference);
                }
            },

            {
                render: (item) => {
                    const details = item.comparison_details || {};

                    return (
                        details.actual_attack_executed === false ||
                        String(details.purpose || "").toLowerCase()
                            .includes("api testing")
                    )
                        ? "Not validated"
                        : item.time_to_detect_difference == null
                            ? "Not measured"
                            : `${formatDifference(item.time_to_detect_difference, false)} s`;
                }
            },

            {
                render: (item) =>
                    formatDate(item.compared_at)
            }
        ],
        "No baseline comparison records available."
    );
}


    // --------------------------------------------------
    // Auto-response and recovery
    // --------------------------------------------------


function renderResponses() {
    // Count only responses with confirmed real execution.
    const completedResponses = state.responses.filter((item) => {
        const details = item.result_details || {};

        return (
            String(item.execution_status || "").toLowerCase() === "completed" &&
            item.executed_at &&
            details.action_executed === true &&
            details.test_only !== true
        );
    });

    setText("response-total", state.responses.length);
    setText("response-completed", completedResponses.length);
    setText("recovery-total", state.recoveries.length);

    renderTable(
        "responses-table",
        state.responses,
        [
            { key: "id" },
            { key: "response_type" },
            { key: "target" },
            { key: "action_description" },

            {
                render: (item) =>
                    formatPercentage(item.confidence_score)
            },

            {
                render: (item) => {
                    const details = item.result_details || {};

                    if (
                        details.test_only === true &&
                        details.action_executed !== true
                    ) {
                        return createStatusElement(
                            "Test-only — not executed"
                        );
                    }

                    if (details.approval_required === true) {
                        return createStatusElement(
                            "Awaiting approval — not executed"
                        );
                    }

                    if (details.action_executed === false) {
                        return createStatusElement(
                            "Not executed"
                        );
                    }

                    if (
                        String(item.execution_status || "").toLowerCase() === "completed" &&
                        (
                            details.action_executed !== true ||
                            !item.executed_at
                        )
                    ) {
                        return createStatusElement(
                            "Execution unverified"
                        );
                    }

                    if (details.test_only === true) {
                        return createStatusElement(
                            "Test-only — action executed"
                        );
                    }

                    return createStatusElement(
                        item.execution_status || "Unknown"
                    );
                }
            },

            {
                render: (item) =>
                    formatDate(item.executed_at)
            }
        ],
        "No auto-response records available."
    );

    renderTable(
        "recoveries-table",
        state.recoveries,
        [
            { key: "id" },
            { key: "system_id" },
            { key: "recovery_type" },
            { key: "recovery_method" },

            {
                render: (item) => {
                    const details = item.recovery_details || {};

                    if (details.restoration_executed === false) {
                        return createStatusElement(
                            "Test record — not restored"
                        );
                    }

                    if (
                        String(item.recovery_status || "").toLowerCase() === "completed" &&
                        (
                            details.restoration_executed !== true ||
                            !item.completed_at
                        )
                    ) {
                        return createStatusElement(
                            "Restoration unverified"
                        );
                    }

                    if (
                        details.test_only === true &&
                        details.restoration_executed === true &&
                        details.post_restore_verified === true &&
                        item.completed_at
                    ) {
                        return createStatusElement(
                            "Test restore verified"
                        );
                    }

                    return createStatusElement(
                        item.recovery_status || "Unknown"
                    );
                }
            },

            {
                render: (item) =>
                    formatDate(item.started_at)
            },

            {
                render: (item) =>
                    formatDate(item.completed_at)
            }
        ],
        "No recovery records available."
    );
}


    // --------------------------------------------------
    // Security logs
    // --------------------------------------------------

    function renderLogs() {
        setText("logs-total", state.logs.length);

        const recentLogs = [...state.logs]
            .sort((a, b) => {
                return new Date(b.timestamp || b.created_at || 0)
                    - new Date(a.timestamp || a.created_at || 0);
            })
            .slice(0, 100);

        function getLogProvenance(item) {
            const parsedData = item.parsed_data;

            if (parsedData?.test_only === true) {
                return "Test-only";
            }

            if (
                parsedData?.event_origin ===
                "controlled_lab_simulation"
            ) {
                return "Controlled lab simulation";
            }

            if (
                typeof parsedData?.event_origin === "string" &&
                parsedData.event_origin.trim()
            ) {
                return formatStatus(parsedData.event_origin);
            }

            if (
                typeof parsedData?.simulation_type === "string" &&
                parsedData.simulation_type.trim()
            ) {
                return "Simulation (scenario recorded)";
            }

            return "Unverified";
        }

        renderTable(
            "logs-table",
            recentLogs,
            [
                { key: "id" },
                { key: "attack_run_id" },
                { key: "source" },
                { key: "event_type" },
                {
                    render: (item) =>
                        getLogProvenance(item)
                },

                {
                    render: (item) =>
                        createStatusElement(item.log_level)
                },

                {
                    render: (item) =>
                        formatDate(item.timestamp)
                }
            ],
            "No security log samples available."
        );
    }

    // --------------------------------------------------
    // Connection status
    // --------------------------------------------------

    function updateConnectionStatus() {
        const health = state.health;
        const splunk = state.splunk;

        const backendHealthy =
            health &&
            String(health.status || "").toLowerCase() === "healthy";

        const splunkConnected =
            splunk &&
            (
                splunk.connected === true ||
                String(splunk.status || "").toLowerCase() === "connected"
            );

        let message;

        if (backendHealthy) {
            message = splunkConnected
                ? "Backend Healthy | Splunk Connected"
                : "Backend Healthy | Splunk Status Unavailable";
        } else {
            message = "Backend Connection Unavailable";
        }

        setText("platform-status", message);
    }

    // --------------------------------------------------
    // Global dashboard message
    // --------------------------------------------------

    function updateDashboardMessage() {
        const message = getElement("dashboard-message");

        if (!message) return;

        message.replaceChildren();

        if (state.errors.length === 0) {
            message.textContent = "Dashboard data loaded successfully.";
            message.className = "dashboard-message success";
            return;
        }

        const heading = document.createElement("strong");

        heading.textContent =
            `${state.errors.length} data source(s) could not be loaded.`;

        const details = document.createElement("p");

        details.textContent = state.errors
            .map((item) => `${item.resource}: ${item.message}`)
            .join(" | ");

        message.appendChild(heading);
        message.appendChild(details);
        message.className = "dashboard-message error";
    }

    // --------------------------------------------------
    // Render all dashboard components
    // --------------------------------------------------

    function renderDashboard() {
        updateOverviewStatistics();

        renderControlledSimulationTargets();
        renderRecentAttacks();
        renderInfrastructure();
        renderMitreCoverage();
        renderAIRules();
        renderEvaluations();
        renderResponses();
        renderLogs();

        window.DashboardCharts.renderAttackStatus(state.attacks);

        window.DashboardCharts.renderEvaluationMetrics(
            state.evaluations
        );

        updateConnectionStatus();
        updateDashboardMessage();
    }

    // --------------------------------------------------
    // Navigation
    // --------------------------------------------------

    function switchView(viewName) {
        if (!viewInformation[viewName]) return;

        document.querySelectorAll(".dashboard-view").forEach(
            (section) => {
                section.classList.toggle(
                    "active",
                    section.id === `view-${viewName}`
                );
            }
        );

        document.querySelectorAll("[data-view]").forEach(
            (button) => {
                button.classList.toggle(
                    "active",
                    button.dataset.view === viewName
                );
            }
        );

        const information = viewInformation[viewName];

        setText("page-title", information.title);
        setText("page-description", information.description);
    }

    function setupNavigation() {
        document.addEventListener("click", (event) => {
            const button = event.target.closest("[data-view]");

            if (!button) return;

            const viewName = button.dataset.view;

            switchView(viewName);
        });
    }

    // --------------------------------------------------
    // AI rule detail selection
    // --------------------------------------------------

    function setupRuleSelection() {
        const tbody = getElement("ai-rules-table");

        if (!tbody) return;

        tbody.addEventListener("click", (event) => {
            const row = event.target.closest("tr[data-rule-id]");

            if (!row) return;

            const rule = state.rules.find(
                (item) => String(item.id) === row.dataset.ruleId
            );

            if (rule) {
                showRuleDetail(rule);
            }
        });
    }

    // --------------------------------------------------
    // Refresh handling
    // --------------------------------------------------

    async function refreshDashboard() {
        const refreshButton = getElement("refresh-btn");

        if (refreshButton) {
            refreshButton.disabled = true;
            refreshButton.textContent = "Refreshing...";
        }

        const message = getElement("dashboard-message");

        if (message) {
            message.textContent = "Loading dashboard data...";
            message.className = "dashboard-message";
        }

        try {
            await loadAllData();
            renderDashboard();

        } finally {
            if (refreshButton) {
                refreshButton.disabled = false;
                refreshButton.textContent = "Refresh";
            }
        }
    }

    // --------------------------------------------------
    // Application initialization
    // --------------------------------------------------

    function initialize() {
        setupNavigation();
        setupRuleSelection();
        setupSystemRegistration();
        setupControlledSimulation();

        const refreshButton = getElement("refresh-btn");

        if (refreshButton) {
            refreshButton.addEventListener(
                "click",
                refreshDashboard
            );
        }

        const checkSystemsButton = getElement("check-systems-btn");

        if (checkSystemsButton) {
            checkSystemsButton.addEventListener(
                "click",
                checkSystemConnectivity
            );
        }

        refreshDashboard();
    }

    // Public methods
    return Object.freeze({
        initialize,
        refresh: refreshDashboard,
        switchView,

        getState() {
            return state;
        }
    });
})();

// Start the dashboard after the HTML has loaded.
document.addEventListener("DOMContentLoaded", () => {
    window.Dashboard.initialize();
});
