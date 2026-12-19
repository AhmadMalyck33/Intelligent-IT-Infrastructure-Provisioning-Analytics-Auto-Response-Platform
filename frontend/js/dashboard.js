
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
    const ACTIVE_SIMULATION_STORAGE_KEY =
        "infrasecure_active_simulation_run_id";
    const savedSimulationRunId = Number(
        window.sessionStorage.getItem(ACTIVE_SIMULATION_STORAGE_KEY)
    );
    const activeSimulationRunId =
        Number.isSafeInteger(savedSimulationRunId) && savedSimulationRunId > 0
            ? savedSimulationRunId
            : null;

    // --------------------------------------------------
    // Dashboard state
    // --------------------------------------------------

    const state = {
        systems: [],
        provisioningLogs: [],
        attacks: [],
        logs: [],
        rules: [],
        evaluations: [],
        comparisons: [],
        responses: [],
        recoveries: [],
        summary: null,
        splunk: null,
        aiModelStatus: null,
        aiWorkflowMessage: null,
        analyzingLogIds: new Set(),
        classifyingLogIds: new Set(),
        validatingRuleIds: new Set(),
        updatingRuleIds: new Set(),
        evaluatingRuleId: null,
        evaluationRunFeedback: null,
        evaluationSelectedRuleId: null,
        evaluationUserSelectedRuleId: null,
        selectedRuleId: null,
        rulesFilter: { query: "", status: "" },
        activeSimulationRunId,
        health: null,
        errors: []
    };
    let controlledSimulationInProgress = activeSimulationRunId !== null;
    let refreshPromise = null;
    const MIN_EVALUATION_RUNS_PER_LABEL = 5;

    function setActiveSimulationRunId(runId) {
        state.activeSimulationRunId = runId;
        if (runId === null) {
            window.sessionStorage.removeItem(ACTIVE_SIMULATION_STORAGE_KEY);
        } else {
            window.sessionStorage.setItem(
                ACTIVE_SIMULATION_STORAGE_KEY,
                String(runId)
            );
        }
    }

    const mitreTechniqueCatalog = [
        ["T1059.004", "Unix Shell", ["TA0002"]],
        ["T1053.003", "Cron", ["TA0002", "TA0003", "TA0004"]],
        ["T1070.002", "Clear Linux or Mac System Logs", ["TA0005"]],
        ["T1136.001", "Local Account", ["TA0003"]],
        ["T1087.001", "Local Account Discovery", ["TA0007"]],
        ["T1082", "System Information Discovery", ["TA0007"]],
        ["T1016", "System Network Configuration Discovery", ["TA0007"]],
        ["T1057", "Process Discovery", ["TA0007"]],
        ["T1098.004", "SSH Authorized Keys", ["TA0003", "TA0004"]],
        ["T1548.003", "Sudo and Sudo Caching", ["TA0004"]]
    ];

    const mitreTacticCatalog = [
        ["TA0002", "Execution"],
        ["TA0003", "Persistence"],
        ["TA0004", "Privilege Escalation"],
        ["TA0005", "Defense Evasion"],
        ["TA0007", "Discovery"]
    ];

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
            return "Not measured";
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
            return "Not measured";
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

    function sourceError(resource) {
        return state.errors.find((error) => error.resource === resource);
    }

    function emptyMessage(resource, fallback) {
        const error = sourceError(resource);
        return error
            ? `Unable to load ${resource}: ${error.message}`
            : fallback;
    }

    function getRunVerification(item) {
        const details = item.evidence_details || {};
        const detailStatus = String(
            details.verification_status || ""
        ).toLowerCase();
        const status = detailStatus || String(
            item.evidence_status || ""
        ).toLowerCase();

        if (status === "verified") {
            return detailStatus
                ? "Verified"
                : "Verification details unavailable";
        }
        if (["partial", "partially_verified"].includes(status)) {
            return "Partially verified";
        }
        if (status === "marker_only") return "Marker only";
        if (status === "missing") return "Missing";
        if (status === "pending") return "Pending";
        if (
            status === "execution_unverified" ||
            status === "legacy_unverified"
        ) {
            return "Unverified";
        }
        return "Unavailable";
    }

    function getAuditdStatus(item) {
        const auditd = item.evidence_details?.auditd_evidence;
        if (!auditd || !auditd.status) return "Unavailable";

        const status = String(auditd.status).toLowerCase();
        const labels = {
            action_verified: "Verified",
            partial: "Partial",
            collection_failed: "Collection failed",
            missing: "Missing",
            not_required: "Not required"
        };
        return labels[status] || formatStatus(status);
    }

    function getJournalEvidenceStatus(item) {
        const journal = item.evidence_details?.journal_evidence;
        if (!journal || !journal.status) return "Unavailable";

        const status = String(journal.status).toLowerCase();
        const labels = {
            action_verified: "Action verified",
            marker_collected: "Marker only",
            missing: "No marker"
        };
        return labels[status] || formatStatus(status);
    }

    function getJournalEvidenceTitle(item) {
        const journal = item.evidence_details?.journal_evidence;
        const auditdStatus = String(
            item.evidence_details?.auditd_evidence?.status || ""
        ).toLowerCase();
        if (
            String(journal?.status || "").toLowerCase() === "missing" &&
            auditdStatus === "action_verified"
        ) {
            return (
                "The generic journal marker was not found; " +
                "scenario-specific auditd evidence was verified separately."
            );
        }
        return safeValue(
            journal?.provenance,
            "Run-specific journal action or marker evidence."
        );
    }

    function getHecStatus(item) {
        const delivery = item.evidence_details?.splunk_delivery;
        if (!delivery || !delivery.status) return "Unavailable";

        const status = String(delivery.status).toLowerCase();
        const acknowledged = delivery.acknowledged;
        const total = delivery.total;
        const hasCounts = Number.isInteger(acknowledged)
            && Number.isInteger(total)
            && acknowledged >= 0
            && total > 0;
        if (status === "acknowledged") {
            return hasCounts && acknowledged === total
                ? "Acknowledged"
                : "Acknowledgement unverified";
        }
        if (status === "partial") return "Partial";
        if (status === "not_attempted") return "Not attempted";
        return formatStatus(status);
    }

    function getHecTitle(item) {
        const delivery = item.evidence_details?.splunk_delivery;
        if (!delivery) {
            return "Splunk HEC acknowledgement is separate from local evidence.";
        }
        const counts = Number.isInteger(delivery.acknowledged)
            && Number.isInteger(delivery.total)
            && delivery.acknowledged >= 0
            && delivery.total >= 0
            ? ` ${delivery.acknowledged} of ${delivery.total} event(s) acknowledged.`
            : "";
        return safeValue(
            delivery.provenance,
            "Splunk HEC acknowledgement is separate from local evidence."
        ) + counts;
    }

    function getEvaluationWindowsForRun(attackRunId) {
        return state.evaluations
            .filter((evaluation) =>
                String(evaluation.evaluation_status || "").toLowerCase()
                    === "completed" &&
                Boolean(evaluation.evaluated_at) &&
                evaluation.evaluation_details?.evaluation_method
                    === "splunk_rest_attack_run_window_holdout" &&
                evaluation.evaluation_details?.evaluation_scope
                    === "attack_run_grouped_train_test" &&
                evaluation.evaluation_details?.generalization_claim === false
            )
            .flatMap((evaluation) => {
                const windows = evaluation.evaluation_details?.windows;
                if (!Array.isArray(windows)) return [];

                return windows
                    .filter((window) =>
                        String(window.attack_run_id) === String(attackRunId)
                    )
                    .map((window) => ({ ...window, evaluation }));
            })
            .sort((left, right) =>
                new Date(right.evaluation.evaluated_at || 0)
                - new Date(left.evaluation.evaluated_at || 0)
            );
    }

    function getDetectionOutcome(attackRunId) {
        const [window] = getEvaluationWindowsForRun(attackRunId);
        if (!window) {
            return {
                status: "Not evaluated",
                title: "No completed held-out Splunk evaluation includes this run."
            };
        }

        const hits = Number(window.hit_count);
        const misses = Number(window.miss_count);
        const total = Number(window.event_count);
        if (
            !Number.isInteger(hits) ||
            !Number.isInteger(misses) ||
            !Number.isInteger(total) ||
            hits < 0 ||
            misses < 0 ||
            total <= 0 ||
            hits + misses !== total
        ) {
            return {
                status: "Unavailable",
                title: `Evaluation #${window.evaluation.id} did not provide a complete, non-empty event count.`
            };
        }

        const title =
            `Held-out evaluation #${window.evaluation.id}: ${hits} matching `
            + `event(s) of ${total}; this is not a generalization claim.`;
        if (window.label === "benign") {
            return {
                status: hits > 0 ? "False positive observed" : "No alert observed",
                title
            };
        }

        return {
            status: hits === 0
                ? "Missed"
                : misses === 0
                    ? "Detected"
                    : "Partially detected",
            title
        };
    }

    function getExecutionStatus(item) {
        const evidenceStatus = String(
            item.evidence_details?.execution?.status || ""
        ).toLowerCase();
        const status = String(item.execution_status || "").toLowerCase();
        if (status === "failed") return "Failed";
        if (status === "running") return "Running";
        if (evidenceStatus === "verified") return "Executed";
        if (status === "completed" || evidenceStatus === "not_verified") {
            return "Execution unverified";
        }
        return "Not verified";
    }

    function getRecoveryForRun(attackRunId) {
        return state.recoveries
            .filter(
                (recovery) =>
                    String(recovery.attack_run_id) === String(attackRunId)
            )
            .sort((left, right) => Number(right.id) - Number(left.id))[0];
    }

    function getRecoveryVerification(recovery) {
        if (!recovery) return "Not recorded";
        const details = recovery.recovery_details || {};

        if (details.restoration_executed === false) {
            return details.cleanup_verified === true
                ? "State verified; no restore"
                : "Not restored";
        }
        if (
            details.restoration_executed === true &&
            details.post_restore_verified === true
        ) {
            return "Restoration verified";
        }
        if (
            details.restoration_executed === true ||
            String(recovery.recovery_status || "").toLowerCase() === "completed"
        ) {
            return "Post-restore unverified";
        }
        return formatStatus(recovery.recovery_status || "Unavailable");
    }

    function getSnapshotRetention(recovery) {
        if (!recovery) return "Not recorded";
        const details = recovery.recovery_details || {};
        if (details.snapshot_retained === true) return "Retained";
        if (details.snapshot_retained === false) return "Removed";
        if (details.snapshot_creation_uncertain === true) return "Unverified";
        return "Unavailable";
    }

    function formatSimulationWorkflowSummary(attackRun, recovery) {
        const detection = getDetectionOutcome(attackRun.id);
        const failureReason = String(
            attackRun.failure_reason || ""
        ).trim();
        return [
            `Run #${attackRun.id}`,
            `scenario execution: ${getExecutionStatus(attackRun)}`,
            failureReason ? `failure reason: ${failureReason}` : null,
            `local evidence: ${getRunVerification(attackRun)}`,
            `journal marker/action: ${getJournalEvidenceStatus(attackRun)}`,
            `auditd: ${getAuditdStatus(attackRun)}`,
            `HEC delivery: ${getHecStatus(attackRun)}`,
            `Held-out Splunk detection: ${detection.status}`,
            `recovery verification: ${getRecoveryVerification(recovery)}`,
            `snapshot retention: ${getSnapshotRetention(recovery)}`
        ].filter(Boolean).join(" | ");
    }

    function simulationWorkflowMessageStatus(attackRun, recovery) {
        if (String(attackRun.execution_status || "").toLowerCase() === "failed") {
            return "error";
        }
        return (
            String(attackRun.execution_status || "").toLowerCase()
                === "completed" &&
            getExecutionStatus(attackRun) === "Executed" &&
            getRunVerification(attackRun) === "Verified" &&
            getRecoveryVerification(recovery) === "Restoration verified" &&
            getHecStatus(attackRun) === "Acknowledged"
        )
            ? "success"
            : "warning";
    }

    function getTechniqueCoverage(runs) {
        if (sourceError("attacks")) {
            return {
                status: "Unavailable",
                detectionSummary: "Attack-run data unavailable"
            };
        }
        if (runs.length === 0) {
            return { status: "Untested", detectionSummary: "No runs recorded" };
        }

        const verifiedRuns = runs.filter(
            (run) =>
                getRunVerification(run) === "Verified" &&
                getExecutionStatus(run) === "Executed"
        );
        const attackOutcomes = runs.map((run) => {
            const window = getEvaluationWindowsForRun(run.id)
                .find((candidate) => candidate.label === "attack");
            return window
                ? {
                    hits: Number(window.hit_count),
                    misses: Number(window.miss_count),
                    total: Number(window.event_count)
                }
                : null;
        });
        const validOutcomes = attackOutcomes.filter(
            (outcome) => outcome &&
                Number.isInteger(outcome.hits) &&
                Number.isInteger(outcome.misses) &&
                Number.isInteger(outcome.total) &&
                outcome.total > 0 &&
                outcome.hits + outcome.misses === outcome.total
        );
        const detectedCount = validOutcomes.filter(
            (outcome) => outcome.hits > 0
        ).length;
        const missedCount = validOutcomes.filter(
            (outcome) => outcome.hits === 0
        ).length;
        const untestedCount = Math.max(0, runs.length - validOutcomes.length);
        let status = "Partially verified";

        if (
            verifiedRuns.length === runs.length &&
            validOutcomes.length === runs.length &&
            detectedCount === runs.length
        ) {
            status = "Detected";
        } else if (
            verifiedRuns.length === runs.length &&
            validOutcomes.length === runs.length &&
            missedCount === runs.length
        ) {
            status = "Missed";
        }

        return {
            status,
            detectionSummary:
                `Detected ${detectedCount}; missed ${missedCount}; `
                + `not evaluated ${untestedCount}`
        };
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

    function statusBadge(value, title) {
        const badge = createStatusElement(value);
        if (title) badge.title = title;
        return badge;
    }

    function createScenarioLabel(item) {
        const container = document.createElement("div");
        const technique = document.createElement("strong");
        const scenario = document.createElement("small");
        const techniqueId = String(item.technique_id || "").trim();
        const techniqueName = safeValue(
            item.technique_name,
            "Technique unavailable"
        );

        technique.textContent = techniqueId
            ? `${techniqueId} - ${techniqueName}`
            : techniqueName;
        scenario.textContent = safeValue(
            item.attack_name,
            "Scenario name unavailable"
        );
        container.className = "scenario-label";
        container.append(technique, scenario);
        return container;
    }

    function createFailureReasonElement(value) {
        const element = document.createElement("span");
        element.className = "failure-reason";

        const codes = [...new Set(
            typeof value === "string"
                ? value.split(";").map((code) => code.trim()).filter(Boolean)
                : []
        )];

        if (codes.length === 0) {
            element.textContent = "—";
            return element;
        }

        const reasons = codes.map((code) => {
            const reasonMap = window.ATTACK_FAILURE_REASONS || {};
            const knownReason = Object.prototype.hasOwnProperty.call(
                reasonMap,
                code
            )
                ? reasonMap[code]
                : null;
            return knownReason || {
                label: `Unknown failure (${code})`,
                description: `No explanation is configured for failure code "${code}".`
            };
        });
        const tooltip = reasons.map((reason) =>
            `${reason.label}: ${reason.description}`
        ).join("\n");

        element.textContent = reasons
            .map((reason) => reason.label)
            .join("; ");
        element.title = tooltip;
        element.setAttribute("aria-label", tooltip);

        return element;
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

    async function loadAIModelStatus() {
        try {
            state.aiModelStatus = await window.API.getAIModelStatus();
        } catch (error) {
            state.aiModelStatus = {
                status: "unavailable",
                model_available: false,
                message: error.message
            };
        }
    }

    // --------------------------------------------------
    // Load all backend resources
    // --------------------------------------------------

    async function loadAllData() {
        state.errors = [];

        const requests = [
            loadResource("systems", "getSystems", "systems"),
            loadResource(
                "provisioningLogs",
                "getProvisioningLogs",
                "provisioning_logs"
            ),
            loadResource("attacks", "getAttackRuns", "attack_runs"),
            loadResource("logs", "getLogSamples", "log_samples"),
            loadResource("rules", "getAIRules", "ai_rules"),
            loadResource("evaluations", "getEvaluations", "evaluations"),
            loadResource("comparisons", "getBaselineComparisons", "comparisons"),
            loadResource("responses", "getAutoResponses", "responses"),
            loadResource("recoveries", "getRecoveries", "recoveries"),
            loadResource("summary", "getResultsSummary", null),
            loadResource("splunk", "getSplunkConnection", null),
            loadResource("health", "getHealth", null),
            loadAIModelStatus()
        ];

        await Promise.all(requests);
    }

    // --------------------------------------------------
    // Overview statistics
    // --------------------------------------------------

    function updateOverviewStatistics() {
        const summary = state.summary;
        const count = (section, field = "total") => {
            const value = summary?.[section]?.[field];
            return Number.isInteger(value) && value >= 0 ? value : "—";
        };

        setText("total-systems", count("systems", "registered"));
        setText("total-attacks", count("attack_runs"));
        setText("total-logs", count("log_samples"));
        setText("total-rules", count("ai_rules"));
        setText("total-evaluations", count("evaluations"));
        setText("total-comparisons", count("baseline_comparisons"));
        setText("total-responses", count("auto_responses"));
        setText("total-recoveries", count("recoveries"));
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
                },
                {
                    render: (item) => {
                        const configuration = item.configuration_state || {};
                        if (
                            configuration.managed_by !==
                            "infrasecure-provisioner"
                        ) {
                            return "Not managed by InfraSecure";
                        }
                        if (
                            configuration.virtual_machine_state ===
                            "destroyed"
                        ) {
                            return "Destroyed (inventory retained)";
                        }

                        const container = document.createElement("div");
                        const details = document.createElement("div");
                        details.textContent = [
                            configuration.vagrant_machine,
                            configuration.vm_state,
                            configuration.memory_mb
                                ? `${configuration.memory_mb} MB RAM`
                                : null,
                            configuration.cpu_count
                                ? `${configuration.cpu_count} vCPU`
                                : null,
                            configuration.test_user
                                ? `Test user ${configuration.test_user}`
                                : null,
                            configuration.vm_uuid
                                ? `UUID ${configuration.vm_uuid}`
                                : null
                        ].filter(Boolean).join(" · ");
                        container.appendChild(details);

                        if (configuration.guest_verified !== true) {
                            const verification = document.createElement("div");
                            verification.textContent =
                                "Guest boot/IP verification failed";
                            container.appendChild(verification);
                        }

                        const button = document.createElement("button");
                        button.type = "button";
                        button.className = "text-button";
                        button.dataset.destroyManagedVm = String(item.id);
                        button.textContent = "Destroy VM";
                        container.appendChild(button);
                        return container;
                    }
                }
            ],
            emptyMessage(
                "systems",
                "No registered infrastructure systems found."
            )
        );
    }

    function renderProvisioningLogs() {
        renderTable(
            "provisioning-logs-table",
            [...state.provisioningLogs].reverse(),
            [
                { key: "machine_name" },
                { key: "step_name" },
                {
                    render: (item) => createStatusElement(item.status)
                },
                {
                    render: (item) =>
                        `${item.message || "—"}${item.error_type ? ` (${item.error_type})` : ""}`
                },
                {
                    key: "created_at",
                    render: (item) => formatDate(item.created_at)
                }
            ],
            emptyMessage(
                "provisioningLogs",
                "No provisioning activity has been recorded."
            )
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

    function setupManagedVMProvision() {
        const button = getElement("provision-vm-btn");
        if (!button) return;

        button.addEventListener("click", async () => {
            const confirmed = window.confirm(
                "Start the guarded provisioner for one Ubuntu VirtualBox VM? " +
                "It will run host-capacity checks and open a PowerShell window " +
                "for the test-account password."
            );
            if (!confirmed) return;

            button.disabled = true;
            button.textContent = "Opening PowerShell...";
            setSystemMonitoringMessage("", "");
            const message = getElement("system-vm-message");
            if (message) {
                message.textContent = "Starting the local VM provisioner...";
                message.className = "dashboard-message show loading";
            }

            try {
                const result = await window.API.provisionManagedVM();
                if (message) {
                    const started = result.status === "started";
                    message.textContent = started
                        ? result.message
                        : "The backend did not confirm that the VM provisioner started.";
                    message.className = started
                        ? "dashboard-message show"
                        : "dashboard-message show warning";
                }
            } catch (error) {
                console.error("Failed to start managed VM provisioning:", error);
                if (message) {
                    message.textContent = error.message;
                    message.className = "dashboard-message show error";
                }
            } finally {
                button.disabled = false;
                button.textContent = "Create one VM";
            }
        });
    }

    function setupManagedVMDestroy() {
        const table = getElement("systems-table");
        if (!table) return;

        table.addEventListener("click", async (event) => {
            const button = event.target.closest("[data-destroy-managed-vm]");
            if (!button) return;

            const system = state.systems.find(
                (item) => String(item.id) === button.dataset.destroyManagedVm
            );
            const machineName =
                system && system.configuration_state
                    ? system.configuration_state.vagrant_machine
                    : null;
            if (!system || !machineName) return;

            button.disabled = true;
            setSystemMonitoringMessage(`Checking ${machineName} before destruction...`, "");
            try {
                const plan = await window.API.destroyManagedVM(
                    system.id,
                    { dry_run: true }
                );

                const checkSummary = (plan.checks || [])
                    .map((check) => {
                        const indicator = check.passed ? "PASS" :
                            check.status === "skipped" ? "SKIPPED" : "BLOCKED";
                        return `${indicator}: ${check.message}`;
                    })
                    .join("\n");
                const nonEvidenceBlockers = (plan.checks || []).filter(
                    (check) =>
                        check.status === "failed" &&
                        check.name !== "retained-evidence-snapshots"
                );
                if (nonEvidenceBlockers.length > 0) {
                    setSystemMonitoringMessage(
                        `Destruction blocked for ${machineName}:\n${checkSummary}`,
                        "error"
                    );
                    return;
                }

                const retainedSnapshots =
                    plan.retained_evidence_snapshots || [];
                const forceDiscardEvidence = retainedSnapshots.length > 0;
                const impact = [
                    `VM: ${plan.would_destroy.virtualbox_name}`,
                    `UUID: ${plan.would_destroy.vm_uuid || "unverified"}`,
                    "The VM and its virtual disk will be removed.",
                    "The system inventory and history will remain.",
                    "",
                    "Preflight checks:",
                    checkSummary || "No preflight details were returned."
                ];
                if (forceDiscardEvidence) {
                    impact.push(
                        "",
                        "WARNING: retained evidence snapshots will also be discarded:",
                        ...retainedSnapshots.map((name) => `- ${name}`)
                    );
                }
                if (!window.confirm(impact.join("\n"))) return;

                const expected = forceDiscardEvidence
                    ? `DESTROY ${machineName} AND DISCARD RETAINED EVIDENCE`
                    : `DESTROY ${machineName}`;
                const confirmation = window.prompt(
                    `Type exactly "${expected}" to continue:`
                );
                if (confirmation === null) return;
                if (confirmation !== expected) {
                    setSystemMonitoringMessage(
                        "VM destruction cancelled: confirmation did not match.",
                        "error"
                    );
                    return;
                }

                setSystemMonitoringMessage(`Destroying managed VM ${machineName}...`, "");
                const result = await window.API.destroyManagedVM(system.id, {
                    confirmation,
                    force_discard_evidence: forceDiscardEvidence
                });
                await refreshDashboard();
                setSystemMonitoringMessage(
                    result.message || `Destroyed ${machineName}.`,
                    "success"
                );
            } catch (error) {
                console.error(`Failed to destroy ${machineName}:`, error);
                setSystemMonitoringMessage(error.message, "error");
            } finally {
                button.disabled = false;
            }
        });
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
                    render: createScenarioLabel
                },

                {
                    render: (item) =>
                        statusBadge(
                            getExecutionStatus(item),
                            `Recorded execution status: ${safeValue(item.execution_status, "unavailable")}`
                        )
                },

                {
                    render: (item) => {
                        const details = item.evidence_details || {};
                        const missing = Array.isArray(
                            details.missing_evidence_reasons
                        )
                            ? details.missing_evidence_reasons.join(", ")
                            : "";
                        return statusBadge(
                            getRunVerification(item),
                            missing || "Scenario-specific local evidence verification status."
                        );
                    }
                },

                {
                    render: (item) =>
                        statusBadge(
                            getJournalEvidenceStatus(item),
                            getJournalEvidenceTitle(item)
                        )
                },

                {
                    render: (item) =>
                        statusBadge(
                            getAuditdStatus(item),
                            item.evidence_details?.auditd_evidence?.provenance
                        )
                },

                {
                    render: (item) =>
                        statusBadge(
                            getHecStatus(item),
                            getHecTitle(item)
                        )
                },

                {
                    render: (item) => {
                        const outcome = getDetectionOutcome(item.id);
                        return statusBadge(outcome.status, outcome.title);
                    }
                },

                {
                    render: (item) =>
                        statusBadge(
                            getRecoveryVerification(
                                getRecoveryForRun(item.id)
                            )
                        )
                },

                {
                    render: (item) =>
                        statusBadge(
                            getSnapshotRetention(
                                getRecoveryForRun(item.id)
                            )
                        )
                },

                {
                    render: (item) =>
                        createFailureReasonElement(item.failure_reason)
                },

                {
                    render: (item) =>
                        formatDate(item.started_at)
                }
            ],
            emptyMessage(
                "attacks",
                "No attack simulation records available."
            )
        );
    }

    function renderControlledSimulationTargets() {
        const select = getElement("controlled-simulation-target");
        const runButton = getElement("run-controlled-simulation");

        if (!select || !runButton) return;

        const previousSelection = select.value;
        let blockedByRecovery = false;
        select.replaceChildren();

        const supportedTargets = state.systems.filter((system) => {
            const configuration = system.configuration_state || {};
            const isLegacyTarget = (
                system.environment === "lab"
                && system.ip_address === "192.168.56.30"
                && system.hostname === "fyp-linux-target"
            );
            const isManagedTarget = (
                system.environment === "lab"
                && system.status !== "inactive"
                && configuration.managed_by === "infrasecure-provisioner"
                && configuration.virtual_machine_state !== "destroyed"
                && configuration.guest_verified === true
                && /^target(?:0[2-9]|[1-6][0-9]|70)$/.test(
                    configuration.vagrant_machine || ""
                )
                && configuration.guest_hostname === system.hostname
                && configuration.guest_ip_address === system.ip_address
            );

            return isLegacyTarget || isManagedTarget;
        });

        if (supportedTargets.length === 0) {
            const option = document.createElement("option");
            option.value = "";
            option.textContent =
                "Register a supported lab VM or provision a verified InfraSecure target";
            select.appendChild(option);
            runButton.disabled = true;
            const forceCleanupButton = getElement("force-cleanup-vm");
            if (forceCleanupButton) {
                forceCleanupButton.style.display = "none";
            }
            return;
        }

        supportedTargets.forEach((system) => {
            const option = document.createElement("option");
            option.value = String(system.id);
            option.textContent = `${system.name} (${system.ip_address})`;
            select.appendChild(option);
        });

        const previousTarget = supportedTargets.find(
            (system) => String(system.id) === previousSelection
        );
        const managedTarget = supportedTargets.find((system) => {
            const configuration = system.configuration_state || {};
            return (
                configuration.managed_by === "infrasecure-provisioner"
                && configuration.guest_verified === true
            );
        });
        const defaultTarget = previousTarget || managedTarget || supportedTargets[0];
        select.value = String(defaultTarget.id);

        const forceCleanupButton = getElement("force-cleanup-vm");
        if (forceCleanupButton) {
            const selectedSystemId = Number(select.value);
            const selectedSystem = state.systems.find(
                (system) => Number(system.id) === selectedSystemId
            );
            const recoveries = selectedSystem
                ? state.recoveries
                    .filter(
                        (recovery) =>
                            Number(recovery.system_id) === selectedSystemId
                            && recovery.recovery_type
                                === "ATTACK_SIMULATION_SNAPSHOT"
                    )
                    .sort((left, right) => Number(right.id) - Number(left.id))
                : [];
            const activeRecovery = recoveries.find(
                (recovery) =>
                    String(recovery.recovery_status || "").toLowerCase()
                    === "running"
            );
            const cleanupRecovery = recoveries.find(
                (recovery) =>
                    ["interrupted", "failed"].includes(
                        String(recovery.recovery_status || "").toLowerCase()
                    ) &&
                    recovery.recovery_details?.post_restore_verified !== true
            );
            forceCleanupButton.style.display = cleanupRecovery
                ? "inline-block"
                : "none";
            forceCleanupButton.disabled = Boolean(activeRecovery);
            forceCleanupButton.dataset.forceCleanupSystemId = String(
                selectedSystemId
            );
            forceCleanupButton.title = activeRecovery
                ? "A recovery is already running; wait for it to finish."
                : cleanupRecovery
                    ? `Retry recovery record #${cleanupRecovery.id}.`
                    : "";

            const unresolvedRecovery = activeRecovery || cleanupRecovery;
            blockedByRecovery = Boolean(unresolvedRecovery);
            if (unresolvedRecovery) {
                const message = getElement("controlled-simulation-message");
                if (message && !controlledSimulationInProgress) {
                    message.textContent = activeRecovery
                        ? "A VM recovery is still running. Wait for it to finish before starting another simulation."
                        : "The previous VM restoration is unverified. Run force cleanup and verify the VM before starting another simulation.";
                    message.className = "dashboard-message show error";
                }
            }
        }
        runButton.disabled = controlledSimulationInProgress ||
            blockedByRecovery;
    }

    function setupControlledSimulation() {
        const form = getElement("controlled-simulation-form");

        if (!form) return;

        const targetSelect = getElement("controlled-simulation-target");
        targetSelect?.addEventListener("change", renderControlledSimulationTargets);

        form.addEventListener("submit", async (event) => {
            event.preventDefault();
            if (controlledSimulationInProgress) return;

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
            controlledSimulationInProgress = true;
            message.textContent =
                "Running the protected simulation, collecting logs, and "
                + "restoring the VM to its original state...";
            message.className = "dashboard-message show";

            try {
                const accepted = await window.API.runControlledSimulation(
                    systemId,
                    scenario
                );
                const attackRunId = accepted.attack_run
                    && accepted.attack_run.id;
                if (!Number.isInteger(attackRunId)) {
                    throw new Error(
                        "The simulation request did not return an attack run ID."
                    );
                }
                setActiveSimulationRunId(attackRunId);

                const deadline = Date.now() + 30 * 60 * 1000;
                let progress = {
                    attack_run: accepted.attack_run,
                    recovery: null
                };
                while (
                    ["pending", "running"].includes(
                        progress.attack_run.execution_status
                    )
                ) {
                    message.textContent =
                        `Simulation #${attackRunId} is `
                        + `${progress.attack_run.execution_status}; snapshot, `
                        + "scenario, evidence collection, and restoration "
                        + "continue in the background.";
                    if (Date.now() >= deadline) {
                        message.textContent =
                            `Simulation #${attackRunId} is still running in `
                            + "the background. Refresh the dashboard to check "
                            + "its latest status.";
                        message.className = "dashboard-message show warning";
                        return;
                    }
                    await new Promise((resolve) =>
                        window.setTimeout(resolve, 3000)
                    );
                    progress = await window.API.getAttackRunStatus(
                        attackRunId
                    );
                    if (!progress || !progress.attack_run) {
                        throw new Error(
                            "The simulation status response was invalid."
                        );
                    }
                }

                setActiveSimulationRunId(null);
                await refreshDashboard();
                const attackRun = progress.attack_run;
                const recovery = progress.recovery
                    || getRecoveryForRun(attackRun.id)
                    || null;
                message.textContent = formatSimulationWorkflowSummary(
                    attackRun,
                    recovery
                );
                message.className =
                    `dashboard-message show ${simulationWorkflowMessageStatus(
                        attackRun,
                        recovery
                    )}`;
            } catch (error) {
                const responseData = error.responseData || {};
                const recovery = responseData.recovery || {};
                const recoveryDetails = recovery.recovery_details || {};
                if (recovery.recovery_status === "running") {
                    message.textContent =
                        "Another simulation is still restoring this VM. "
                        + "This request was not run; wait for recovery to "
                        + "finish, then try again.";
                    message.className = "dashboard-message show warning";
                    return;
                }

                if (state.activeSimulationRunId !== null) {
                    try {
                        const latest = await window.API.getAttackRunStatus(
                            state.activeSimulationRunId
                        );
                        const currentRun = latest?.attack_run;
                        if (
                            currentRun &&
                            ["pending", "running"].includes(
                                String(currentRun.execution_status).toLowerCase()
                            )
                        ) {
                            message.textContent =
                                `Could not confirm the status of simulation #${state.activeSimulationRunId}: ${error.message}. ` +
                                "The run may still be active; it remains locked against duplicate submission. Refresh to check again.";
                            message.className =
                                "dashboard-message show warning";
                            return;
                        }
                        if (currentRun) {
                            setActiveSimulationRunId(null);
                            await refreshDashboard();
                            const currentRecovery = latest.recovery
                                || getRecoveryForRun(currentRun.id)
                                || null;
                            message.textContent =
                                formatSimulationWorkflowSummary(
                                    currentRun,
                                    currentRecovery
                                );
                            message.className =
                                `dashboard-message show ${simulationWorkflowMessageStatus(
                                    currentRun,
                                    currentRecovery
                                )}`;
                            return;
                        }
                    } catch (statusError) {
                        message.textContent =
                            `Could not confirm simulation #${state.activeSimulationRunId}: ${statusError.message}. Do not start another run until its status is checked.`;
                        message.className = "dashboard-message show error";
                        return;
                    }
                }

                const recoveryMessage = recovery.recovery_status
                    ? ` VM restoration: ${recovery.recovery_status}.`
                    : responseData.recovery_id
                        ? ` Recovery record #${responseData.recovery_id}.`
                        : "";
                const snapshotMessage = recoveryDetails.snapshot_retained === true
                    ? " Snapshot retained for review."
                    : recoveryDetails.snapshot_creation_uncertain
                        ? " Snapshot presence is unverified; do not retry until VM recovery is checked."
                        : "";
                let refreshMessage = "";

                try {
                    await refreshDashboard();
                } catch (refreshError) {
                    refreshMessage =
                        ` Dashboard refresh failed: ${refreshError.message}`;
                }

                message.textContent =
                    `Simulation did not complete: ${error.message}`
                    + recoveryMessage
                    + snapshotMessage
                    + refreshMessage;
                message.className = "dashboard-message show error";
            } finally {
                controlledSimulationInProgress =
                    state.activeSimulationRunId !== null;
                renderControlledSimulationTargets();
            }
        });

        const forceCleanupButton = getElement("force-cleanup-vm");
        if (forceCleanupButton) {
            forceCleanupButton.addEventListener("click", async () => {
                if (forceCleanupButton.disabled) return;
                const systemId = Number(
                    forceCleanupButton.dataset.forceCleanupSystemId
                );
                if (!Number.isInteger(systemId)) return;

                if (
                    !window.confirm(
                        "Force VM cleanup will attempt to restore the stuck VM "
                        + "to its original power state. This cannot be undone. Continue?"
                    )
                ) {
                    return;
                }

                forceCleanupButton.disabled = true;
                forceCleanupButton.textContent = "Cleaning up...";
                const message = getElement("controlled-simulation-message");
                if (message) {
                    message.textContent = "Force cleaning up stuck VM...";
                    message.className = "dashboard-message show loading";
                }

                try {
                    const result = await window.API.forceCleanupVM(systemId);
                    if (result.cleaned_up !== true) {
                        throw new Error(
                            result.message || "The backend did not confirm VM cleanup."
                        );
                    }
                    await refreshDashboard();
                    const latestRecovery = state.recoveries
                        .filter(
                            (recovery) =>
                                Number(recovery.system_id) === systemId &&
                                recovery.recovery_type
                                    === "ATTACK_SIMULATION_SNAPSHOT"
                        )
                        .sort(
                            (left, right) =>
                                Number(right.id) - Number(left.id)
                        )[0];
                    if (message) {
                        const verified =
                            latestRecovery?.recovery_status === "completed" &&
                            latestRecovery.recovery_details
                                ?.post_restore_verified === true;
                        message.textContent = verified
                            ? "Force cleanup completed and VM restoration was verified. You can now run simulations again."
                            : "The backend reported cleanup, but the latest recovery record does not confirm restoration. Do not retry until VM state is verified.";
                        message.className = verified
                            ? "dashboard-message show success"
                            : "dashboard-message show warning";
                    }
                } catch (error) {
                    if (message) {
                        message.textContent = `Force cleanup failed: ${error.message}`;
                        message.className = "dashboard-message show error";
                    }
                } finally {
                    forceCleanupButton.disabled = false;
                    forceCleanupButton.textContent = "Force VM cleanup (restore stuck VM)";
                    renderControlledSimulationTargets();
                }
            });
        }
    }

    // --------------------------------------------------
    // MITRE ATT&CK technique coverage
    // --------------------------------------------------


function renderMitreCoverage() {
    const aiRuleOutcomes = window.DashboardEvidence.buildAIEventOutcomes({
        rules: state.rules.filter(
            (rule) =>
                String(rule.generated_by || "").trim().toLowerCase()
                === "ollama"
        ),
        attackRuns: state.attacks,
        logs: state.logs
    });
    const techniqueRecords = mitreTechniqueCatalog.map(
        ([techniqueId, techniqueName, tacticIds]) => {
            const runs = state.attacks.filter(
                (attack) =>
                    String(attack.technique_id || "")
                        .trim()
                        .toUpperCase() === techniqueId
            );
            const coverage = getTechniqueCoverage(runs);
            const runIds = new Set(runs.map((run) => String(run.id)));
            const latestAIOutcome = aiRuleOutcomes.find(
                (outcome) => runIds.has(String(outcome.run_id))
            );
            const aiAssessment = sourceError("attacks") || sourceError("rules")
                ? "Unavailable"
                : latestAIOutcome
                    ? latestAIOutcome.model_detected === null
                        ? "Assessment unavailable"
                        : `${latestAIOutcome.model_detected ? "Detected" : "Not detected"}`
                            + (
                                latestAIOutcome.severity
                                    ? ` · ${formatStatus(latestAIOutcome.severity)}`
                                    : ""
                            )
                    : "Not analyzed";

            return {
                technique_id: techniqueId,
                technique_name: techniqueName,
                tactic_ids: tacticIds,
                run_count: sourceError("attacks") ? "—" : runs.length,
                ai_assessment: aiAssessment,
                coverage_status: coverage.status,
                detection_summary: coverage.detectionSummary
            };
        }
    );

    const testedTechniqueCount = sourceError("attacks")
        ? "—"
        : techniqueRecords.filter((item) => item.run_count > 0).length;
    setText("mitre-technique-count", testedTechniqueCount);
    setText(
        "mitre-attack-count",
        sourceError("attacks") ? "—" : state.attacks.length
    );

    renderTable(
        "mitre-table",
        techniqueRecords,
        [
            { key: "technique_id" },
            { key: "technique_name" },
            { key: "run_count" },
            { key: "ai_assessment" },
            {
                render: (item) =>
                    statusBadge(item.coverage_status, item.detection_summary)
            },
            { key: "detection_summary" }
        ],
        emptyMessage(
            "attacks",
            "No configured MITRE scenarios are available."
        )
    );

    renderTechniqueTacticHeatmap();
}

function renderTechniqueTacticHeatmap() {
    const records = window.DashboardEvidence.buildTechniqueTacticHeatmap({
        techniques: mitreTechniqueCatalog.map(
            ([id, name, tacticIds]) => ({
                id,
                name,
                tactic_ids: tacticIds
            })
        ),
        tactics: mitreTacticCatalog,
        attackRuns: state.attacks,
        evaluations: state.evaluations,
        evidenceUnavailable: Boolean(
            sourceError("attacks") || sourceError("evaluations")
        )
    });
    const statusLabels = {
        detected: "Detected",
        missed: "Missed",
        partial: "Partial / false positive",
        untested: "Untested",
        unavailable: "Evidence unavailable",
        not_applicable: "—"
    };
    const columns = [
        {
            render: (item) =>
                `${item.technique_id} - ${item.technique_name}`
        },
        ...mitreTacticCatalog.map(([tacticId]) => ({
            render: (item) => {
                const evidence = item.cells[tacticId];
                const cell = document.createElement("div");
                cell.className = `heatmap-cell heatmap-${evidence.status}`;

                const status = document.createElement("span");
                status.className = "heatmap-cell-status";
                status.textContent = statusLabels[evidence.status];
                cell.appendChild(status);

                if (evidence.status !== "not_applicable") {
                    const support = document.createElement("small");
                    support.className = "heatmap-cell-support";
                    support.textContent =
                        evidence.attack_runs === null
                            ? "Run support unavailable"
                            : `${evidence.attack_runs} attack / `
                                + `${evidence.benign_runs} benign runs`;
                    cell.appendChild(support);
                    cell.setAttribute(
                        "aria-label",
                        `${statusLabels[evidence.status]}; ${support.textContent}`
                    );
                    cell.setAttribute("role", "button");
                    cell.setAttribute("tabindex", "0");
                    cell.dataset.heatmapTechnique = item.technique_id;
                    cell.dataset.heatmapTactic = tacticId;
                    cell.dataset.heatmapStatus = evidence.status;
                    cell.title =
                        `View ${item.technique_id} ${statusLabels[evidence.status]} evidence`;
                } else {
                    cell.setAttribute("aria-label", "Not applicable");
                }
                return cell;
            }
        }))
    ];

    const filter = getElement("mitre-status-filter");
    const selectedStatus = filter?.value || "";
    const filteredRecords = selectedStatus
        ? records.filter((item) =>
            mitreTacticCatalog.some(([tacticId]) =>
                item.cells[tacticId]?.status === selectedStatus
            )
        )
        : records;
    const detail = getElement("mitre-heatmap-detail");
    if (detail) {
        detail.textContent = "";
        detail.className = "dashboard-message";
    }

    const emptyMessage = selectedStatus
        ? `No techniques have ${statusLabels[selectedStatus] || selectedStatus} evidence. Choose "All statuses" to view every technique.`
        : "No technique records available.";
    renderTable(
        "mitre-heatmap-table",
        filteredRecords,
        columns,
        emptyMessage
    );
}

    // --------------------------------------------------
    // AI detection rules
    // --------------------------------------------------

    function setAIWorkflowMessage(text, status = "") {
        state.aiWorkflowMessage = text
            ? { text, status }
            : null;
        const message = getElement("ai-workflow-message");

        if (!message) return;

        message.textContent = text || "";
        message.className = text
            ? `dashboard-message show ${status}`.trim()
            : "dashboard-message";
    }

    function renderAIModelStatus() {
        const status = state.aiModelStatus || {};
        const heading = getElement("ai-model-status");
        const details = getElement("ai-model-details");
        const ready = (
            status.status === "available" &&
            status.model_available === true
        );
        const modelName = safeValue(status.configured_model, "Not configured");

        if (heading) {
            heading.textContent = ready
                ? `Ready · ${modelName}`
                : `Unavailable · ${modelName}`;
            heading.className = ready
                ? "ai-model-status ready"
                : "ai-model-status unavailable";
        }

        if (details) {
            const classifier = status.models?.optional_advisory_classifier;
            const classifierStatus = classifier?.status || "not reported";
            details.textContent = ready
                ? `Local Ollama is available. The app uses this base model for candidate-rule generation. Optional SmolLM2 classifier: ${classifierStatus}. Generated rules require review and are not activated as alerts.`
                : safeValue(
                    status.message,
                    status.status === "available"
                        ? "The configured model is not installed in Ollama."
                        : "Start local Ollama and verify the configured model."
                );
        }

        const ollamaBadge = getElement("ollama-model-status-badge");
        if (ollamaBadge) {
            ollamaBadge.textContent = ready
                ? "Available · operational"
                : "Unavailable · check Ollama";
            ollamaBadge.className = ready
                ? "status-badge status-operational"
                : "status-badge status-optional";
        }

        const classifier = status.models?.optional_advisory_classifier;
        const classifierBadge = getElement("smollm2-model-status-badge");
        if (classifierBadge) {
            const classifierStatus = String(
                classifier?.status || "not reported"
            ).replaceAll("_", " ");
            classifierBadge.textContent = classifier?.enabled
                ? `Enabled · ${classifierStatus}`
                : "Disabled · advisory only";
            classifierBadge.className = classifier?.status === "configured_not_loaded"
                ? "status-badge status-optional"
                : classifier?.status === "scored" ||
                    classifier?.status === "configured_not_loaded"
                    ? "status-badge status-operational"
                    : "status-badge status-offline";
        }

        const message = getElement("ai-workflow-message");
        if (message && state.aiWorkflowMessage) {
            message.textContent = state.aiWorkflowMessage.text;
            message.className = (
                `dashboard-message show ${state.aiWorkflowMessage.status}`
            ).trim();
        }
    }

    function renderAIRules() {
        const query = String(state.rulesFilter.query || "").toLowerCase().trim();
        const statusFilter = String(state.rulesFilter.status || "").toLowerCase();

        const filteredRules = state.rules.filter((rule) => {
            const attackRun = state.attacks.find(
                (run) => String(run.id) === String(rule.attack_run_id)
            );
            const attackName = (
                attackRun && attackRun.attack_name
                    ? attackRun.attack_name
                    : rule.attack_name
            ) || "";
            const ruleName = String(rule.rule_name || "").toLowerCase();
            const attackNameLower = String(attackName).toLowerCase();
            const technique = String(rule.technique_name || "").toLowerCase();
            const model = String(rule.model_name || "").toLowerCase();

            const matchesQuery = query === "" ||
                ruleName.includes(query) ||
                attackNameLower.includes(query) ||
                technique.includes(query) ||
                model.includes(query) ||
                String(rule.id).includes(query) ||
                String(rule.generated_by || "").toLowerCase().includes(query);

            const matchesStatus = statusFilter === "" ||
                String(rule.status || "").toLowerCase() === statusFilter;

            return matchesQuery && matchesStatus;
        });

        setText(
            "rules-total",
            sourceError("rules") ? "—" : state.rules.length
        );
        setText(
            "rules-candidate",
            sourceError("rules") ? "—" : filteredRules.filter(
                (rule) => String(rule.status || "").toLowerCase() === "candidate"
            ).length
        );
        setText(
            "rules-approved",
            sourceError("rules") ? "—" : filteredRules.filter(
                (rule) => String(rule.status || "").toLowerCase() === "approved"
            ).length
        );

        const validationByRule = new Map();
        state.rules.forEach((rule) => {
            const analysis = rule.analysis_result || {};
            const validation = analysis.rule_validation;
            if (validation && validation.splunk_syntax_verified) {
                validationByRule.set(Number(rule.id), {
                    matched: validation.sample_event_matched,
                    verified: validation.splunk_syntax_verified === true
                });
            }
        });

        renderTable(
            "ai-rules-table",
            filteredRules,
            [
                { key: "id" },
                { key: "rule_name" },
                {
                    render: (item) => {
                        const attackRun = state.attacks.find(
                            (run) =>
                                String(run.id) ===
                                String(item.attack_run_id)
                        );
                        return safeValue(
                            attackRun && attackRun.attack_name
                                ? attackRun.attack_name
                                : item.attack_name,
                            "—"
                        );
                    }
                },
                { key: "rule_type" },
                { key: "generated_by" },
                { key: "model_name" },

                {
                    render: (item) => {
                        const status = String(item.status || "").toLowerCase();
                        const badge = createStatusElement(item.status);
                        const validation = validationByRule.get(Number(item.id));
                        if (validation && validation.verified) {
                            const dot = document.createElement("span");
                            dot.className = "status-dot status-dot-verified";
                            dot.title =
                                validation.matched === true
                                    ? "Splunk validated — source event matched"
                                    : "Splunk validated — no source match";
                            badge.appendChild(document.createTextNode(" "));
                            badge.appendChild(dot);
                        }
                        return badge;
                    }
                },

                {
                    render: (item) =>
                        formatDate(item.created_at)
                },

                {
                    render: (item) => {
                        const status = String(item.status || "").toLowerCase();
                        const container = document.createElement("div");
                        container.className = "rule-actions";

                        const approve = document.createElement("button");
                        approve.type = "button";
                        approve.className = "text-button";
                        approve.dataset.approveAiRule = item.id;
                        approve.disabled = state.updatingRuleIds.has(Number(item.id));
                        approve.textContent = status === "approved"
                            ? "Approved"
                            : "Approve";
                        approve.title = status === "approved"
                            ? "This rule is already approved"
                            : "Mark this rule as approved";

                        const reject = document.createElement("button");
                        reject.type = "button";
                        reject.className = "text-button";
                        reject.dataset.rejectAiRule = item.id;
                        reject.disabled = state.updatingRuleIds.has(Number(item.id));
                        reject.textContent = status === "rejected"
                            ? "Rejected"
                            : "Reject";
                        reject.title = status === "rejected"
                            ? "This rule is already rejected"
                            : "Mark this rule as rejected";

                        const archive = document.createElement("button");
                        archive.type = "button";
                        archive.className = "text-button";
                        archive.dataset.archiveAiRule = item.id;
                        archive.disabled = state.updatingRuleIds.has(Number(item.id));
                        archive.textContent = status === "archived"
                            ? "Archived"
                            : "Archive";
                        archive.title = status === "archived"
                            ? "This rule is already archived"
                            : "Archive this rule";

                        if (status === "candidate") {
                            container.append(approve, reject, archive);
                        } else if (status === "approved") {
                            container.append(archive);
                        } else if (status === "rejected") {
                            container.append(archive);
                        } else {
                            container.append(approve);
                        }

                        return container;
                    }
                }
            ],
            emptyMessage(
                "rules",
                query || statusFilter
                    ? "No AI detection rules match your filters."
                    : "No AI detection rules available."
            )
        );

        // Add a selectable rule detail action to each row.
        const tbody = getElement("ai-rules-table");

        if (tbody) {
            Array.from(tbody.rows).forEach((row, index) => {
                const rule = filteredRules[index];

                if (!rule) return;

                row.dataset.ruleId = rule.id;
                row.style.cursor = "pointer";
                row.title = "Select to view rule details";
            });
        }

        const selectedRule = filteredRules.find(
            (rule) => String(rule.id) === String(state.selectedRuleId)
        );
        showRuleDetail(selectedRule || null);

    }

    function setupRuleLifecycleActions() {
        const tbody = getElement("ai-rules-table");
        if (!tbody) return;

        tbody.addEventListener("click", async (event) => {
            const approveButton = event.target.closest("[data-approve-ai-rule]");
            if (approveButton) {
                const ruleId = Number(approveButton.dataset.approveAiRule);
                if (!Number.isSafeInteger(ruleId) || ruleId <= 0) return;
                await updateRuleStatus(ruleId, "approved");
                return;
            }

            const rejectButton = event.target.closest("[data-reject-ai-rule]");
            if (rejectButton) {
                const ruleId = Number(rejectButton.dataset.rejectAiRule);
                if (!Number.isSafeInteger(ruleId) || ruleId <= 0) return;
                await updateRuleStatus(ruleId, "rejected");
                return;
            }

            const archiveButton = event.target.closest("[data-archive-ai-rule]");
            if (archiveButton) {
                const ruleId = Number(archiveButton.dataset.archiveAiRule);
                if (!Number.isSafeInteger(ruleId) || ruleId <= 0) return;
                await updateRuleStatus(ruleId, "archived");
                return;
            }
        });
    }

    async function updateRuleStatus(ruleId, newStatus) {
        const rule = state.rules.find((r) => Number(r.id) === ruleId);
        if (!rule) return;

        state.updatingRuleIds.add(ruleId);
        setAIWorkflowMessage(
            `Updating rule #${ruleId} to ${newStatus}...`,
            "loading"
        );
        renderAIRules();

        try {
            await window.API.updateAIRule(ruleId, { status: newStatus });
            await refreshDashboard();
            setAIWorkflowMessage(
                `Rule #${ruleId} is now ${newStatus}.`,
                "success"
            );
        } catch (error) {
            setAIWorkflowMessage(
                `Failed to update rule #${ruleId}: ${error.message}`,
                "error"
            );
        } finally {
            state.updatingRuleIds.delete(ruleId);
            renderAIRules();
        }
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

        const attackRun = state.attacks.find(
            (item) => String(item.id) === String(rule.attack_run_id)
        );
        if (attackRun) {
            fields.push(
                ["Technique", `${attackRun.technique_id} · ${safeValue(attackRun.technique_name)}`],
                ["Attack Name", safeValue(rule.attack_name || attackRun.attack_name)],
                ["Test Name", safeValue(attackRun.test_name)]
            );
        } else if (rule.attack_name) {
            fields.push(
                ["Technique", `${safeValue(rule.technique_id)} · ${safeValue(rule.technique_name)}`],
                ["Attack Name", safeValue(rule.attack_name)],
                ["Test Name", "—"]
            );
        }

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

        // Rule lifecycle actions
        const status = String(rule.status || "").toLowerCase();
        const actionsHeading = document.createElement("strong");
        actionsHeading.textContent = "Rule status";
        content.appendChild(actionsHeading);

        const actions = document.createElement("div");
        actions.className = "rule-actions";

        if (status === "candidate") {
            const approve = document.createElement("button");
            approve.type = "button";
            approve.className = "text-button";
            approve.dataset.approveAiRule = rule.id;
            approve.disabled = state.updatingRuleIds.has(Number(rule.id));
            approve.textContent = "Approve rule";
            actions.appendChild(approve);

            const reject = document.createElement("button");
            reject.type = "button";
            reject.className = "text-button";
            reject.dataset.rejectAiRule = rule.id;
            reject.disabled = state.updatingRuleIds.has(Number(rule.id));
            reject.textContent = "Reject rule";
            actions.appendChild(reject);

            const archive = document.createElement("button");
            archive.type = "button";
            archive.className = "text-button";
            archive.dataset.archiveAiRule = rule.id;
            archive.disabled = state.updatingRuleIds.has(Number(rule.id));
            archive.textContent = "Archive rule";
            actions.appendChild(archive);
        } else if (status === "approved" || status === "rejected") {
            const archive = document.createElement("button");
            archive.type = "button";
            archive.className = "text-button";
            archive.dataset.archiveAiRule = rule.id;
            archive.disabled = state.updatingRuleIds.has(Number(rule.id));
            archive.textContent = "Archive rule";
            actions.appendChild(archive);

            if (status === "approved") {
                const reject = document.createElement("button");
                reject.type = "button";
                reject.className = "text-button";
                reject.dataset.rejectAiRule = rule.id;
                reject.disabled = state.updatingRuleIds.has(Number(rule.id));
                reject.textContent = "Mark as rejected";
                actions.appendChild(reject);
            } else {
                const approve = document.createElement("button");
                approve.type = "button";
                approve.className = "text-button";
                approve.dataset.approveAiRule = rule.id;
                approve.disabled = state.updatingRuleIds.has(Number(rule.id));
                approve.textContent = "Mark as approved";
                actions.appendChild(approve);
            }
        } else {
            const approve = document.createElement("button");
            approve.type = "button";
            approve.className = "text-button";
            approve.dataset.approveAiRule = rule.id;
            approve.disabled = state.updatingRuleIds.has(Number(rule.id));
            approve.textContent = "Mark as approved";
            actions.appendChild(approve);
        }
        content.appendChild(actions);

        // Evaluation link
        const evalSection = document.createElement("div");
        const evalHeading = document.createElement("strong");
        evalHeading.textContent = "Evaluation results";
        evalSection.appendChild(evalHeading);

        const evalsForRule = state.evaluations.filter(
            (evaluation) => String(evaluation.ai_rule_id) === String(rule.id)
        );

        if (evalsForRule.length === 0) {
            const note = document.createElement("p");
            note.textContent =
                "Not evaluated: AI analysis creates a rule candidate; it does not run a held-out Splunk evaluation.";
            evalSection.appendChild(note);
        } else {
            const table = document.createElement("table");
            table.className = "detail-table";
            const thead = document.createElement("thead");
            const headerRow = document.createElement("tr");
            ["Eval ID", "Status", "Detection Rate", "False Positive Rate", "Time to Detect", "Evaluated At"]
                .forEach((label) => {
                    const th = document.createElement("th");
                    th.textContent = label;
                    headerRow.appendChild(th);
                });
            thead.appendChild(headerRow);
            table.appendChild(thead);

            const tbody = document.createElement("tbody");
            evalsForRule.forEach((evaluation) => {
                const row = document.createElement("tr");
                [
                    evaluation.id,
                    evaluation.evaluation_status,
                    evaluation.detection_rate != null
                        ? `${(Number(evaluation.detection_rate) * 100).toFixed(2)}%`
                        : "—",
                    evaluation.false_positive_rate != null
                        ? `${(Number(evaluation.false_positive_rate) * 100).toFixed(2)}%`
                        : "—",
                    evaluation.time_to_detect != null
                        ? `${evaluation.time_to_detect} ms`
                        : "—",
                    formatDate(evaluation.evaluated_at || evaluation.created_at)
                ].forEach((value) => {
                    const cell = document.createElement("td");
                    cell.textContent = safeValue(value);
                    row.appendChild(cell);
                });
                tbody.appendChild(row);
            });
            table.appendChild(tbody);
            evalSection.appendChild(table);
        }
        content.appendChild(evalSection);

        const analysis = rule.analysis_result || {};
        if (analysis.detected !== undefined) {
            const classification = document.createElement("div");
            const heading = document.createElement("strong");
            const paragraph = document.createElement("p");
            heading.textContent = "AI analysis";
            paragraph.textContent = [
                `Detected: ${analysis.detected ? "yes" : "no"}`,
                `Severity: ${safeValue(analysis.severity)}`,
                `Explanation: ${safeValue(analysis.explanation)}`,
                `Remediation: ${safeValue(analysis.remediation)}`
            ].join(" · ");
            classification.append(heading, paragraph);
            content.appendChild(classification);
        }

        const classifier = analysis.classifier;
        if (classifier && classifier.status) {
            const classifierBlock = document.createElement("div");
            const heading = document.createElement("strong");
            const paragraph = document.createElement("p");
            heading.textContent = "Optional advisory classifier";
            paragraph.textContent = classifier.prediction
                ? `${classifier.status}: ${classifier.prediction.category} · ${classifier.prediction.severity}. Requires human review.`
                : `${classifier.status}${classifier.error_code
                    ? ` (${classifier.error_code})`
                    : ""}. Requires human review.`;
            classifierBlock.append(heading, paragraph);
            content.appendChild(classifierBlock);
        }

        const validation = analysis.rule_validation;
        if (validation) {
            const validationBlock = document.createElement("div");
            const heading = document.createElement("strong");
            const paragraph = document.createElement("p");
            heading.textContent = "Splunk rule validation";
            paragraph.textContent = validation.splunk_syntax_verified
                ? `Search accepted by Splunk. Source event match: ${
                    validation.sample_event_matched === true
                        ? "yes"
                        : validation.sample_event_matched === false
                            ? "no"
                            : "not confirmed"
                }.`
                : "Candidate only. Run a read-only Splunk validation before review.";
            validationBlock.append(heading, paragraph);
            content.appendChild(validationBlock);

            if (validation.valid === true && rule.source_log_sample_id) {
                const button = document.createElement("button");
                button.type = "button";
                button.className = "text-button";
                button.dataset.validateAiRule = rule.id;
                button.disabled = state.validatingRuleIds.has(Number(rule.id));
                button.textContent = validation.splunk_syntax_verified
                    ? "Recheck in Splunk"
                    : state.validatingRuleIds.has(Number(rule.id))
                        ? "Validating in Splunk..."
                        : "Validate read-only search in Splunk";
                content.appendChild(button);
            }
        }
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
            "splunk_rest_attack_run_window_holdout" &&
        item.evaluation_details?.evaluation_scope ===
            "attack_run_grouped_train_test" &&
        item.evaluation_details?.generalization_claim === false;
    const metric = (item, key) => {
        const value = item.evaluation_details?.metrics?.[key];
        return hasComputedMetrics(item) &&
            typeof value === "number" &&
            Number.isFinite(value)
            ? formatPercentage(value)
            : "Not measured";
    };
    const independentGroups = (item) => {
        const details = item.evaluation_details || {};
        const windows = details.windows;
        const split = details.train_test_split || {};
        if (
            !hasComputedMetrics(item) ||
            !Array.isArray(windows) ||
            windows.length === 0 ||
            !Array.isArray(split.train_attack_run_ids)
        ) {
            return "Unavailable";
        }

        const testLabels = new Map();
        windows.forEach((window) => {
            if (window.attack_run_id === null || window.attack_run_id === undefined) {
                return;
            }
            if (window.label === "attack" || window.label === "benign") {
                const runId = String(window.attack_run_id);
                if (!testLabels.has(runId)) {
                    testLabels.set(runId, new Set());
                }
                testLabels.get(runId).add(window.label);
            }
        });

        const labelsByRun = new Map();
        if (Array.isArray(details.labels)) {
            details.labels.forEach((label) => {
                if (
                    label.attack_run_id === null ||
                    label.attack_run_id === undefined ||
                    typeof label.is_positive !== "boolean"
                ) {
                    return;
                }
                const runId = String(label.attack_run_id);
                if (!labelsByRun.has(runId)) labelsByRun.set(runId, new Set());
                labelsByRun.get(runId).add(label.is_positive);
            });
        }

        const trainRunIds = new Set(
            split.train_attack_run_ids.map(String)
        );
        let trainAttackCount = 0;
        let trainBenignCount = 0;
        let trainCountsAvailable = trainRunIds.size > 0;
        trainRunIds.forEach((runId) => {
            const labels = labelsByRun.get(runId);
            if (!labels || labels.size !== 1) {
                trainCountsAvailable = false;
                return;
            }
            if (labels.has(true)) {
                trainAttackCount += 1;
            } else {
                trainBenignCount += 1;
            }
        });

        const testRunIds = Array.isArray(split.test_attack_run_ids)
            ? new Set(split.test_attack_run_ids.map(String))
            : null;
        const testCountsAvailable = testRunIds !== null &&
            testRunIds.size === testLabels.size &&
            Array.from(testRunIds).every((runId) =>
                testLabels.has(runId) &&
                testLabels.get(runId).size === 1
            );
        const testRunLabels = Array.from(testLabels.values())
            .flatMap((labels) => Array.from(labels));
        const testAttackCount = testRunLabels
            .filter((label) => label === "attack").length;
        const testBenignCount = testRunLabels
            .filter((label) => label === "benign").length;
        const testSummary = testCountsAvailable
            ? `${testAttackCount} attack / ${testBenignCount} benign`
            : "counts unavailable";
        const trainSummary = trainCountsAvailable
            ? `${trainAttackCount} attack / ${trainBenignCount} benign`
            : "class counts unavailable";
        return `Test: ${testSummary}; train: ${trainSummary}`;
    };
    const modelSource = (item) => {
        const rule = state.rules.find(
            (candidate) => String(candidate.id) === String(item.ai_rule_id)
        );
        if (!rule) return "Rule/model attribution unavailable";
        return [
            safeValue(rule.generated_by, "Source unavailable"),
            rule.model_name || null
        ].filter(Boolean).join(" · ");
    };
    const datasetLimitations = (item) => {
        const details = item.evaluation_details || {};
        const parts = [];
        if (details.generalization_claim === false) {
            parts.push("Exploratory; no generalization claim");
        } else if (details.generalization_claim === true) {
            parts.push("Generalization claim recorded");
        } else {
            parts.push("Generalization scope unavailable");
        }
        if (details.evaluation_scope) {
            parts.push(String(details.evaluation_scope).replace(/_/g, " "));
        }
        if (details.actual_lab_events === true) {
            parts.push("Actual lab events");
        }
        return parts.join("; ");
    };
    const evaluationDisplayStatus = (item) => {
        const status = String(item.evaluation_status || "").toLowerCase();
        if (status === "completed" && !item.evaluated_at) {
            return statusBadge("Completion unverified");
        }
        if (status !== "completed") {
            return createStatusElement(item.evaluation_status || "Unverified");
        }
        const metrics = item.evaluation_details?.metrics || {};
        const hasMetric = [
            "precision",
            "recall",
            "f1_score",
            "false_positive_rate",
            "accuracy"
        ].some((key) =>
            typeof metrics[key] === "number" &&
            Number.isFinite(metrics[key])
        );
        const hasWindows = Array.isArray(item.evaluation_details?.windows)
            && item.evaluation_details.windows.length > 0;
        return statusBadge(
            hasComputedMetrics(item) && hasMetric && hasWindows
                ? "Exploratory metrics computed"
                : "Metrics unavailable"
        );
    };

    setText(
        "evaluation-total",
        sourceError("evaluations") ? "—" : state.evaluations.length
    );
    setText(
        "evaluation-completed",
        sourceError("evaluations") ? "—" : completed.length
    );
    setText(
        "comparison-total",
        sourceError("comparisons") ? "—" : state.comparisons.length
    );

    renderAIEventOutcomes();

    renderTable(
        "evaluations-table",
        state.evaluations,
        [
            { key: "id" },
            { render: modelSource },
            { render: independentGroups },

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
                render: (item) => metric(item, "false_positive_rate")
            },

            {
                render: (item) => metric(item, "accuracy")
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

            { render: datasetLimitations },

            { render: evaluationDisplayStatus }
        ],
        emptyMessage(
            "evaluations",
            "No evaluation records available."
        )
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
        emptyMessage(
            "comparisons",
            "No baseline comparison records available."
        )
    );

    renderPerTechniqueBaselineComparisons();
    renderLabeledEvaluationAction();
}

function isSplunkValidatedRule(rule) {
    return window.DashboardEvidence?.isSplunkValidatedRule(rule) === true;
}

function renderLabeledEvaluationAction() {
    const select = getElement("evaluation-rule-select");
    const button = getElement("run-labeled-evaluation");
    const status = getElement("evaluation-run-status");
    const guidance = getElement("evaluation-evidence-guidance");
    const guidanceContent = getElement(
        "evaluation-evidence-guidance-content"
    );
    if (!select || !button || !status) return;

    const unavailableResource = [
        "systems",
        "rules",
        "attacks",
        "logs"
    ].find((resource) => sourceError(resource));
    if (unavailableResource) {
        select.replaceChildren();
        button.disabled = true;
        status.textContent =
            `Evaluation unavailable: ${unavailableResource} data could not be loaded.`;
        if (guidance) guidance.hidden = true;
        const validationButton = getElement(
            "validate-selected-rule"
        );
        if (validationButton) validationButton.hidden = true;
        return;
    }

    const evaluationRules =
        window.DashboardEvidence?.buildEvaluationRuleOptions({
            rules: state.rules,
            attackRuns: state.attacks,
            systems: state.systems
        }) || [];
    const previousEntry = evaluationRules.find(
        ({ rule }) => String(rule.id) === state.evaluationSelectedRuleId
    );
    const userSelectedEntry = evaluationRules.find(
        ({ rule }) => String(rule.id) === state.evaluationUserSelectedRuleId
    );
    const isReachable = (entry) =>
        String(entry?.system?.connectivity_status || "").toLowerCase()
            === "reachable";
    const recommendedEntry = evaluationRules.find(isReachable) ||
        evaluationRules[0];
    const selectedOption = userSelectedEntry ||
        (isReachable(previousEntry) ? previousEntry : recommendedEntry);
    select.replaceChildren();
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = evaluationRules.length
        ? "Select an AI rule"
        : "No mapped SPL rules";
    select.appendChild(placeholder);

    evaluationRules.forEach(({ rule, system, validationReady }) => {
        const option = document.createElement("option");
        option.value = String(rule.id);
        const validationState = validationReady
            ? "validated"
            : "validation required";
        const target = system
            ? `${system.name} (${system.ip_address || "IP unavailable"})`
                + (
                    String(system.connectivity_status || "").toLowerCase()
                        === "reachable"
                        ? ""
                        : " · currently unreachable"
                )
            : "system unavailable";
        option.textContent =
            `#${rule.id} · ${rule.rule_name} (${rule.technique_id}) · ` +
            `${target} · ${validationState}`;
        select.appendChild(option);
    });

    select.value = selectedOption ? String(selectedOption.rule.id) : "";
    state.evaluationSelectedRuleId = select.value || null;
    if (!userSelectedEntry) {
        state.evaluationUserSelectedRuleId = null;
    }
    select.disabled = evaluationRules.length === 0 ||
        state.evaluatingRuleId !== null;

    const selectedEntry = evaluationRules.find(
        ({ rule }) => String(rule.id) === select.value
    );
    const selectedRule = selectedEntry?.rule;
    const validationReady = selectedEntry?.validationReady === true;
    const validationInProgress = selectedRule &&
        state.validatingRuleIds.has(Number(selectedRule.id));
    const validationButton = getElement("validate-selected-rule");
    if (validationButton) {
        validationButton.hidden = !selectedRule || validationReady;
        validationButton.disabled = state.evaluatingRuleId !== null ||
            validationInProgress;
        validationButton.textContent = validationInProgress
            ? "Validating selected rule in Splunk..."
            : "Validate selected rule in Splunk";
    }
    select.disabled = evaluationRules.length === 0 ||
        state.evaluatingRuleId !== null ||
        Boolean(validationInProgress);
    const dataset = selectedRule && validationReady
        ? window.DashboardEvidence?.buildLabeledEvaluationDataset({
            rule: selectedRule,
            attackRuns: state.attacks,
            logs: state.logs,
            systems: state.systems
        })
        : null;
    renderEvaluationEvidenceGuidance(
        selectedRule,
        dataset,
        guidance,
        guidanceContent,
        validationReady
    );
    if (!selectedRule) {
        status.textContent = state.evaluationRunFeedback ||
            (state.rules.length
                ? "No mapped SPL rule is available for evaluation."
                : "No AI rules are available.");
    } else if (!validationReady) {
        status.textContent = state.evaluationRunFeedback ||
            `Rule #${selectedRule.id} must pass Splunk syntax and source-event validation before evaluation.`;
    } else {
        status.textContent = state.evaluationRunFeedback ||
            dataset?.message ||
            "Evaluation readiness is unavailable. Reload the page.";
    }
    button.disabled = state.evaluatingRuleId !== null ||
        !validationReady ||
        !dataset?.ready;
}

function renderEvaluationEvidenceGuidance(
    rule,
    dataset,
    guidance,
    content,
    validationReady
) {
    if (!guidance || !content) return;
    content.replaceChildren();
    if (!rule) {
        guidance.hidden = true;
        guidance.open = false;
        return;
    }

    if (!validationReady) {
        const validationNote = document.createElement("p");
        validationNote.textContent =
            "Click Validate selected rule in Splunk above. This runs read-only syntax and source-event checks; evaluation stays disabled until both pass.";
        content.appendChild(validationNote);
        guidance.hidden = false;
        guidance.open = true;
        return;
    }

    if (!dataset || dataset.ready || !dataset.system_id) {
        guidance.hidden = true;
        guidance.open = false;
        return;
    }

    const attackNeeded = Math.max(
        0,
        MIN_EVALUATION_RUNS_PER_LABEL - dataset.attack_run_count
    );
    const benignNeeded = Math.max(
        0,
        MIN_EVALUATION_RUNS_PER_LABEL - dataset.benign_run_count
    );
    const target = [
        dataset.system_name || `System ${dataset.system_id}`,
        dataset.system_ip || null,
        dataset.host || null,
        dataset.source || null
    ].filter(Boolean).join(" · ");
    const summary = document.createElement("p");
    summary.textContent =
        `For ${dataset.technique_id} on ${target}, collect ` +
        `${attackNeeded} more same-technique attack run(s) and ` +
        `${benignNeeded} benign run(s). Runs must use this same lab system, ` +
        "host, and journal source.";
    content.appendChild(summary);

    if (attackNeeded > 0) {
        const attackNote = document.createElement("p");
        attackNote.textContent =
            "Run the same mapped simulation on this target again; unrelated techniques do not count.";
        content.appendChild(attackNote);
    }

    if (benignNeeded === 0) {
        guidance.hidden = false;
        return;
    }

    if (!["192.168.56.30", "192.168.56.34"].includes(dataset.system_ip)) {
        const targetNote = document.createElement("p");
        targetNote.textContent =
            "The benign-workload collector supports only the legacy target at 192.168.56.30 and verified managed target05 at 192.168.56.34. Its records cannot be mixed with this rule's target.";
        content.appendChild(targetNote);
        guidance.hidden = false;
        return;
    }

    const benignNote = document.createElement("p");
    benignNote.textContent = dataset.system_ip === "192.168.56.34"
        ? `From the repository root, run the command below ${benignNeeded} time(s). Each invocation records one separate benign run. For target05, the script verifies the registered VM UUID, running state, hostname, address, and SSH service; it does not start a stopped VM.`
        : `From the repository root, run the command below ${benignNeeded} time(s). Each invocation records one separate benign run; use the configured backend environment and Vagrant lab.`;
    content.appendChild(benignNote);
    const command = document.createElement("code");
    command.textContent = String.raw`python backend\scripts\benign_admin_workload.py --system-id ${dataset.system_id} --duration-seconds 90 --sessions 3 --minimum-events 1`;
    content.appendChild(command);
    guidance.hidden = false;
    guidance.open = true;
}

async function validateAIRuleInSplunk(ruleId) {
    if (
        !Number.isSafeInteger(ruleId) ||
        ruleId <= 0 ||
        state.validatingRuleIds.has(ruleId)
    ) {
        return;
    }

    const isEvaluationSelection =
        String(state.evaluationSelectedRuleId) === String(ruleId);
    state.selectedRuleId = ruleId;
    state.validatingRuleIds.add(ruleId);
    state.evaluationRunFeedback =
        isEvaluationSelection
            ? `Validating rule #${ruleId} with a read-only Splunk search...`
            : null;
    setAIWorkflowMessage(
        `Validating candidate rule #${ruleId} with a read-only Splunk search...`,
        "loading"
    );
    renderLabeledEvaluationAction();

    try {
        const response = await window.API.validateAIRule(ruleId);
        await refreshDashboard();
        const validation = response.validation?.rule_validation;
        const matched = validation?.sample_event_matched;
        const queryUpdated = validation?.query_updated === true;
        setAIWorkflowMessage(
            matched === true
                ? queryUpdated
                    ? `Rule #${ruleId} was updated to the run-linked journal source and matched its exact source event. It remains a candidate for human review.`
                    : `Rule #${ruleId} was accepted by Splunk and matched its exact source event. It remains a candidate for human review.`
                : matched === false
                    ? `Rule #${ruleId} was accepted by Splunk but did not confirm a match to its exact source event. It remains a candidate.`
                    : `Rule #${ruleId} was accepted by Splunk; exact source-event matching was not confirmed. It remains a candidate.`,
            matched === false ? "error" : "success"
        );
        if (isEvaluationSelection) {
            state.evaluationRunFeedback = matched === false
                ? `Rule #${ruleId} did not match its exact source event; evaluation remains unavailable.`
                : matched !== true
                    ? `Rule #${ruleId} passed Splunk syntax, but source-event matching was not confirmed.`
                    : null;
        }
    } catch (error) {
        const message =
            `Splunk validation failed for rule #${ruleId}: ${error.message}`;
        setAIWorkflowMessage(message, "error");
        if (isEvaluationSelection) {
            state.evaluationRunFeedback = message;
        }
    } finally {
        state.validatingRuleIds.delete(ruleId);
        renderAIModelStatus();
        const selectedRule = state.rules.find(
            (rule) => Number(rule.id) === ruleId
        );
        if (selectedRule) showRuleDetail(selectedRule);
        renderLabeledEvaluationAction();
    }
}

async function runLabeledEvaluation() {
    if (state.evaluatingRuleId !== null) return;
    const select = getElement("evaluation-rule-select");
    const rule = state.rules.find(
        (item) => String(item.id) === select?.value
    );
    const buildDataset =
        window.DashboardEvidence?.buildLabeledEvaluationDataset;
    if (!rule || typeof buildDataset !== "function") {
        state.evaluationRunFeedback =
            "Evaluation could not start because the selected rule or dataset builder is unavailable.";
        renderLabeledEvaluationAction();
        return;
    }
    if (!isSplunkValidatedRule(rule)) {
        state.evaluationRunFeedback =
            `Rule #${rule.id} must pass Splunk syntax and source-event validation before evaluation.`;
        renderLabeledEvaluationAction();
        return;
    }

    const dataset = buildDataset({
        rule,
        attackRuns: state.attacks,
        logs: state.logs,
        systems: state.systems
    });
    if (!dataset.ready) {
        state.evaluationRunFeedback = dataset.message;
        renderLabeledEvaluationAction();
        return;
    }

    const confirmed = window.confirm(
        `Run a held-out evaluation for "${rule.rule_name}"? ` +
        "This runs read-only Splunk searches and stores the results."
    );
    if (!confirmed) return;

    state.evaluatingRuleId = String(rule.id);
    state.evaluationRunFeedback = "Running evaluation...";
    renderLabeledEvaluationAction();
    try {
        const response = await window.API.runLabeledEvaluation(
            Number(rule.id),
            dataset.events
        );
        const evaluationId = response.evaluation?.id;
        state.evaluationRunFeedback = Number.isInteger(evaluationId)
            ? `Evaluation #${evaluationId} completed.`
            : "Evaluation completed.";
        await loadAllData();
        renderDashboard();
    } catch (error) {
        console.error("Could not run labeled evaluation:", error);
        state.evaluationRunFeedback =
            `Evaluation failed: ${error.message}`;
    } finally {
        state.evaluatingRuleId = null;
        renderLabeledEvaluationAction();
    }
}

function renderAIEventOutcomes() {
    const unavailableResource = ["rules", "attacks", "logs"].find(
        (resource) => sourceError(resource)
    );
    const readinessMessage = getElement(
        "evaluation-readiness-message"
    );
    const workflowMessage = getElement(
        "evaluation-workflow-explanation"
    );
    if (unavailableResource) {
        if (readinessMessage) {
            readinessMessage.textContent =
                `Run-linked readiness is unavailable because ${unavailableResource} could not be loaded.`;
        }
        renderTable(
            "ai-event-outcomes-table",
            [],
            Array(8).fill({}),
            emptyMessage(
                unavailableResource,
                "Run-linked AI outcomes are unavailable."
            )
        );
        return;
    }

    const evidence = window.DashboardEvidence;
    if (
        typeof evidence?.buildAIEventOutcomes !== "function" ||
        typeof evidence?.summarizeEvaluationReadiness !== "function"
    ) {
        if (readinessMessage) {
            readinessMessage.textContent =
                "The AI outcome view needs newer dashboard files. Reload the page; other dashboard sections can still load.";
        }
        renderTable(
            "ai-event-outcomes-table",
            [],
            Array(8).fill({}),
            "Reload the page to update the AI outcome view."
        );
        return;
    }

    const outcomes = evidence.buildAIEventOutcomes({
        rules: state.rules,
        attackRuns: state.attacks,
        logs: state.logs
    });
    const readiness = evidence.summarizeEvaluationReadiness({
        rules: state.rules,
        attackRuns: state.attacks,
        logs: state.logs
    });

    if (readinessMessage) {
        const readinessState = readiness.minimum_counts_met
            ? "Minimum run-group counts are present, but each rule still needs "
                + "matching host, journal-source, and provenance validation."
            : "Formal grouped evaluation is not ready: "
                + `the dashboard currently finds ${readiness.verified_attack_run_groups} `
                + "verified attack-source run group(s) and "
                + `${readiness.benign_workload_run_groups} explicitly recorded benign-workload `
                + `run group(s). At least ${readiness.minimum_run_groups_per_class} independent `
                + "groups per class are required, on a compatible host and journal source. "
                + "A single matched event confirms pipeline behavior only; it is not a performance metric.";
        readinessMessage.textContent = readinessState;
    }

    if (workflowMessage) {
        const rulesCount = state.rules.length;
        const attackRunCount = state.attacks.length;
        const matchedRules = outcomes.filter(
            (item) => item.source_event_matched === true
        ).length;
        workflowMessage.textContent =
            `Live workflow: ${attackRunCount} attack/run record(s), ` +
            `${rulesCount} AI rule(s), and ${matchedRules} exact-source match(es). ` +
            "Running an attack adds run/log/recovery evidence; Ollama adds or updates a candidate rule; " +
            "SmolLM2 adds an advisory result only. Evaluation counts and metrics change only after " +
            "a formal held-out/labeled evaluation is created."
    }

    renderTable(
        "ai-event-outcomes-table",
        outcomes,
        [
            {
                render: (item) =>
                    `#${safeValue(item.id)} · ${safeValue(item.rule_name)}`
            },
            {
                render: (item) =>
                    item.run_id === null || item.run_id === undefined
                        ? "Run link unavailable"
                        : `#${item.run_id}`
            },
            {
                render: (item) => item.run
                    ? `${safeValue(item.run.technique_id)} · `
                        + `${safeValue(item.run.test_name || item.run.attack_name)}`
                    : "Run details unavailable"
            },
            {
                render: (item) => item.model_detected === null
                    ? "Not recorded"
                    : `${item.model_detected ? "Detected" : "Not detected"}`
                        + (item.severity ? ` · ${item.severity}` : "")
            },
            {
                render: (item) =>
                    item.syntax_verified ? "Verified" : "Not verified"
            },
            {
                render: (item) => {
                    if (item.source_event_matched === null) return "Not checked";
                    if (!item.source_event_matched) return "No match";
                    return item.matching_event_count === null
                        ? "Matched"
                        : `Matched (${item.matching_event_count})`;
                }
            },
            {
                render: (item) => safeValue(item.status, "Unavailable")
            },
            {
                render: (item) => formatDate(item.created_at)
            }
        ],
        "No AI rules are linked to analyzed log events yet. Analyze an eligible verified lab event from Logs to see its run-level outcome here."
    );
}

function renderPerTechniqueBaselineComparisons() {
    const records =
        window.DashboardEvidence.buildPerTechniqueBaselineComparisons({
            evaluations: state.evaluations,
            comparisons: state.comparisons,
            attackRuns: state.attacks,
            evidenceUnavailable: Boolean(
                sourceError("evaluations") ||
                sourceError("comparisons") ||
                sourceError("attacks")
            )
        });
    const formatMetric = window.DashboardEvidence.formatEvidenceMetric;
        const evidenceError =
            sourceError("evaluations") ||
            sourceError("comparisons") ||
            sourceError("attacks");

    renderTable(
        "technique-comparisons-table",
        records,
        [
            { render: (item) => `#${item.evaluation_id}` },
            {
                render: (item) =>
                    `${item.technique_id} - ${item.technique_name}`
            },
            { key: "baseline_label" },
            {
                render: (item) =>
                    `${item.run_support.attack_runs} attack / `
                    + `${item.run_support.benign_runs} benign`
            },
            {
                render: (item) =>
                    formatMetric(item.ai_recall, "percentage")
            },
            {
                render: (item) =>
                    formatMetric(item.baseline_recall, "percentage")
            },
            {
                render: (item) =>
                    formatMetric(
                        item.ai_false_positive_rate,
                        "percentage"
                    )
            },
            {
                render: (item) =>
                    formatMetric(
                        item.baseline_false_positive_rate,
                        "percentage"
                    )
            },
            {
                render: (item) =>
                    formatMetric(item.ai_delay_seconds, "seconds")
            },
            {
                render: (item) =>
                    formatMetric(item.baseline_delay_seconds, "seconds")
            }
        ],
        evidenceError
            ? `Unable to load per-technique evidence: ${evidenceError.message}`
            : "No paired per-technique baseline comparisons are recorded."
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

    setText(
        "response-total",
        sourceError("responses") ? "—" : state.responses.length
    );
    setText(
        "response-completed",
        sourceError("responses") ? "—" : completedResponses.length
    );
    setText(
        "recovery-total",
        sourceError("recoveries") ? "—" : state.recoveries.length
    );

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
                    statusBadge(
                        item.result_details?.approval_required === true
                            ? "Required"
                            : item.result_details?.approval_required === false
                                ? "Not required"
                                : "Unavailable",
                        "Approval requirement recorded by the response service."
                    )
            },

            {
                render: (item) => {
                    const details = item.result_details || {};
                    const status = String(
                        item.execution_status || ""
                    ).toLowerCase();
                    let label;
                    if (details.test_only === true) {
                        label = details.action_executed === true
                            ? "Test only; action executed"
                            : "Test only; not executed";
                    } else if (status === "suppressed") {
                        label = "Suppressed";
                    } else if (
                        status === "completed" &&
                        details.action_executed === true &&
                        item.executed_at
                    ) {
                        label = "Executed";
                    } else if (
                        status === "completed" ||
                        details.action_executed === true
                    ) {
                        label = "Execution unverified";
                    } else if (
                        details.approval_required === true &&
                        details.action_executed !== true
                    ) {
                        label = "Pending approval";
                    } else if (details.action_executed === false) {
                        label = "Not executed";
                    } else {
                        label = formatStatus(status || "Unavailable");
                    }
                    const reason = details.reason
                        ? `; ${safeValue(details.reason, "No reason recorded")}`
                        : "";
                    const statusDescription =
                        `Recorded execution status: ${safeValue(
                            item.execution_status,
                            "unavailable"
                        )}${reason}`;
                    return statusBadge(
                        label,
                        statusDescription
                    );
                }
            },

            {
                render: (item) =>
                    formatPercentage(item.confidence_score)
            },

            {
                render: (item) =>
                    formatDate(item.executed_at)
            }
        ],
        emptyMessage(
        "responses",
        "No auto-response records available."
        )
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
                render: (item) =>
                    item.snapshot_identifier || "—"
            },
            {
                render: (item) => {
                    const details = item.recovery_details || {};

                    if (details.snapshot_retained === true) {
                        return createStatusElement("Retained");
                    }

                    if (details.snapshot_retained === false) {
                        return statusBadge(
                            "Removed",
                            "The snapshot is no longer retained."
                        );
                    }

                    if (details.snapshot_creation_uncertain === true) {
                        return createStatusElement("Unverified");
                    }

                    return "—";
                }
            },

            {
                render: (item) => {
                    const details = item.recovery_details || {};

                    if (details.restoration_executed === false) {
                        if (details.cleanup_verified === true) {
                            return createStatusElement(
                                "VM state verified; no snapshot restore"
                            );
                        }

                        return createStatusElement(
                            details.snapshot_creation_uncertain === true
                                ? "VM recovery unverified"
                                : "Test record — not restored"
                        );
                    }

                    if (
                        details.restoration_executed === true &&
                        details.post_restore_verified === true &&
                        item.completed_at
                    ) {
                        return statusBadge(
                            "Post-restore verified",
                            "The target state was checked after snapshot restoration."
                        );
                    }

                    if (details.restoration_executed === true) {
                        return statusBadge(
                            details.post_restore_verified === false
                                ? "Post-restore verification failed"
                                : "Post-restore verification unavailable"
                        );
                    }

                    if (
                        String(item.recovery_status || "").toLowerCase()
                        === "failed"
                    ) {
                        return createStatusElement("Failed");
                    }

                    return statusBadge(
                        "Restoration unverified",
                        `Recorded recovery status: ${safeValue(item.recovery_status, "unavailable")}`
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
        emptyMessage(
            "recoveries",
            "No recovery records available."
        )
    );
}


    // --------------------------------------------------
    // Security logs
    // --------------------------------------------------

    function isPrivateLabIPv4(value) {
        const parts = String(value || "").split(".").map(Number);
        if (
            parts.length !== 4 ||
            parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)
        ) {
            return false;
        }
        return (
            parts[0] === 10 ||
            (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
            (parts[0] === 192 && parts[1] === 168)
        );
    }

    function isAIAnalysisEligible(item) {
        const parsedData = item.parsed_data || {};
        const journal = parsedData.journal_event;
        const testOnly = ["true", "1", "yes"].includes(
            String(parsedData.test_only || "").toLowerCase()
        );
        if (
            testOnly ||
            !String(item.source || "").startsWith("journald:") ||
            !journal ||
            typeof journal.MESSAGE !== "string" ||
            !journal.MESSAGE.trim() ||
            ![
                "native_systemd_journal",
                "controlled_lab_simulation",
                "controlled_lab_auditd"
            ].includes(parsedData.event_origin)
        ) {
            return false;
        }

        const unit = String(journal._SYSTEMD_UNIT || "");
        const supportedJournalSource =
            unit === "ssh.service" ||
            unit === "auditd" ||
            String(journal.SYSLOG_FACILITY || "") === "22" ||
            String(parsedData.event_origin || "") === "controlled_lab_simulation" ||
            String(parsedData.event_origin || "") === "controlled_lab_auditd";
        const run = state.attacks.find(
            (attack) => String(attack.id) === String(item.attack_run_id)
        );
        const system = run && state.systems.find(
            (candidate) => String(candidate.id) === String(run.system_id)
        );

        return Boolean(
            supportedJournalSource &&
            run &&
            String(run.execution_status).toLowerCase() === "completed" &&
            (
                String(run.evidence_status).toLowerCase() === "verified" ||
                String(run.evidence_status).toLowerCase() === "marker_only"
            ) &&
            system &&
            String(system.environment).toLowerCase() === "lab" &&
            isPrivateLabIPv4(system.ip_address)
        );
    }

    function createLogAIAction(item) {
        const existingRule = state.rules.find(
            (rule) => Number(rule.source_log_sample_id) === Number(item.id)
        );
        const container = document.createElement("div");
        container.className = "log-ai-actions";

        const advisory = item.parsed_data?.advisory_classifier;
        if (advisory) {
            const advisoryStatus = document.createElement("span");
            advisoryStatus.className = "status-badge";
            if (advisory.status === "scored") {
                const prediction = advisory.prediction || {};
                advisoryStatus.textContent =
                    `SmolLM2: ${prediction.category || "Scored"} · ${prediction.severity || "unknown"}`;
            } else {
                advisoryStatus.textContent =
                    `SmolLM2: ${String(advisory.status || "not scored").replaceAll("_", " ")}`;
            }
            container.append(advisoryStatus);
        }

        const button = document.createElement("button");
        button.type = "button";
        button.className = "text-button";

        if (existingRule) {
            button.textContent = "View AI rule";
            button.dataset.viewAiRule = existingRule.id;
            container.append(button);
            return container;
        }

        const eligible = isAIAnalysisEligible(item);
        const modelReady = (
            state.aiModelStatus?.status === "available" &&
            state.aiModelStatus?.model_available === true
        );
        const busy = state.analyzingLogIds.has(Number(item.id));
        button.disabled = !eligible || !modelReady || busy;
        button.textContent = busy
            ? "Analyzing..."
            : "Analyze with local AI";
        if (!eligible) {
            button.title =
                "Requires a completed verified lab run and supported journal evidence.";
        } else if (!modelReady) {
            button.title =
                "The configured local Ollama model is not ready.";
        } else {
            button.dataset.analyzeLogId = item.id;
        }
        container.append(button);

        if (eligible) {
            const advisoryButton = document.createElement("button");
            advisoryButton.type = "button";
            advisoryButton.className = "text-button";
            advisoryButton.textContent =
                state.classifyingLogIds.has(Number(item.id))
                    ? "Classifying..."
                    : "Run SmolLM2";
            advisoryButton.disabled =
                state.classifyingLogIds.has(Number(item.id));
            advisoryButton.dataset.classifyLogId = item.id;
            container.append(advisoryButton);
        }
        return container;
    }

    function renderLogs() {
        setText(
            "logs-total",
            sourceError("logs") ? "—" : state.logs.length
        );

        const attacksById = new Map(
            state.attacks.map((attack) => [String(attack.id), attack])
        );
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
                    render: (item) => {
                        const attack = attacksById.get(
                            String(item.attack_run_id)
                        );
                        return createFailureReasonElement(
                            attack?.failure_reason
                        );
                    }
                },

                {
                    render: (item) =>
                        createStatusElement(item.log_level)
                },

                {
                    render: (item) =>
                        formatDate(item.timestamp)
                },

                {
                    render: (item) =>
                        createLogAIAction(item)
                }
            ],
            emptyMessage(
                "logs",
                "No security log samples available."
            )
        );
    }

    async function handleLogAIAction(event) {
        const viewButton = event.target.closest("[data-view-ai-rule]");
        if (viewButton) {
            const rule = state.rules.find(
                (item) =>
                    String(item.id) === viewButton.dataset.viewAiRule
            );
            if (rule) {
                state.selectedRuleId = rule.id;
                switchView("ai-rules");
                showRuleDetail(rule);
            }
            return;
        }

        const classifyButton = event.target.closest("[data-classify-log-id]");
        if (classifyButton && !classifyButton.disabled) {
            const sampleId = Number(classifyButton.dataset.classifyLogId);
            if (!Number.isSafeInteger(sampleId) || sampleId <= 0) return;
            state.classifyingLogIds.add(sampleId);
            renderLogs();
            setAIWorkflowMessage(
                `Running the fine-tuned SmolLM2 adapter on log sample ${sampleId}...`,
                "loading"
            );
            try {
                const response = await window.API.classifyLogSample(sampleId);
                await refreshDashboard();
                const classifier = response.classifier || {};
                if (classifier.status === "scored" && classifier.prediction) {
                    setAIWorkflowMessage(
                        `SmolLM2 advisory: ${classifier.prediction.category} · ${classifier.prediction.severity}. Requires human review.`,
                        "success"
                    );
                } else {
                    setAIWorkflowMessage(
                        `SmolLM2 result: ${String(classifier.status || "unavailable").replaceAll("_", " ")}${classifier.error_code ? ` (${classifier.error_code})` : ""}. Requires human review.`,
                        "error"
                    );
                }
                renderAIModelStatus();
            } catch (error) {
                setAIWorkflowMessage(
                    `SmolLM2 classification failed for log sample ${sampleId}: ${error.message}`,
                    "error"
                );
            } finally {
                state.classifyingLogIds.delete(sampleId);
                renderLogs();
            }
            return;
        }

        const analyzeButton = event.target.closest("[data-analyze-log-id]");
        if (!analyzeButton || analyzeButton.disabled) return;

        const sampleId = Number(analyzeButton.dataset.analyzeLogId);
        if (!Number.isSafeInteger(sampleId) || sampleId <= 0) return;

        state.analyzingLogIds.add(sampleId);
        renderLogs();
        setAIWorkflowMessage(
            `Analyzing collected log sample ${sampleId} with local Ollama...`,
            "loading"
        );

        try {
            const response = await window.API.analyzeLogSample(sampleId);
            const analysis = response.analysis || {};
            if (analysis.ai_rule_id) {
                state.selectedRuleId = analysis.ai_rule_id;
            }
            await refreshDashboard();

            if (analysis.ai_rule_id) {
                switchView("ai-rules");
                const rule = state.rules.find(
                    (item) => Number(item.id) === Number(analysis.ai_rule_id)
                );
                if (rule) showRuleDetail(rule);
                setAIWorkflowMessage(
                    `AI analysis completed for log sample ${sampleId}. ` +
                    `Candidate rule #${analysis.ai_rule_id} is saved for human review.`,
                    "success"
                );
            } else {
                const reasons = analysis.rule_validation?.errors || [];
                setAIWorkflowMessage(
                    reasons.length
                        ? `Analysis completed, but no candidate rule was saved: ${reasons.join("; ")}`
                        : "Analysis completed without a saved candidate rule. Review the event and model status.",
                    "error"
                );
            }
            renderAIModelStatus();
        } catch (error) {
            setAIWorkflowMessage(
                `AI analysis failed for log sample ${sampleId}: ${error.message}`,
                "error"
            );
            renderAIModelStatus();
        } finally {
            state.analyzingLogIds.delete(sampleId);
            renderLogs();
        }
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
            message.className = "dashboard-message show success";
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
        message.className = "dashboard-message show error";
    }

    // --------------------------------------------------
    // Render all dashboard components
    // --------------------------------------------------

    function renderDashboard() {
        updateOverviewStatistics();

        renderControlledSimulationTargets();
        renderRecentAttacks();
        renderInfrastructure();
        renderProvisioningLogs();
        renderMitreCoverage();
        renderAIModelStatus();
        renderAIRules();
        renderEvaluations();
        renderResponses();
        renderLogs();

        window.DashboardCharts.renderAttackStatus(
            state.attacks,
            Boolean(sourceError("attacks"))
        );
        window.DashboardCharts.renderFailedRunReasons(
            state.attacks,
            Boolean(sourceError("attacks"))
        );

        window.DashboardCharts.renderEvaluationMetrics(
            state.evaluations,
            Boolean(sourceError("evaluations"))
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

        tbody.addEventListener("click", async (event) => {
            const validateButton = event.target.closest(
                "[data-validate-ai-rule]"
            );
            if (validateButton) {
                const ruleId = Number(validateButton.dataset.validateAiRule);
                await validateAIRuleInSplunk(ruleId);
                return;
            }

            const row = event.target.closest("tr[data-rule-id]");

            if (!row) return;

            const rule = state.rules.find(
                (item) => String(item.id) === row.dataset.ruleId
            );

            if (rule) {
                state.selectedRuleId = rule.id;
                showRuleDetail(rule);
            }
        });
    }

    function setupRuleFilters() {
        const queryInput = getElement("ai-rules-filter-query");
        const statusSelect = getElement("ai-rules-filter-status");
        const clearButton = getElement("ai-rules-clear-filter");

        if (!queryInput || !statusSelect) return;

        queryInput.value = state.rulesFilter.query || "";
        statusSelect.value = state.rulesFilter.status || "";

        const applyFilters = () => {
            state.rulesFilter.query = queryInput.value;
            state.rulesFilter.status = statusSelect.value;
            state.selectedRuleId = null;
            renderAIRules();
        };

        queryInput.addEventListener("input", applyFilters);
        statusSelect.addEventListener("change", applyFilters);

        if (clearButton) {
            clearButton.addEventListener("click", () => {
                queryInput.value = "";
                statusSelect.value = "";
                state.rulesFilter = { query: "", status: "" };
                state.selectedRuleId = null;
                renderAIRules();
            });
        }
    }

    function setupMitreHeatmap() {
        const filter = getElement("mitre-status-filter");
        if (filter) {
            filter.addEventListener("change", renderMitreCoverage);
        }

        const table = getElement("mitre-heatmap-table");
        if (!table) return;
        table.addEventListener("click", (event) => {
            const cell = event.target.closest("[data-heatmap-technique]");
            if (!cell) return;
            showMitreHeatmapDetail(cell);
        });
        table.addEventListener("keydown", (event) => {
            if (event.key !== "Enter" && event.key !== " ") return;
            const cell = event.target.closest("[data-heatmap-technique]");
            if (!cell) return;
            event.preventDefault();
            showMitreHeatmapDetail(cell);
        });

        function showMitreHeatmapDetail(cell) {
            const detail = getElement("mitre-heatmap-detail");
            if (!detail) return;
            const technique = state.attacks.find(
                (run) =>
                    String(run.technique_id || "").trim().toUpperCase()
                    === String(cell.dataset.heatmapTechnique).toUpperCase()
            );
            const techniqueName = technique?.technique_name
                || cell.dataset.heatmapTechnique;
            const tactic = mitreTacticCatalog.find(
                ([tacticId]) => tacticId === cell.dataset.heatmapTactic
            );
            const tacticName = tactic
                ? `${tactic[1]} (${tactic[0]})`
                : cell.dataset.heatmapTactic;
            const support = cell.querySelector(".heatmap-cell-support");
            detail.textContent =
                `${cell.dataset.heatmapTechnique} · ${techniqueName} · ` +
                `${tacticName}: ${formatStatus(cell.dataset.heatmapStatus)}. ` +
                `Supporting runs: ${support?.textContent || "Unavailable"}.`;
            detail.className = "dashboard-message show";
        }
    }

    function setupLogAIAnalysis() {
        const tbody = getElement("logs-table");
        if (tbody) {
            tbody.addEventListener("click", handleLogAIAction);
        }

        const ollamaCheckButton = getElement("ollama-model-check-btn");
        if (ollamaCheckButton) {
            ollamaCheckButton.addEventListener("click", async () => {
                ollamaCheckButton.disabled = true;
                ollamaCheckButton.textContent = "Checking...";
                await loadAIModelStatus();
                renderAIModelStatus();
                renderLogs();
                ollamaCheckButton.disabled = false;
                ollamaCheckButton.textContent = "Refresh Ollama status";
            });
        }

        const smollm2CheckButton = getElement("smollm2-model-check-btn");
        if (smollm2CheckButton) {
            smollm2CheckButton.addEventListener("click", async () => {
                const eligibleLog = [...state.logs]
                    .sort((a, b) => (
                        new Date(b.timestamp || b.created_at || 0)
                        - new Date(a.timestamp || a.created_at || 0)
                    ))
                    .find((item) => isAIAnalysisEligible(item));
                if (!eligibleLog) {
                    setAIWorkflowMessage(
                        "No completed, verified lab log is eligible for SmolLM2 advisory classification.",
                        "error"
                    );
                    return;
                }

                smollm2CheckButton.disabled = true;
                smollm2CheckButton.textContent = "Running...";
                setAIWorkflowMessage(
                    `Running the fine-tuned SmolLM2 adapter on log sample ${eligibleLog.id}...`,
                    "loading"
                );
                try {
                    await window.API.classifyLogSample(eligibleLog.id);
                    await refreshDashboard();
                    setAIWorkflowMessage(
                        `SmolLM2 advisory classification completed for log sample ${eligibleLog.id}.`,
                        "success"
                    );
                } catch (error) {
                    setAIWorkflowMessage(
                        `SmolLM2 advisory classification failed: ${error.message}`,
                        "error"
                    );
                } finally {
                    smollm2CheckButton.disabled = false;
                    smollm2CheckButton.textContent =
                        "Run on latest eligible log";
                    renderAIModelStatus();
                }
            });
        }

        const refreshButton = getElement("ai-model-refresh-btn");
        if (refreshButton) {
            refreshButton.addEventListener("click", async () => {
                refreshButton.disabled = true;
                refreshButton.textContent = "Checking...";
                await loadAIModelStatus();
                renderAIModelStatus();
                renderLogs();
                refreshButton.disabled = false;
                refreshButton.textContent = "Check model";
            });
        }

        const bulkValidateButton = getElement("ai-rules-bulk-validate");
        if (bulkValidateButton) {
            bulkValidateButton.addEventListener("click", async () => {
                const candidates = state.rules.filter(
                    (rule) => String(rule.status || "").toLowerCase() === "candidate"
                );
                if (candidates.length === 0) {
                    setAIWorkflowMessage("No candidate rules to validate.", "");
                    return;
                }
                const confirmed = window.confirm(
                    `Validate ${candidates.length} candidate rule(s) with a read-only Splunk search?`
                );
                if (!confirmed) return;

                bulkValidateButton.disabled = true;
                bulkValidateButton.textContent = "Validating...";
                setAIWorkflowMessage(
                    `Validating ${candidates.length} candidate rule(s) in Splunk...`,
                    "loading"
                );

                let successCount = 0;
                let failureCount = 0;

                for (const rule of candidates) {
                    state.validatingRuleIds.add(Number(rule.id));
                    try {
                        await window.API.validateAIRule(Number(rule.id));
                        successCount += 1;
                    } catch (error) {
                        failureCount += 1;
                        console.error(
                            `Bulk validation failed for rule #${rule.id}:`,
                            error
                        );
                    } finally {
                        state.validatingRuleIds.delete(Number(rule.id));
                    }
                }

                await refreshDashboard();
                setAIWorkflowMessage(
                    `Bulk validation complete: ${successCount} succeeded, ${failureCount} failed.`,
                    failureCount === 0 ? "success" : "warning"
                );
                bulkValidateButton.disabled = false;
                bulkValidateButton.textContent = "Validate all candidates in Splunk";
            });
        }

        const manualCreateButton = getElement("ai-rules-manual-create");
        if (manualCreateButton) {
            manualCreateButton.addEventListener("click", async () => {
                const attackRunId = window.prompt(
                    "Enter the attack run ID for this rule:"
                );
                if (!attackRunId || !Number.isInteger(Number(attackRunId))) return;

                const ruleName = window.prompt("Enter the rule name:");
                if (!ruleName || !ruleName.trim()) return;

                const ruleType = window.prompt(
                    "Enter the rule type (e.g. SPL, Sigma):",
                    "SPL"
                );
                if (!ruleType || !ruleType.trim()) return;

                const detectionQuery = window.prompt(
                    "Enter the detection query (SPL/Sigma):"
                );
                if (!detectionQuery || !detectionQuery.trim()) return;

                const explanation = window.prompt(
                    "Enter an explanation (optional):"
                );

                try {
                    await window.API.createAIRule({
                        attack_run_id: Number(attackRunId),
                        rule_name: ruleName.trim(),
                        rule_type: ruleType.trim(),
                        detection_query: detectionQuery.trim(),
                        explanation: explanation ? explanation.trim() : null,
                        generated_by: "Manual",
                        model_name: null,
                        status: "candidate"
                    });
                    await refreshDashboard();
                    setAIWorkflowMessage(
                        `Rule "${ruleName.trim()}" created as a candidate for review.`,
                        "success"
                    );
                } catch (error) {
                    setAIWorkflowMessage(
                        `Failed to create rule: ${error.message}`,
                        "error"
                    );
                }
            });
        }
    }

    function setupLabeledEvaluation() {
        const select = getElement("evaluation-rule-select");
        if (select) {
            select.addEventListener("change", () => {
                state.evaluationSelectedRuleId = select.value || null;
                state.evaluationUserSelectedRuleId = select.value || null;
                state.evaluationRunFeedback = null;
                renderLabeledEvaluationAction();
            });
        }

        const validationButton = getElement(
            "validate-selected-rule"
        );
        if (validationButton) {
            validationButton.addEventListener("click", () => {
                const ruleId = Number(
                    getElement("evaluation-rule-select")?.value
                );
                void validateAIRuleInSplunk(ruleId);
            });
        }

        const button = getElement("run-labeled-evaluation");
        if (button) {
            button.addEventListener("click", runLabeledEvaluation);
        }
    }

    // --------------------------------------------------
    // Refresh handling
    // --------------------------------------------------

    function refreshDashboard() {
        if (refreshPromise) return refreshPromise;

        const refreshButton = getElement("refresh-btn");
        if (refreshButton) {
            refreshButton.disabled = true;
            refreshButton.textContent = "Refreshing...";
        }

        const message = getElement("dashboard-message");
        if (message) {
            message.textContent = "Loading dashboard data...";
            message.className = "dashboard-message show loading";
        }

        refreshPromise = (async () => {
            await loadAllData();
            let activeRunStatus = null;
            if (state.activeSimulationRunId !== null) {
                try {
                    activeRunStatus = await window.API.getAttackRunStatus(
                        state.activeSimulationRunId
                    );
                    if (!activeRunStatus?.attack_run) {
                        throw new Error(
                            "The simulation status response was invalid."
                        );
                    }
                } catch (error) {
                    const simulationMessage = getElement(
                        "controlled-simulation-message"
                    );
                    if (simulationMessage) {
                        simulationMessage.textContent =
                            `Unable to refresh simulation #${state.activeSimulationRunId}: ${error.message}. The run remains locked against duplicate submission.`;
                        simulationMessage.className =
                            "dashboard-message show error";
                    }
                }
            }

            if (activeRunStatus?.attack_run) {
                const attackRun = activeRunStatus.attack_run;
                const terminal = !["pending", "running"].includes(
                    String(attackRun.execution_status || "").toLowerCase()
                );
                const simulationMessage = getElement(
                    "controlled-simulation-message"
                );
                if (terminal) {
                    setActiveSimulationRunId(null);
                    controlledSimulationInProgress = false;
                }
                if (simulationMessage) {
                    if (terminal) {
                        const recovery = activeRunStatus.recovery
                            || getRecoveryForRun(attackRun.id)
                            || null;
                        simulationMessage.textContent =
                            formatSimulationWorkflowSummary(
                                attackRun,
                                recovery
                            );
                        simulationMessage.className =
                            `dashboard-message show ${simulationWorkflowMessageStatus(
                                attackRun,
                                recovery
                            )}`;
                    } else {
                        simulationMessage.textContent =
                            `Simulation #${attackRun.id} is ${attackRun.execution_status}; refresh again to check progress.`;
                        simulationMessage.className =
                            "dashboard-message show warning";
                    }
                }
            }

            renderDashboard();
            controlledSimulationInProgress =
                state.activeSimulationRunId !== null;
            renderControlledSimulationTargets();
        })().finally(() => {
            if (refreshButton) {
                refreshButton.disabled = false;
                refreshButton.textContent = "↻ Refresh Data";
            }
            refreshPromise = null;
        });

        return refreshPromise;
    }

    // --------------------------------------------------
    // Application initialization
    // --------------------------------------------------

    function initialize() {
        setupNavigation();
        setupRuleLifecycleActions();
        setupRuleSelection();
        setupRuleFilters();
        setupMitreHeatmap();
        setupLogAIAnalysis();
        setupLabeledEvaluation();
        setupSystemRegistration();
        setupManagedVMProvision();
        setupManagedVMDestroy();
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
