(function exposeDashboardEvidence(root, factory) {
    const evidence = factory();
    if (typeof module === "object" && module.exports) {
        module.exports = evidence;
    }
    if (root) {
        root.DashboardEvidence = evidence;
    }
})(typeof window !== "undefined" ? window : globalThis, function createEvidence() {
    "use strict";

    const BASELINE_LABELS = Object.freeze({
        splunk_style_rule: "Splunk-style rule",
        manual_rule: "Manual rule"
    });

    function validRunCounts(window) {
        if (
            !window ||
            (typeof window.attack_run_id !== "number" &&
                typeof window.attack_run_id !== "string") ||
            String(window.attack_run_id).trim() === ""
        ) {
            return null;
        }

        const { event_count: total, hit_count: hits, miss_count: misses } =
            window;
        if (
            !Number.isInteger(total) ||
            !Number.isInteger(hits) ||
            !Number.isInteger(misses) ||
            total <= 0 ||
            hits < 0 ||
            misses < 0 ||
            hits + misses !== total ||
            !["attack", "benign"].includes(window.label)
        ) {
            return null;
        }

        return {
            runId: String(window.attack_run_id),
            label: window.label,
            total,
            hits,
            misses
        };
    }

    function isCompletedHoldout(evaluation) {
        const details = evaluation?.evaluation_details;
        const evaluatedAt = Date.parse(evaluation?.evaluated_at || "");
        return (
            String(evaluation?.evaluation_status || "").toLowerCase()
                === "completed" &&
            Number.isInteger(evaluation?.id) &&
            evaluation.id > 0 &&
            Number.isFinite(evaluatedAt) &&
            details?.evaluation_method
                === "splunk_rest_attack_run_window_holdout" &&
            details?.evaluation_scope
                === "attack_run_grouped_train_test" &&
            details?.generalization_claim === false &&
            details?.actual_lab_events === true &&
            details?.test_only === false &&
            Array.isArray(details?.windows)
        );
    }

    function compareEvaluations(left, right) {
        const timeDifference =
            Date.parse(left.evaluated_at) - Date.parse(right.evaluated_at);
        return timeDifference || left.id - right.id;
    }

    function indexRuns(attackRuns) {
        return new Map(
            (Array.isArray(attackRuns) ? attackRuns : [])
                .filter((run) =>
                    (typeof run?.id === "number" ||
                        typeof run?.id === "string") &&
                    String(run.id).trim() !== ""
                )
                .map((run) => [String(run.id), run])
        );
    }

    function evaluationTechnique(evaluation, runsById) {
        const sourceRun = runsById.get(String(evaluation.attack_run_id));
        if (
            !sourceRun ||
            String(sourceRun.execution_status || "").toLowerCase()
                !== "completed" ||
            typeof sourceRun.technique_id !== "string" ||
            !sourceRun.technique_id.trim()
        ) {
            return null;
        }
        return sourceRun;
    }

    function buildTechniqueTacticHeatmap({
        techniques,
        tactics,
        attackRuns,
        evaluations,
        evidenceUnavailable = false
    }) {
        const runsById = indexRuns(attackRuns);
        const runEvidenceByTechnique = new Map();
        const orderedEvaluations = (Array.isArray(evaluations) ? evaluations : [])
            .filter(isCompletedHoldout)
            .sort(compareEvaluations);

        orderedEvaluations.forEach((evaluation) => {
            const sourceRun = evaluationTechnique(evaluation, runsById);
            if (!sourceRun) return;

            const techniqueId = sourceRun.technique_id.trim().toUpperCase();
            if (!runEvidenceByTechnique.has(techniqueId)) {
                runEvidenceByTechnique.set(techniqueId, {
                    attack: new Map(),
                    benign: new Map()
                });
            }

            const evidence = runEvidenceByTechnique.get(techniqueId);
            evaluation.evaluation_details.windows.forEach((window) => {
                const counts = validRunCounts(window);
                if (!counts) return;

                const run = runsById.get(counts.runId);
                if (
                    !run ||
                    String(run.execution_status || "").toLowerCase()
                        !== "completed"
                ) {
                    return;
                }

                if (
                    counts.label === "attack" &&
                    String(run.technique_id || "").trim().toUpperCase()
                        === techniqueId
                ) {
                    evidence.attack.set(counts.runId, counts);
                } else if (
                    counts.label === "benign" &&
                    String(run.technique_id || "").trim().toUpperCase()
                        === "BENIGN"
                ) {
                    evidence.benign.set(counts.runId, counts);
                }
            });
        });

        return (Array.isArray(techniques) ? techniques : []).map(
            (technique) => {
                const techniqueId = String(technique.id || "")
                    .trim()
                    .toUpperCase();
                const evidence = runEvidenceByTechnique.get(techniqueId);
                const attackCount = evidence?.attack.size || 0;
                const benignCount = evidence?.benign.size || 0;
                const hasFalsePositive = evidence
                    ? Array.from(evidence.benign.values()).some(
                        (window) => window.hits > 0
                    )
                    : false;
                const positiveRuns = evidence
                    ? Array.from(evidence.attack.values())
                    : [];
                const allDetected = positiveRuns.length > 0 &&
                    positiveRuns.every(
                        (window) =>
                            window.hits > 0 && window.misses === 0
                    );
                const allMissed = positiveRuns.length > 0 &&
                    positiveRuns.every((window) => window.hits === 0);

                let status = "untested";
                if (evidenceUnavailable) {
                    status = "unavailable";
                } else if (
                    hasFalsePositive ||
                    (
                        positiveRuns.length > 0 &&
                        !allDetected &&
                        !allMissed
                    )
                ) {
                    status = "partial";
                } else if (allDetected) {
                    status = "detected";
                } else if (allMissed) {
                    status = "missed";
                }

                const applicableTactics = new Set(
                    Array.isArray(technique.tactic_ids)
                        ? technique.tactic_ids
                        : []
                );
                const cells = {};
                (Array.isArray(tactics) ? tactics : []).forEach(
                    ([tacticId]) => {
                        if (!applicableTactics.has(tacticId)) {
                            cells[tacticId] = { status: "not_applicable" };
                            return;
                        }
                        cells[tacticId] = {
                            status,
                            attack_runs: evidenceUnavailable
                                ? null
                                : attackCount,
                            benign_runs: evidenceUnavailable
                                ? null
                                : benignCount
                        };
                    }
                );

                return {
                    technique_id: techniqueId,
                    technique_name: technique.name,
                    cells
                };
            }
        );
    }

    function confusionRate(details, metric, numeratorKey, denominatorKeys) {
        const recorded = details?.metrics?.[metric];
        if (
            typeof recorded === "number" &&
            Number.isFinite(recorded) &&
            recorded >= 0 &&
            recorded <= 1
        ) {
            return recorded;
        }

        const matrix = details?.confusion_matrix;
        if (!matrix) return null;
        const numerator = matrix[numeratorKey];
        const denominator = denominatorKeys.reduce(
            (sum, key) => sum + matrix[key],
            0
        );
        if (
            !Number.isInteger(numerator) ||
            numerator < 0 ||
            denominatorKeys.some(
                (key) => !Number.isInteger(matrix[key]) || matrix[key] < 0
            ) ||
            denominator <= 0
        ) {
            return null;
        }
        return numerator / denominator;
    }

    function measuredDelay(details, type) {
        const delay = type === "ai"
            ? details?.time_to_detect
            : details?.detection_delay;
        return (
            Number.isInteger(delay?.measured_attack_windows) &&
            delay.measured_attack_windows > 0 &&
            typeof delay?.mean_seconds === "number" &&
            Number.isFinite(delay.mean_seconds) &&
            delay.mean_seconds >= 0
        )
            ? delay.mean_seconds
            : null;
    }

    function countRunSupport(evaluation, techniqueId, runsById) {
        const attackRuns = new Set();
        const benignRuns = new Set();
        evaluation.evaluation_details.windows.forEach((window) => {
            const counts = validRunCounts(window);
            if (!counts) return;
            const run = runsById.get(counts.runId);
            if (!run || String(run.execution_status || "").toLowerCase()
                !== "completed") {
                return;
            }
            const runTechnique = String(run.technique_id || "")
                .trim()
                .toUpperCase();
            if (
                counts.label === "attack" &&
                runTechnique === techniqueId
            ) {
                attackRuns.add(counts.runId);
            } else if (
                counts.label === "benign" &&
                runTechnique === "BENIGN"
            ) {
                benignRuns.add(counts.runId);
            }
        });
        return {
            attack_runs: attackRuns.size,
            benign_runs: benignRuns.size
        };
    }

    function buildPerTechniqueBaselineComparisons({
        evaluations,
        comparisons,
        attackRuns,
        evidenceUnavailable = false
    }) {
        if (evidenceUnavailable) return [];

        const runsById = indexRuns(attackRuns);
        const validEvaluations = (Array.isArray(evaluations) ? evaluations : [])
            .filter(isCompletedHoldout)
            .map((evaluation) => ({
                evaluation,
                sourceRun: evaluationTechnique(evaluation, runsById)
            }))
            .filter(({ sourceRun }) => sourceRun);
        const evaluationsById = new Map(
            validEvaluations.map(({ evaluation, sourceRun }) => [
                String(evaluation.id),
                { evaluation, sourceRun }
            ])
        );

        return (Array.isArray(comparisons) ? comparisons : [])
            .map((comparison) => {
                const linked = evaluationsById.get(
                    String(comparison.evaluation_id)
                );
                const details = comparison.comparison_details || {};
                const baselineKind = details.baseline_kind;
                if (
                    !linked ||
                    !Object.prototype.hasOwnProperty.call(
                        BASELINE_LABELS,
                        baselineKind
                    ) ||
                    String(details.technique_id || "").toUpperCase() !==
                        linked.sourceRun.technique_id.trim().toUpperCase()
                ) {
                    return null;
                }

                const aiDetails = linked.evaluation.evaluation_details;
                const support = countRunSupport(
                    linked.evaluation,
                    linked.sourceRun.technique_id.trim().toUpperCase(),
                    runsById
                );
                return {
                    evaluation_id: linked.evaluation.id,
                    technique_id: linked.sourceRun.technique_id,
                    technique_name: linked.sourceRun.technique_name,
                    baseline_kind: baselineKind,
                    baseline_label: BASELINE_LABELS[baselineKind],
                    run_support: support,
                    ai_recall: confusionRate(
                        aiDetails,
                        "recall",
                        "true_positive",
                        ["true_positive", "false_negative"]
                    ),
                    baseline_recall: confusionRate(
                        details,
                        "recall",
                        "true_positive",
                        ["true_positive", "false_negative"]
                    ),
                    ai_false_positive_rate: confusionRate(
                        aiDetails,
                        "false_positive_rate",
                        "false_positive",
                        ["false_positive", "true_negative"]
                    ),
                    baseline_false_positive_rate: confusionRate(
                        details,
                        "false_positive_rate",
                        "false_positive",
                        ["false_positive", "true_negative"]
                    ),
                    ai_delay_seconds: measuredDelay(aiDetails, "ai"),
                    baseline_delay_seconds: measuredDelay(details, "baseline")
                };
            })
            .filter(Boolean);
    }

    function formatEvidenceMetric(value, type) {
        if (
            typeof value !== "number" ||
            !Number.isFinite(value) ||
            (type === "percentage" && (value < 0 || value > 1)) ||
            (type === "seconds" && value < 0)
        ) {
            return "Not measured";
        }
        return type === "percentage"
            ? `${(value * 100).toFixed(2)}%`
            : `${value.toFixed(2)} s`;
    }

    function buildAIEventOutcomes({ rules, attackRuns, logs }) {
        const runsById = indexRuns(attackRuns);
        const logsById = new Map(
            (Array.isArray(logs) ? logs : [])
                .filter((sample) =>
                    (typeof sample?.id === "number" ||
                        typeof sample?.id === "string") &&
                    String(sample.id).trim() !== ""
                )
                .map((sample) => [String(sample.id), sample])
        );

        return (Array.isArray(rules) ? rules : [])
            .map((rule) => {
                const sourceSample = logsById.get(
                    String(rule?.source_log_sample_id)
                );
                const runId = sourceSample?.attack_run_id ??
                    rule?.attack_run_id;
                const analysis = rule?.analysis_result || {};
                const validation = analysis.rule_validation || {};
                const matchingEventCount =
                    Number.isInteger(validation.matching_event_count) &&
                    validation.matching_event_count >= 0
                        ? validation.matching_event_count
                        : null;

                return {
                    id: rule?.id,
                    rule_name: rule?.rule_name,
                    status: rule?.status,
                    created_at: rule?.created_at,
                    run_id: runId,
                    run: runsById.get(String(runId)) || null,
                    source_sample: sourceSample || null,
                    model_detected: typeof analysis.detected === "boolean"
                        ? analysis.detected
                        : null,
                    severity: analysis.severity || null,
                    syntax_verified:
                        validation.splunk_syntax_verified === true,
                    source_event_matched:
                        typeof validation.sample_event_matched === "boolean"
                            ? validation.sample_event_matched
                            : null,
                    matching_event_count: matchingEventCount
                };
            })
            .sort((left, right) => {
                const timeDifference =
                    Date.parse(right.created_at || "") -
                    Date.parse(left.created_at || "");
                return (Number.isFinite(timeDifference) ? timeDifference : 0) ||
                    Number(right.id || 0) - Number(left.id || 0);
            });
    }

    function summarizeEvaluationReadiness({ rules, attackRuns, logs }) {
        const runsById = indexRuns(attackRuns);
        const linkedAttackRunIds = new Set();
        const benignRunIds = new Set();
        const supportedOrigins = new Set([
            "controlled_lab_simulation",
            "controlled_lab_auditd",
            "native_systemd_journal",
            "native_auditd"
        ]);

        (Array.isArray(rules) ? rules : []).forEach((rule) => {
            const sample = (Array.isArray(logs) ? logs : []).find(
                (item) =>
                    String(item?.id) ===
                    String(rule?.source_log_sample_id)
            );
            const runId = sample?.attack_run_id ?? rule?.attack_run_id;
            const run = runsById.get(String(runId));
            const parsed = sample?.parsed_data || {};
            const journal = parsed.journal_event || {};
            const evidenceSource = parsed.evidence_source;
            const expectedOrigin = evidenceSource === "auditd"
                ? "controlled_lab_auditd"
                : "controlled_lab_simulation";
            const testOnly = ["true", "1", "yes"].includes(
                String(parsed.test_only || "").toLowerCase()
            );
            if (
                sample &&
                run &&
                String(run.execution_status || "").toLowerCase()
                    === "completed" &&
                String(run.evidence_status || "").toLowerCase()
                    === "verified" &&
                run.evidence_details?.verification_status === "verified" &&
                String(run.technique_id || "")
                    .toUpperCase()
                    .match(/^T[0-9]{4}(?:\.[0-9]{3})?$/) &&
                parsed.technique_id === run.technique_id &&
                parsed.system_id === run.system_id &&
                parsed.execution_id === run.execution_id &&
                parsed.evidence_verification === "action_specific" &&
                ["journal", "auditd"].includes(evidenceSource) &&
                parsed.event_origin === expectedOrigin &&
                /^[0-9a-f]{64}$/.test(
                    String(parsed._splunk_event_id || "")
                ) &&
                !testOnly &&
                String(sample.source || "").startsWith("journald:") &&
                supportedOrigins.has(parsed.event_origin) &&
                journal &&
                typeof journal.MESSAGE === "string" &&
                journal.MESSAGE.trim()
            ) {
                linkedAttackRunIds.add(String(run.id));
            }
        });

        (Array.isArray(logs) ? logs : []).forEach((sample) => {
            const run = runsById.get(String(sample?.attack_run_id));
            const parsed = sample?.parsed_data || {};
            const journal = parsed.journal_event || {};
            const workloadId = String(run?.attack_name || "")
                .replace(/^benign_admin_workload:/, "");
            const isBenignJournalEvent =
                parsed.event_origin === "native_auditd"
                    ? String(journal.SYSLOG_FACILITY || "") === "22" &&
                        /\bkey="?infrasecure_execve"?\b/.test(
                            String(journal.MESSAGE || "")
                        ) &&
                        /\bauid=1000\b/.test(String(journal.MESSAGE || ""))
                    : ["ssh.service", "sshd.service"].includes(
                        journal._SYSTEMD_UNIT
                    ) &&
                        (
                            String(journal.MESSAGE || "")
                                .includes("Accepted publickey for vagrant ") ||
                            String(journal.MESSAGE || "")
                                .includes("session opened for user vagrant")
                        );
            const isBenignWorkload =
                parsed.label === "benign" &&
                parsed.sample_type === "benign_admin_workload" &&
                parsed.test_only === false &&
                ["native_systemd_journal", "native_auditd"]
                    .includes(parsed.event_origin) &&
                parsed.workload_id === workloadId &&
                /^[0-9a-f]{32}$/.test(workloadId) &&
                /^[0-9a-f]{32}$/.test(String(parsed.session_id || "")) &&
                /^[0-9a-f]{64}$/.test(
                    String(parsed._splunk_event_id || "")
                ) &&
                isBenignJournalEvent &&
                String(sample?.source || "").startsWith("journald:") &&
                run &&
                String(run.execution_status || "").toLowerCase()
                    === "completed" &&
                String(run.technique_id || "").toUpperCase() === "BENIGN" &&
                String(run.test_name || "") === "benign_admin_workload" &&
                String(run.attack_name || "")
                    .startsWith("benign_admin_workload:");
            if (isBenignWorkload) {
                benignRunIds.add(String(run.id));
            }
        });

        return {
            verified_attack_run_groups: linkedAttackRunIds.size,
            benign_workload_run_groups: benignRunIds.size,
            minimum_run_groups_per_class: 5,
            minimum_counts_met:
                linkedAttackRunIds.size >= 5 && benignRunIds.size >= 5
        };
    }

    function isSplunkValidatedRule(rule) {
        const validation = rule?.analysis_result?.rule_validation;
        return (
            validation?.valid === true &&
            validation.splunk_syntax_verified === true &&
            validation.sample_event_matched === true
        );
    }

    function buildEvaluationRuleOptions({ rules, attackRuns, systems }) {
        const runsById = indexRuns(attackRuns);
        const systemsById = new Map(
            (Array.isArray(systems) ? systems : []).map(
                (system) => [String(system?.id), system]
            )
        );
        return (Array.isArray(rules) ? rules : [])
            .filter((rule) => (
                ["candidate", "approved", "active"].includes(
                    String(rule?.status || "").toLowerCase()
                ) &&
                rule?.rule_type === "SPL" &&
                rule?.analysis_result?.rule_validation?.valid === true
            ))
            .map((rule) => {
                const run = runsById.get(String(rule.attack_run_id));
                const system = systemsById.get(String(run?.system_id));
                return {
                    rule,
                    run,
                    system,
                    validationReady: isSplunkValidatedRule(rule)
                };
            })
            .filter(({ run, system }) => (
                run &&
                system &&
                /^T[0-9]{4}(?:\.[0-9]{3})?$/.test(
                    String(run.technique_id || "").toUpperCase()
                ) &&
                String(system.environment || "").toLowerCase() === "lab" &&
                String(system.status || "").toLowerCase() !== "inactive" &&
                system.configuration_state?.virtual_machine_state !== "destroyed"
            ))
            .sort((left, right) => {
                const reachability = (entry) =>
                    String(entry.system.connectivity_status || "").toLowerCase()
                        === "reachable"
                        ? 1
                        : 0;
                return reachability(right) - reachability(left) ||
                    Number(right.rule.id) - Number(left.rule.id);
            });
    }

    function buildLabeledEvaluationDataset({
        rule,
        attackRuns,
        logs,
        systems
    }) {
        const makeResult = (
            events,
            attackCount,
            benignCount,
            message,
            metadata = {}
        ) => ({
            events,
            attack_run_count: attackCount,
            benign_run_count: benignCount,
            ready: attackCount >= 5 && benignCount >= 5,
            message,
            ...metadata
        });
        const validation = rule?.analysis_result?.rule_validation;
        if (
            !["candidate", "approved", "active"].includes(
                String(rule?.status || "").toLowerCase()
            ) ||
            rule?.rule_type !== "SPL" ||
            validation?.valid !== true ||
            validation?.splunk_syntax_verified !== true ||
            validation?.sample_event_matched !== true
        ) {
            return makeResult([], 0, 0, "Select a rule that passed Splunk validation.");
        }

        const runsById = indexRuns(attackRuns);
        const samples = Array.isArray(logs) ? logs : [];
        const samplesById = new Map(
            samples.map((sample) => [String(sample?.id), sample])
        );
        const systemsById = new Map(
            (Array.isArray(systems) ? systems : []).map(
                (system) => [String(system?.id), system]
            )
        );
        const sourceSample = samplesById.get(
            String(rule.source_log_sample_id)
        );
        const sourceRun = runsById.get(
            String(sourceSample?.attack_run_id ?? rule.attack_run_id)
        );
        const sourceSystem = systemsById.get(String(sourceRun?.system_id));
        if (
            !sourceSample ||
            !sourceRun ||
            String(sourceRun.id) !== String(rule.attack_run_id) ||
            !sourceSystem ||
            String(sourceSystem.environment || "").toLowerCase() !== "lab"
        ) {
            return makeResult([], 0, 0, "The rule's source lab event is unavailable.");
        }

        const supportedOrigins = new Set([
            "controlled_lab_simulation",
            "controlled_lab_auditd",
            "native_systemd_journal",
            "native_auditd"
        ]);
        const sourceJournal = sourceSample.parsed_data?.journal_event;
        const sourceHost = sourceJournal?._HOSTNAME ||
            sourceSystem.hostname ||
            sourceSystem.name;
        const getEvidence = (sample, run) => {
            const parsed = sample?.parsed_data || {};
            const journal = parsed.journal_event || {};
            const unit = String(journal?.SYSLOG_FACILITY || "") === "22"
                ? "auditd"
                : journal?._SYSTEMD_UNIT;
            const source = unit === "auditd"
                ? "systemd:journal:auditd"
                : ["ssh.service", "sshd.service"].includes(unit)
                    ? "systemd:journal:ssh"
                    : null;
            const startedAt = Date.parse(run?.started_at || "");
            const completedAt = Date.parse(run?.completed_at || "");
            const timestamp = Date.parse(sample?.timestamp || "");
            const testOnly = ["true", "1", "yes"].includes(
                String(parsed.test_only || "").toLowerCase()
            );
            const hasStableIdentity =
                typeof journal.__CURSOR === "string" &&
                journal.__CURSOR.length > 0 ||
                /^[0-9a-f]{64}$/.test(
                    String(parsed._splunk_event_id || "")
                );
            if (
                !run ||
                String(run.execution_status || "").toLowerCase() !== "completed" ||
                String(run.system_id) !== String(sourceRun.system_id) ||
                sample?.source !== `journald:${sourceHost}` ||
                typeof journal.MESSAGE !== "string" ||
                !journal.MESSAGE.trim() ||
                !supportedOrigins.has(parsed.event_origin) ||
                testOnly ||
                !source ||
                !hasStableIdentity ||
                (journal._HOSTNAME || sourceSystem.hostname || sourceSystem.name)
                    !== sourceHost ||
                !Number.isFinite(startedAt) ||
                !Number.isFinite(completedAt) ||
                completedAt <= startedAt ||
                !Number.isFinite(timestamp) ||
                timestamp < startedAt ||
                timestamp > completedAt
            ) {
                return null;
            }
            return {
                sample,
                run,
                startedAt,
                completedAt,
                timestamp,
                source,
                host: sourceHost
            };
        };

        const sourceEvidence = getEvidence(sourceSample, sourceRun);
        const sourceTechnique = String(sourceRun.technique_id || "")
            .toUpperCase();
        if (
            !sourceEvidence ||
            !/^T[0-9]{4}(?:\.[0-9]{3})?$/.test(sourceTechnique)
        ) {
            return makeResult([], 0, 0, "The rule's source event is not eligible.");
        }
        const sourceMetadata = {
            system_id: sourceSystem.id,
            system_name: sourceSystem.name,
            system_ip: sourceSystem.ip_address,
            host: sourceEvidence.host,
            source: sourceEvidence.source,
            technique_id: sourceTechnique
        };

        const sourceKey = `${sourceEvidence.source}|${sourceEvidence.host}`;
        const candidatesByRun = new Map();
        const seenEventIdentities = new Set();
        [sourceSample, ...samples.filter((sample) => sample !== sourceSample)]
            .forEach((sample) => {
                    const run = runsById.get(String(sample?.attack_run_id));
                    const evidence = getEvidence(sample, run);
                    if (
                        !evidence ||
                        `${evidence.source}|${evidence.host}` !== sourceKey
                    ) {
                        return;
                    }

                    const parsed = sample.parsed_data || {};
                    const journal = parsed.journal_event || {};
                    const isAttack =
                        String(run.technique_id || "").toUpperCase()
                            === sourceTechnique &&
                        String(run.evidence_status || "").toLowerCase()
                            === "verified" &&
                        run.evidence_details?.verification_status === "verified" &&
                        parsed.technique_id === sourceTechnique &&
                        parsed.system_id === run.system_id &&
                        parsed.execution_id === run.execution_id &&
                        parsed.evidence_verification === "action_specific" &&
                        ["journal", "auditd"].includes(parsed.evidence_source) &&
                        parsed.event_origin === (
                            parsed.evidence_source === "auditd"
                                ? "controlled_lab_auditd"
                                : "controlled_lab_simulation"
                        ) &&
                        /^[0-9a-f]{64}$/.test(
                            String(parsed._splunk_event_id || "")
                        );
                    const workloadId = String(run.attack_name || "")
                        .replace(/^benign_admin_workload:/, "");
                    const isBenignJournalEvent =
                        parsed.event_origin === "native_auditd"
                            ? String(journal.SYSLOG_FACILITY || "") === "22" &&
                                /\bkey="?infrasecure_execve"?\b/.test(
                                    String(journal.MESSAGE || "")
                                ) &&
                                /\bauid=1000\b/.test(
                                    String(journal.MESSAGE || "")
                                )
                            : ["ssh.service", "sshd.service"].includes(
                                journal._SYSTEMD_UNIT
                            ) &&
                                (
                                    String(journal.MESSAGE || "")
                                        .includes("Accepted publickey for vagrant ") ||
                                    String(journal.MESSAGE || "")
                                        .includes("session opened for user vagrant")
                                );
                    const isBenign =
                        String(run.technique_id || "").toUpperCase() === "BENIGN" &&
                        run.test_name === "benign_admin_workload" &&
                        /^[0-9a-f]{32}$/.test(workloadId) &&
                        parsed.workload_id === workloadId &&
                        /^[0-9a-f]{32}$/.test(String(parsed.session_id || "")) &&
                        /^[0-9a-f]{64}$/.test(
                            String(parsed._splunk_event_id || "")
                        ) &&
                        parsed.label === "benign" &&
                        parsed.sample_type === "benign_admin_workload" &&
                        parsed.test_only === false &&
                        ["native_systemd_journal", "native_auditd"]
                            .includes(parsed.event_origin) &&
                        isBenignJournalEvent;
                    if (!isAttack && !isBenign) {
                        return;
                    }
                    const eventIdentity = `${evidence.source}|${evidence.host}|${
                        journal.__CURSOR || parsed._splunk_event_id
                    }`;
                    if (seenEventIdentities.has(eventIdentity)) {
                        return;
                    }
                    seenEventIdentities.add(eventIdentity);

                    const existing = candidatesByRun.get(String(run.id));
                    if (!existing || evidence.timestamp < existing.timestamp) {
                        candidatesByRun.set(String(run.id), {
                            ...evidence,
                            isPositive: isAttack
                        });
                    }
        });

        const sourceCandidate = candidatesByRun.get(String(sourceRun.id));
        if (!sourceCandidate || !sourceCandidate.isPositive) {
            return makeResult(
                [],
                0,
                0,
                "The source event is not in an eligible attack run.",
                sourceMetadata
            );
        }
        sourceCandidate.sample = sourceSample;
        sourceCandidate.timestamp = Date.parse(sourceSample.timestamp);

        const selected = [sourceCandidate];
        Array.from(candidatesByRun.values())
            .filter(
                (candidate) =>
                    String(candidate.run.id) !== String(sourceRun.id)
            )
            .sort((left, right) => left.startedAt - right.startedAt)
            .forEach((candidate) => {
                const overlaps = selected.some(
                    (existing) =>
                        existing.startedAt <= candidate.completedAt &&
                        candidate.startedAt <= existing.completedAt
                );
                if (!overlaps) selected.push(candidate);
            });

        const attackCount = selected.filter(
            (candidate) => candidate.isPositive
        ).length;
        const benignCount = selected.length - attackCount;
        const events = selected.map((candidate) => ({
            log_sample_id: candidate.sample.id,
            is_positive: candidate.isPositive,
            label_reason: candidate.isPositive
                ? `Completed ${sourceTechnique} lab run`
                : "Explicit benign administrative workload run"
        }));
        const message = attackCount >= 5 && benignCount >= 5
            ? `Ready: ${attackCount} attack and ${benignCount} benign run groups.`
            : `Needs 5 attack and 5 benign run groups; found ${attackCount} and ${benignCount}.`;
        return makeResult(
            events,
            attackCount,
            benignCount,
            message,
            sourceMetadata
        );
    }

    return Object.freeze({
        buildTechniqueTacticHeatmap,
        buildPerTechniqueBaselineComparisons,
        formatEvidenceMetric,
        buildAIEventOutcomes,
        summarizeEvaluationReadiness,
        isSplunkValidatedRule,
        buildEvaluationRuleOptions,
        buildLabeledEvaluationDataset
    });
});
