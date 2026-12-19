
/*
 * InfraSecure - API Communication Layer
 *
 * Centralizes HTTP requests to the Flask REST API.
 * Uses the configuration defined in config.js.
 */

window.API = (() => {
    const BASE_URL = window.APP_CONFIG.API_BASE_URL;
    const TIMEOUT = window.APP_CONFIG.API_TIMEOUT;

    function getApiKey() {
        const storageKey = window.APP_CONFIG.API_KEY_SESSION_STORAGE_KEY;
        let apiKey = window.sessionStorage.getItem(storageKey);

        if (!apiKey) {
            apiKey = window.prompt("Enter the InfraSecure API key:");
            if (!apiKey || !apiKey.trim()) {
                throw new Error("An InfraSecure API key is required.");
            }
            apiKey = apiKey.trim();
            window.sessionStorage.setItem(storageKey, apiKey);
        }

        return apiKey;
    }

    /**
     * Sends an HTTP request to the Flask backend.
     *
     * @param {string} endpoint - API endpoint
     * @param {object} options - Fetch options
     * @param {number} timeout - Request timeout in milliseconds
     * @returns {Promise<object>} Parsed API response
     */
    async function request(endpoint, options = {}, timeout = TIMEOUT) {
        const controller = new AbortController();

        const timeoutId = setTimeout(() => {
            controller.abort();
        }, timeout);

        try {
            const apiHeaders = endpoint.startsWith("/api/")
                ? { "X-API-Key": getApiKey() }
                : {};
            const response = await fetch(`${BASE_URL}${endpoint}`, {
                ...options,
                signal: controller.signal,
                headers: {
                    "Content-Type": "application/json",
                    ...options.headers,
                    ...apiHeaders
                }
            });

            if (response.status === 204) {
                return {};
            }

            const contentType = response.headers.get("content-type") || "";

            let data = {};

            if (contentType.includes("application/json")) {
                data = await response.json();
            } else {
                data = await response.text();
            }

            if (!response.ok) {
                const message =
                    typeof data === "object" && data !== null
                        ? data.message || data.error || `HTTP Error ${response.status}`
                        : data || `HTTP Error ${response.status}`;

                const requestError = new Error(message);
                requestError.responseData = data;
                throw requestError;
            }

            return data;

        } catch (error) {
            if (error.name === "AbortError") {
                throw new Error(
                    "Request timed out. Check whether the Flask backend is running."
                );
            }

            if (error instanceof TypeError) {
                throw new Error(
                    "Unable to connect to the backend. Check Flask status and API URL."
                );
            }

            throw error;

        } finally {
            clearTimeout(timeoutId);
        }
    }

    /**
     * API methods for existing backend modules.
     */
    return Object.freeze({

        // Infrastructure systems
        getSystems() {
            return request("/api/systems/");
        },

        monitorSystems() {
            return request("/api/systems/monitor", {
                method: "POST"
            });
        },

        createSystems(systems) {
            return request("/api/systems/bulk", {
                method: "POST",
                body: JSON.stringify(systems)
            });
        },

        provisionManagedVM() {
            return request("/api/systems/virtual-machines/provision", {
                method: "POST"
            });
        },

        destroyManagedVM(systemId, options) {
            return request(`/api/systems/${systemId}/virtual-machine`, {
                method: "DELETE",
                body: JSON.stringify(options)
            }, 300000);
        },

        forceCleanupVM(systemId) {
            return request(`/api/attack-runs/system/${systemId}/force-cleanup`, {
                method: "POST"
            }, 300000);
        },

        getProvisioningLogs() {
            return request("/api/provisioning-logs/");
        },

        // Attack simulations
        getAttackRuns() {
            return request("/api/attack-runs/");
        },

        runControlledSimulation(systemId, scenario, wait = false) {
            return request(
                `/api/attack-runs/simulate${wait ? "?wait=true" : ""}`,
                {
                    method: "POST",
                    body: JSON.stringify({
                        system_id: systemId,
                        scenario
                    })
                },
                600000
            );
        },

        getAttackRunStatus(attackRunId) {
            return request(`/api/attack-runs/${attackRunId}/status`);
        },

        // Collected security logs
        getLogSamples() {
            return request("/api/log-samples/");
        },

        // AI-generated detection rules
        getAIModelStatus() {
            return request("/api/ai-rules/model-status");
        },

        analyzeLogSample(logSampleId) {
            return request("/api/ai-rules/analyze-event", {
                method: "POST",
                body: JSON.stringify({
                    log_sample_id: logSampleId
                })
            }, 180000);
        },
        classifyLogSample(logSampleId) {
            return request("/api/ai-rules/classify-event", {
                method: "POST",
                body: JSON.stringify({
                    log_sample_id: logSampleId
                })
            }, 600000);
        },

        validateAIRule(ruleId) {
            return request(`/api/ai-rules/${ruleId}/validate`, {
                method: "POST"
            }, 90000);
        },

        getAIRules() {
            return request("/api/ai-rules/");
        },

        updateAIRule(ruleId, updates) {
            return request(`/api/ai-rules/${ruleId}`, {
                method: "PUT",
                body: JSON.stringify(updates)
            });
        },

        createAIRule(payload) {
            return request("/api/ai-rules/", {
                method: "POST",
                body: JSON.stringify(payload)
            });
        },

        getEvaluationsByRule(ruleId) {
            return request(`/api/evaluations/ai-rule/${ruleId}`);
        },

        // AI detection evaluations
        getEvaluations() {
            return request("/api/evaluations/");
        },

        runLabeledEvaluation(aiRuleId, labeledEvents) {
            return request(
                "/api/evaluations/run-labeled",
                {
                    method: "POST",
                    body: JSON.stringify({
                        ai_rule_id: aiRuleId,
                        labeled_events: labeledEvents
                    })
                },
                180000
            );
        },

        getResultsSummary() {
            return request("/api/results/summary");
        },

        // Baseline comparisons
        getBaselineComparisons() {
            return request("/api/baseline-comparisons/");
        },

        // Automated response records
        getAutoResponses() {
            return request("/api/auto-responses/");
        },

        // Recovery records
        getRecoveries() {
            return request("/api/recovery/");
        },

        // Splunk connectivity status
        getSplunkConnection() {
            return request("/api/splunk/connection");
        },

        // Backend health check
        getHealth() {
            return request("/health");
        }
    });
})();
