
/*
 * InfraSecure - Frontend Configuration
 *
 * Central configuration for communication with the Flask backend.
 */

window.APP_CONFIG = Object.freeze({
    API_BASE_URL: "http://127.0.0.1:5001",

    // Request timeout in milliseconds
    API_TIMEOUT: 15000,
    API_KEY_SESSION_STORAGE_KEY: "infrasecure_api_key"
});

window.ATTACK_FAILURE_REASONS = Object.freeze({
    ssh_timeout: {
        label: "SSH timeout",
        description: "The SSH-based scenario exceeded its execution timeout."
    },
    recovery_lock: {
        label: "Recovery lock",
        description: "Another recovery operation was active, so the run could not safely start."
    },
    snapshot_timeout: {
        label: "Snapshot timeout",
        description: "Creating the per-run VM snapshot exceeded its timeout."
    },
    snapshot_error: {
        label: "Snapshot error",
        description: "Preparing the per-run VM snapshot failed."
    },
    evidence_error: {
        label: "Evidence error",
        description: "The run's required evidence could not be collected or verified."
    },
    database_error: {
        label: "Database error",
        description: "A database operation failed while recording the run or recovery."
    },
    ssh_error: {
        label: "SSH error",
        description: "An SSH operation failed while executing the scenario."
    },
    scenario_error: {
        label: "Scenario error",
        description: "The scenario failed for a reason other than an SSH timeout."
    },
    recovery_timeout: {
        label: "Recovery timeout",
        description: "Restoring the VM after the run exceeded its timeout."
    },
    recovery_error: {
        label: "Recovery error",
        description: "Restoring the VM after the run failed."
    }
});
