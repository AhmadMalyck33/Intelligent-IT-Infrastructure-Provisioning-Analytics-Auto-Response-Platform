
import os
from urllib.parse import quote_plus

from dotenv import load_dotenv

load_dotenv()

JOURNAL_SOURCE_PAIRS = frozenset({
    ("ssh.service", "systemd:journal:ssh"),
    ("auditd", "systemd:journal:auditd"),
})


def get_journal_source_pair(journal_event):
    if not isinstance(journal_event, dict):
        return None

    unit = journal_event.get("_SYSTEMD_UNIT")
    if str(journal_event.get("SYSLOG_FACILITY", "")) == "22":
        # The journal forwarder routes facility 22 through the auditd source.
        unit = "auditd"
    return next(
        (pair for pair in JOURNAL_SOURCE_PAIRS if pair[0] == unit),
        None,
    )


class Config:
    # Flask security
    SECRET_KEY = os.getenv("SECRET_KEY")
    INFRASECURE_API_KEY = os.getenv("INFRASECURE_API_KEY")
    SPLUNK_WEBHOOK_TOKEN = os.getenv("SPLUNK_WEBHOOK_TOKEN")
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024
    API_RATE_LIMIT_RULES = {
        ("GET", "/api/ai-rules/model-status"): (30, 60),
        ("POST", "/api/ai-rules/analyze-event"): (10, 60),
        ("POST", "/api/ai-rules/<int:rule_id>/validate"): (5, 60),
        ("POST", "/api/splunk/search/jobs"): (10, 60),
        ("GET", "/api/splunk/search/jobs/<string:sid>"): (30, 60),
        ("POST", "/api/splunk/search/jobs/<string:sid>/ingest"): (10, 60),
        ("POST", "/api/evaluations/run-labeled"): (3, 60),
        ("POST", "/api/attack-runs/simulate"): (2, 300),
        ("GET", "/api/attack-runs/<int:attack_run_id>/status"): (60, 60),
        ("POST", "/api/systems/monitor"): (6, 60),
        ("POST", "/api/systems/virtual-machines/provision"): (1, 300),
        ("POST", "/api/splunk/alerts/ssh-invalid-user"): (30, 60),
    }

    # PostgreSQL database configuration
    DB_USER = quote_plus(os.getenv("DB_USER", "postgres"))
    DB_PASSWORD = quote_plus(os.getenv("DB_PASSWORD", ""))
    DB_HOST = os.getenv("DB_HOST", "localhost")
    DB_PORT = os.getenv("DB_PORT", "5432")
    DB_NAME = os.getenv("DB_NAME", "infrastructure_platform")

    SQLALCHEMY_DATABASE_URI = (
        f"postgresql+psycopg2://{DB_USER}:{DB_PASSWORD}"
        f"@{DB_HOST}:{DB_PORT}/{DB_NAME}"
    )

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SYSTEM_MONITOR_ALLOWED_NETWORKS = ("192.168.56.0/24",)
    SYSTEM_MONITOR_TIMEOUT_SECONDS = 1
    SYSTEM_MONITOR_MAX_WORKERS = 5

    # Splunk HTTP Event Collector configuration
    SPLUNK_INDEX = os.getenv("SPLUNK_INDEX", "fyp_security")
    SPLUNK_HEC_URL = os.getenv("SPLUNK_HEC_URL")
    SPLUNK_HEC_TOKEN = os.getenv("SPLUNK_HEC_TOKEN")
    SPLUNK_HEC_TIMEOUT = int(os.getenv("SPLUNK_HEC_TIMEOUT", "10"))

    # Splunk Management REST API configuration
    SPLUNK_REST_URL = os.getenv(
        "SPLUNK_REST_URL",
        "https://127.0.0.1:8089"
    )

    SPLUNK_REST_USERNAME = os.getenv("SPLUNK_REST_USERNAME")
    SPLUNK_REST_PASSWORD = os.getenv("SPLUNK_REST_PASSWORD")

    # Keep certificate verification enabled; use the local CA bundle when set.
    SPLUNK_TLS_CA_BUNDLE = os.getenv("SPLUNK_TLS_CA_BUNDLE")
    SPLUNK_REST_TIMEOUT = int(
        os.getenv("SPLUNK_REST_TIMEOUT", "30")
    )

    # Local Ollama inference; remote model hosts are not supported.
    OLLAMA_BASE_URL = os.getenv(
        "OLLAMA_BASE_URL",
        "http://127.0.0.1:11434"
    )
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
    OLLAMA_TIMEOUT_SECONDS = int(
        os.getenv("OLLAMA_TIMEOUT_SECONDS", "120")
    )
    AI_RULE_VALIDATION_TIMEOUT_SECONDS = int(
        os.getenv("AI_RULE_VALIDATION_TIMEOUT_SECONDS", "60")
    )

    # Local VirtualBox and Vagrant operation timeouts.
    VBOX_SNAPSHOT_TAKE_TIMEOUT_SECONDS = int(
        os.getenv("VBOX_SNAPSHOT_TAKE_TIMEOUT_SECONDS", "240")
    )
    VBOX_SNAPSHOT_RESTORE_TIMEOUT_SECONDS = int(
        os.getenv("VBOX_SNAPSHOT_RESTORE_TIMEOUT_SECONDS", "240")
    )
    VBOX_SNAPSHOT_DELETE_TIMEOUT_SECONDS = int(
        os.getenv("VBOX_SNAPSHOT_DELETE_TIMEOUT_SECONDS", "120")
    )
    VBOX_SNAPSHOT_LIST_TIMEOUT_SECONDS = int(
        os.getenv("VBOX_SNAPSHOT_LIST_TIMEOUT_SECONDS", "30")
    )
    VBOX_INFO_TIMEOUT_SECONDS = int(
        os.getenv("VBOX_INFO_TIMEOUT_SECONDS", "30")
    )
    VAGRANT_HALT_TIMEOUT_SECONDS = int(
        os.getenv("VAGRANT_HALT_TIMEOUT_SECONDS", "120")
    )
    VAGRANT_UP_TIMEOUT_SECONDS = int(
        os.getenv("VAGRANT_UP_TIMEOUT_SECONDS", "240")
    )
    VAGRANT_SSH_TIMEOUT_SECONDS = int(
        os.getenv("VAGRANT_SSH_TIMEOUT_SECONDS", "60")
    )
    VAGRANT_STATUS_TIMEOUT_SECONDS = int(
        os.getenv("VAGRANT_STATUS_TIMEOUT_SECONDS", "30")
    )
    VAGRANT_RESUME_TIMEOUT_SECONDS = int(
        os.getenv("VAGRANT_RESUME_TIMEOUT_SECONDS", "120")
    )
    VAGRANT_DESTROY_TIMEOUT_SECONDS = int(
        os.getenv("VAGRANT_DESTROY_TIMEOUT_SECONDS", "300")
    )
    SNAPSHOT_MIN_FREE_GB = float(
        os.getenv("SNAPSHOT_MIN_FREE_GB", "10")
    )
    RECOVERY_RECONCILER_ON_STARTUP = (
        os.getenv("RECOVERY_RECONCILER_ON_STARTUP", "true").lower()
        == "true"
    )
    ATTACK_RUN_RECONCILER_ON_STARTUP = (
        os.getenv("ATTACK_RUN_RECONCILER_ON_STARTUP", "true").lower()
        == "true"
    )
    RECOVERY_STALE_MAX_AGE_MINUTES = int(
        os.getenv("RECOVERY_STALE_MAX_AGE_MINUTES", "60")
    )

    # Optional local CPU-only SmolLM2 PEFT LoRA advisory; disabled by default.
    AI_CLASSIFIER_ENABLED = (
        os.getenv("AI_CLASSIFIER_ENABLED", "false").lower() == "true"
    )
    AI_CLASSIFIER_ADAPTER_DIR = os.getenv("AI_CLASSIFIER_ADAPTER_DIR", "")
    AI_CLASSIFIER_MAX_INPUT_TOKENS = int(
        os.getenv("AI_CLASSIFIER_MAX_INPUT_TOKENS", "512")
    )
    AI_CLASSIFIER_MAX_NEW_TOKENS = int(
        os.getenv("AI_CLASSIFIER_MAX_NEW_TOKENS", "96")
    )

    AUTO_RESPONSE_EXECUTION_ENABLED = (
        os.getenv("AUTO_RESPONSE_EXECUTION_ENABLED", "false").lower()
        == "true"
    )
    AUTO_RESPONSE_CONFIDENCE_THRESHOLD = float(
        os.getenv("AUTO_RESPONSE_CONFIDENCE_THRESHOLD", "0.8")
    )
