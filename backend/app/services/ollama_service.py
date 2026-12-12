import ipaddress
import json
import re
from urllib.parse import urlsplit

import requests
from flask import current_app


class OllamaError(RuntimeError):
    """Raised when the configured local Ollama service cannot be used."""


class OllamaService:
    RESPONSE_SCHEMA = {
        "type": "object",
        "properties": {
            "detected": {"type": "boolean"},
            "severity": {
                "type": "string",
                "enum": ["informational", "low", "medium", "high", "critical"],
            },
            "confidence": {"type": "number"},
            "title": {"type": "string"},
            "explanation": {"type": "string"},
            "remediation": {"type": "string"},
            "rule_name": {"type": "string"},
            "rule_message_contains": {"type": "string"},
        },
        "required": [
            "detected",
            "severity",
            "confidence",
            "title",
            "explanation",
            "remediation",
            "rule_name",
            "rule_message_contains",
        ],
        "additionalProperties": False,
    }

    @classmethod
    def _base_url(cls):
        base_url = current_app.config.get("OLLAMA_BASE_URL")
        if not isinstance(base_url, str) or not base_url.strip():
            raise OllamaError("The local Ollama URL is not configured")

        parsed = urlsplit(base_url)
        try:
            is_loopback = (
                parsed.hostname == "localhost"
                or (
                    parsed.hostname is not None
                    and ipaddress.ip_address(parsed.hostname).is_loopback
                )
            )
        except ValueError:
            is_loopback = False

        if (
            parsed.scheme != "http"
            or not is_loopback
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise OllamaError(
                "Ollama must use an unauthenticated loopback HTTP address"
            )

        return base_url.rstrip("/")

    @classmethod
    def _model(cls):
        model = current_app.config.get("OLLAMA_MODEL")
        if not isinstance(model, str) or not model.strip():
            raise OllamaError("The Ollama model name is not configured")
        return model.strip()

    @classmethod
    def _timeout(cls):
        timeout = current_app.config.get("OLLAMA_TIMEOUT_SECONDS", 120)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise OllamaError("The Ollama timeout must be a positive integer")
        return timeout

    @classmethod
    def get_status(cls):
        base_url = cls._base_url()
        model = cls._model()

        try:
            # Bandit cannot resolve the validated and capped timeout value.
            response = requests.get(  # nosec B113
                f"{base_url}/api/tags",
                timeout=min(cls._timeout(), 10),
            )
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError) as error:
            raise OllamaError("The local Ollama API is unavailable") from error

        if not isinstance(payload, dict):
            raise OllamaError("Ollama returned an invalid model inventory")

        models = payload.get("models")
        if not isinstance(models, list):
            raise OllamaError("Ollama returned an invalid model inventory")

        available_models = sorted(
            item["name"]
            for item in models
            if isinstance(item, dict)
            and isinstance(item.get("name"), str)
        )
        return {
            "status": "available",
            "base_url": base_url,
            "configured_model": model,
            "model_available": model in available_models,
            "available_models": available_models,
        }

    @classmethod
    def analyze_event(cls, evidence):
        status = cls.get_status()
        model = status["configured_model"]
        if not status["model_available"]:
            raise OllamaError(
                f"The configured Ollama model is not installed: {model}"
            )

        system_prompt = (
            "You are analyzing one supplied defensive lab log event. Use only "
            "the supplied evidence and distinguish event types from the message "
            "and source metadata; do not infer an SSH or authentication event "
            "from scenario context alone. Claim an SSH authentication failure "
            "only when the source is an SSH service and the message explicitly "
            "shows a failure such as 'Invalid user' or 'Failed password'. "
            "Auditd PROCTITLE records are process-execution evidence, not SSH "
            "authentication evidence. When auditd_command is supplied, use "
            "that privacy-sanitized command context instead of guessing from "
            "the encoded PROCTITLE value. Set detected=true only when the "
            "event itself supports the classification. A single failed SSH "
            "authentication is informational and is not proof of brute force, "
            "compromise, or malicious intent. "
            "Do not assign MITRE ATT&CK IDs. Recommend only non-disruptive "
            "verification steps; do not recommend blocking, disabling, deleting, "
            "or terminating anything. Suggest a stable 1-4 word phrase copied "
            "exactly from the event message for a read-only detection search. "
            "Do not include usernames, IP addresses, ports, timestamps, or "
            "other event-specific values in that phrase. Return only the "
            "requested JSON object."
        )
        model_evidence = {
            key: value
            for key, value in evidence.items()
            if key != "model_message"
        }
        model_evidence["message"] = evidence.get(
            "model_message",
            evidence.get("message", ""),
        )
        user_prompt = (
            "Identify what the event actually records, then propose a message "
            "phrase for a read-only rule only if supported. The backend will "
            "independently validate the classification and phrase against the "
            "event and construct the search. Event evidence: "
            + json.dumps(model_evidence, ensure_ascii=True)
        )
        response_schema = json.loads(json.dumps(cls.RESPONSE_SCHEMA))
        message = evidence.get("message", "")
        words = list(re.finditer(r"[A-Za-z]+", message)) if isinstance(
            message,
            str,
        ) else []
        phrase_choices = sorted({
            message[words[index].start():words[index + length - 1].end()]
            for index in range(len(words))
            for length in range(1, min(4, len(words) - index) + 1)
            if re.fullmatch(
                r"[A-Za-z _-]{4,32}",
                message[
                    words[index].start():
                    words[index + length - 1].end()
                ],
            )
        })
        if not phrase_choices:
            raise OllamaError(
                "The event has no safe stable phrase for a detection rule"
            )
        response_schema["properties"]["rule_message_contains"]["enum"] = (
            phrase_choices
        )

        try:
            # Bandit cannot resolve the positive timeout returned by _timeout.
            response = requests.post(  # nosec B113
                f"{status['base_url']}/api/chat",
                json={
                    "model": model,
                    "stream": False,
                    "format": response_schema,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "options": {
                        "temperature": 0,
                        "num_predict": 512,
                    },
                },
                timeout=cls._timeout(),
            )
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError) as error:
            raise OllamaError("Ollama inference failed") from error

        message = payload.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise OllamaError("Ollama returned no analysis content")

        try:
            analysis = json.loads(content)
        except json.JSONDecodeError as error:
            raise OllamaError("Ollama returned invalid JSON") from error

        if not isinstance(analysis, dict):
            raise OllamaError("Ollama returned an invalid analysis object")

        return analysis, payload.get("model", model)
