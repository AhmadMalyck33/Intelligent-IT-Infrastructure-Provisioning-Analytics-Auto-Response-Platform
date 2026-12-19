import json
import threading
from pathlib import Path
from typing import Any

from flask import current_app


MODEL_ID = "HuggingFaceTB/SmolLM2-135M-Instruct"
MODEL_REVISION = "12fd25f77366fa6b3b4b768ec3050bf629380bac"
ARTIFACT_TYPE = "peft_lora_adapter"
ARTIFACT_VERSION = "1"
CLASSIFICATION_HEAD_ARTIFACT_TYPE = "frozen_smollm2_linear_head"
CLASSIFICATION_HEAD_ARTIFACT_VERSION = "1"
NAIVE_BAYES_ARTIFACT_TYPE = "word_ngram_multinomial_naive_bayes"
NAIVE_BAYES_ARTIFACT_VERSION = "1"
VALID_CATEGORIES = frozenset({
    "Brute Force Attack",
    "Command Injection",
    "Cross-Site Scripting (XSS)",
    "Data Exfiltration Indicators",
    "Denial of Service (DoS)",
    "Directory Traversal",
    "Malware Execution Indicators",
    "Network Reconnaissance",
    "Port Scanning",
    "SQL Injection",
    "SSH Brute Force",
    "Suspicious File Modification",
    "Suspicious PowerShell Execution",
    "Suspicious Privilege Escalation",
    "Unauthorized Access",
    "None",
})
VALID_SEVERITIES = frozenset({"low", "medium", "high"})
SYSTEM_PROMPT = (
    "You are a defensive cybersecurity event classifier. Classify only from "
    "the supplied event evidence. Return exactly one JSON object with exactly "
    "these fields in this order: detected (boolean), category (string), "
    "severity (low, medium, or high), and explanation (string). Do not add "
    "Markdown, comments, or text outside the JSON object. Use only one of "
    "these exact category strings: Brute Force Attack, Command Injection, "
    "Cross-Site Scripting (XSS), Data Exfiltration Indicators, Denial of "
    "Service (DoS), Directory Traversal, Malware Execution Indicators, "
    "Network Reconnaissance, Port Scanning, SQL Injection, SSH Brute Force, "
    "Suspicious File Modification, Suspicious PowerShell Execution, "
    "Suspicious Privilege Escalation, Unauthorized Access, or None. The "
    "fields must agree: detected is true if and only if category is not "
    '"None"; when category is "None", detected must be false and severity '
    "must be low. For any listed attack category, detected must be true. "
    "Do not invent a MITRE ATT&CK ID, intent, compromise, or facts not in "
    "the event."
)


class ClassifierError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class SmolLM2ClassifierService:
    _runtime_lock = threading.Lock()
    _runtime_key: tuple[str, str, str] | None = None
    _runtime: tuple[Any, Any, Any] | None = None

    @classmethod
    def _result_base(cls, enabled: bool, status: str) -> dict[str, Any]:
        return {
            "enabled": enabled,
            "status": status,
            "model": MODEL_ID,
            "model_name": MODEL_ID,
            "model_revision": MODEL_REVISION,
            "artifact_type": ARTIFACT_TYPE,
            "artifact_version": ARTIFACT_VERSION,
            "requires_human_review": True,
        }

    @classmethod
    def model_status(cls) -> dict[str, Any]:
        enabled = bool(current_app.config.get("AI_CLASSIFIER_ENABLED", False))
        adapter_value = current_app.config.get("AI_CLASSIFIER_ADAPTER_DIR")
        adapter_dir = (
            Path(adapter_value)
            if isinstance(adapter_value, str) and adapter_value.strip()
            else None
        )
        if not enabled:
            status = "disabled"
        elif adapter_dir is None or not adapter_dir.is_dir():
            status = "unavailable"
        elif cls._runtime is not None:
            status = "loaded_ready"
        else:
            status = "configured_not_loaded"
        return {
            **cls._result_base(enabled, status),
            "runtime": "local_cpu",
        }

    @classmethod
    def _load_runtime(cls, adapter_dir: Path):
        if not adapter_dir.is_dir():
            raise ClassifierError(
                "adapter_not_found",
                "The configured local classifier adapter directory is missing.",
            )

        key = (str(adapter_dir.resolve()), MODEL_ID, MODEL_REVISION)
        if cls._runtime is not None and cls._runtime_key == key:
            return cls._runtime

        with cls._runtime_lock:
            if cls._runtime is not None and cls._runtime_key == key:
                return cls._runtime

            try:
                import torch
                from peft import PeftModel
                from transformers import AutoModelForCausalLM, AutoTokenizer
            except ImportError as error:
                raise ClassifierError(
                    "classifier_dependencies_missing",
                    "CPU classifier dependencies are not installed.",
                ) from error

            try:
                tokenizer = AutoTokenizer.from_pretrained(
                    MODEL_ID,
                    revision=MODEL_REVISION,
                    local_files_only=True,
                )
                base_model = AutoModelForCausalLM.from_pretrained(
                    MODEL_ID,
                    revision=MODEL_REVISION,
                    torch_dtype=torch.float32,
                    low_cpu_mem_usage=True,
                    local_files_only=True,
                ).to("cpu")
                model = PeftModel.from_pretrained(
                    base_model,
                    str(adapter_dir),
                    is_trainable=False,
                )
                model.to("cpu")
                model.eval()
            except (
                ImportError,
                KeyError,
                OSError,
                RuntimeError,
                ValueError,
            ) as error:
                raise ClassifierError(
                    "classifier_model_load_failed",
                    "The local classifier model or adapter could not be loaded.",
                ) from error

            cls._runtime = (torch, model, tokenizer)
            cls._runtime_key = key
            return cls._runtime

    @staticmethod
    def _reject_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_json_key")
            result[key] = value
        return result

    @classmethod
    def _parse_output(cls, text: str):
        try:
            value, end = json.JSONDecoder(
                object_pairs_hook=cls._reject_duplicate_keys,
            ).raw_decode(text.strip())
        except ValueError:
            return None, "invalid_json"

        if text.strip()[end:].strip():
            return None, "text_after_json"
        required_fields = {"detected", "category", "severity", "explanation"}
        if not isinstance(value, dict) or set(value) != required_fields:
            return None, "invalid_schema"
        if not isinstance(value["detected"], bool) or not all(
            isinstance(value[field], str)
            for field in ("category", "severity", "explanation")
        ):
            return None, "invalid_field_type"
        if value["category"] not in VALID_CATEGORIES:
            return None, "invalid_category"
        if value["severity"] not in VALID_SEVERITIES:
            return None, "invalid_severity"
        if not value["explanation"].strip() or len(value["explanation"]) > 2000:
            return None, "invalid_explanation"
        if value["detected"] != (value["category"] != "None"):
            return None, "contradictory_detection"
        if not value["detected"] and value["severity"] != "low":
            return None, "invalid_benign_severity"
        return {
            "detected": value["detected"],
            "category": value["category"],
            "severity": value["severity"],
            "explanation": value["explanation"].strip(),
        }, None

    @classmethod
    def score_log_sample(cls, sample, event_text: str) -> dict[str, Any]:
        enabled = bool(current_app.config.get("AI_CLASSIFIER_ENABLED", False))
        if not enabled:
            return cls._result_base(False, "disabled")

        if not isinstance(event_text, str):
            result = cls._result_base(True, "invalid_input")
            result["error_code"] = "event_text_must_be_string"
            return result
        if not event_text.strip():
            result = cls._result_base(True, "invalid_input")
            result["error_code"] = "empty_event_text"
            return result

        adapter_value = current_app.config.get("AI_CLASSIFIER_ADAPTER_DIR")
        if not isinstance(adapter_value, str) or not adapter_value.strip():
            raise ClassifierError(
                "adapter_path_not_configured",
                "AI_CLASSIFIER_ADAPTER_DIR must point to a local adapter.",
            )

        try:
            torch, model, tokenizer = cls._load_runtime(Path(adapter_value))
            prompt_ids = tokenizer.apply_chat_template(
                [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": event_text},
                ],
                tokenize=True,
                add_generation_prompt=True,
                return_tensors="pt",
            )
            if hasattr(prompt_ids, "get") and not hasattr(prompt_ids, "shape"):
                prompt_ids = prompt_ids.get("input_ids")
            if hasattr(prompt_ids, "shape"):
                prompt_ids = prompt_ids
            else:
                result = cls._result_base(True, "invalid_output")
                result["error_code"] = "tokenizer_output_not_tensor"
                return result
            max_input_tokens = current_app.config.get(
                "AI_CLASSIFIER_MAX_INPUT_TOKENS",
                512,
            )
            if prompt_ids.shape[1] > max_input_tokens:
                result = cls._result_base(True, "invalid_input")
                result["error_code"] = "input_exceeds_token_limit"
                return result

            prompt_ids = prompt_ids.to("cpu")
            with torch.inference_mode():
                generated = model.generate(
                    input_ids=prompt_ids,
                    max_new_tokens=current_app.config.get(
                        "AI_CLASSIFIER_MAX_NEW_TOKENS",
                        96,
                    ),
                    do_sample=False,
                    pad_token_id=tokenizer.eos_token_id,
                    use_cache=True,
                )
            output = tokenizer.decode(
                generated[0, prompt_ids.shape[1]:],
                skip_special_tokens=True,
            )
        except ClassifierError:
            raise
        except (
            IndexError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ) as error:
            raise ClassifierError(
                "classifier_inference_failed",
                "Local classifier inference failed.",
            ) from error

        prediction, invalid_reason = cls._parse_output(output)
        result = cls._result_base(True, "scored" if prediction else "invalid_output")
        result["log_sample_id"] = sample.id
        if prediction is None:
            result["error_code"] = invalid_reason
        else:
            result["prediction"] = prediction
        return result

    @classmethod
    def unavailable_result(cls, error_code: str) -> dict[str, Any]:
        result = cls._result_base(True, "unavailable")
        result["error_code"] = error_code
        return result
