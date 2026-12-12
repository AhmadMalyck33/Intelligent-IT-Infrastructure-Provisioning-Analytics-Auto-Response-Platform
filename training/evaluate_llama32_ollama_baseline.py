"""Evaluate the installed Ollama base tag on the synthetic-600 test split."""

import argparse
import http.client
import json
import os
import re
import shlex
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse
from typing import Any

if __package__:
    from .llama32_synthetic600_experiment import (
        DEFAULT_DATA_DIR,
        DEFAULT_OLLAMA_MODEL,
        OLLAMA_BASELINE_METADATA,
        MODEL_ID,
        MODEL_REVISION,
        REPOSITORY_ROOT,
        parse_model_output,
        score_predictions,
        validate_dataset,
    )
else:
    from llama32_synthetic600_experiment import (
        DEFAULT_DATA_DIR,
        DEFAULT_OLLAMA_MODEL,
        OLLAMA_BASELINE_METADATA,
        MODEL_ID,
        MODEL_REVISION,
        REPOSITORY_ROOT,
        parse_model_output,
        score_predictions,
        validate_dataset,
    )


class OllamaAPIError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        endpoint: str,
        status_code: int | None = None,
        completed_examples: int = 0,
        invalid_model_outputs_completed: int = 0,
    ) -> None:
        super().__init__(message)
        self.endpoint = endpoint
        self.status_code = status_code
        self.completed_examples = completed_examples
        self.invalid_model_outputs_completed = invalid_model_outputs_completed


def _validate_local_url(value: str) -> str:
    parsed = urlparse(value)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost"}
        or parsed.port != 11434
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
    ):
        raise ValueError(
            "Ollama baseline evaluation is restricted to "
            "http://127.0.0.1:11434 or http://localhost:11434"
        )
    return value.rstrip("/")


def _request_json(
    url: str,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data = (
        json.dumps(payload).encode("utf-8")
        if payload is not None
        else None
    )
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST" if data is not None else "GET",
    )
    endpoint = urlparse(url).path
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raise OllamaAPIError(
            f"Ollama returned HTTP {error.code} at {endpoint}",
            endpoint=endpoint,
            status_code=error.code,
        ) from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise OllamaAPIError(
            f"Ollama connection failed at {endpoint}: {error}",
            endpoint=endpoint,
        ) from error
    except http.client.HTTPException as error:
        raise OllamaAPIError(
            f"Ollama response failed at {endpoint}: {error}",
            endpoint=endpoint,
        ) from error
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise OllamaAPIError(
            f"Ollama returned malformed JSON at {endpoint}",
            endpoint=endpoint,
        ) from error
    if not isinstance(result, dict):
        raise OllamaAPIError(
            f"Ollama returned a non-object JSON response at {endpoint}",
            endpoint=endpoint,
        )
    if "error" in result:
        raise OllamaAPIError(
            f"Ollama API error at {endpoint}: {result['error']}",
            endpoint=endpoint,
        )
    return result


def _predict_ollama(
    *,
    base_url: str,
    model: str,
    rows: list[dict[str, Any]],
    categories: set[str],
    seed: int,
    max_new_tokens: int,
) -> list[dict[str, Any] | None]:
    predictions = []
    for row in rows:
        try:
            result = _request_json(
                f"{base_url}/api/chat",
                {
                    "model": model,
                    "messages": row["messages"][:-1],
                    "stream": False,
                    "options": {
                        "temperature": 0,
                        "seed": seed,
                        "num_predict": max_new_tokens,
                    },
                },
            )
            if "error" in result:
                raise OllamaAPIError(
                    f"Ollama API error at /api/chat: {result['error']}",
                    endpoint="/api/chat",
                )
            message = result.get("message")
            content = (
                message.get("content")
                if isinstance(message, dict)
                else None
            )
            if not isinstance(content, str) or not content.strip():
                raise OllamaAPIError(
                    "Ollama chat response is missing non-empty "
                    "string message.content",
                    endpoint="/api/chat",
                )
            predictions.append(
                parse_model_output(content, categories)
            )
        except OllamaAPIError as error:
            raise OllamaAPIError(
                str(error),
                endpoint=error.endpoint,
                status_code=error.status_code,
                completed_examples=len(predictions),
                invalid_model_outputs_completed=sum(
                    prediction is None for prediction in predictions
                ),
            ) from error
    return predictions


def _write_exclusive(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _read_dotenv_ollama_model(path: Path) -> str | None:
    if not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(
            r"^\s*(?:export\s+)?OLLAMA_MODEL\s*=\s*(.*?)\s*$",
            line,
        )
        if match is None:
            continue
        raw_value = match.group(1)
        if "$" in raw_value:
            raise ValueError(
                f"Cannot safely resolve OLLAMA_MODEL interpolation in {path}"
            )
        tokens = shlex.split(raw_value, comments=True, posix=True)
        if len(tokens) > 1:
            raise ValueError(f"Invalid OLLAMA_MODEL value in {path}")
        return tokens[0] if tokens else ""
    return None


def _application_model_setting() -> tuple[str, str]:
    process_value = os.environ.get("OLLAMA_MODEL")
    dotenv_path = REPOSITORY_ROOT / "backend" / ".env"
    dotenv_value = _read_dotenv_ollama_model(dotenv_path)
    if (
        process_value is not None
        and dotenv_value is not None
        and process_value != dotenv_value
    ):
        raise ValueError(
            "OLLAMA_MODEL differs between the evaluator process environment "
            "and backend/.env; refusing to guess the active application model"
        )
    if process_value is not None:
        return process_value, "process environment"
    if dotenv_value is not None:
        return dotenv_value, "backend/.env"
    return DEFAULT_OLLAMA_MODEL, "application default"


def _model_tag_digest(tags_response: dict[str, Any], model: str) -> str:
    models = tags_response.get("models")
    if not isinstance(models, list):
        raise OllamaAPIError(
            "Ollama /api/tags response is missing its models list",
            endpoint="/api/tags",
        )
    for entry in models:
        if (
            isinstance(entry, dict)
            and model in {entry.get("name"), entry.get("model")}
        ):
            digest = entry.get("digest")
            if isinstance(digest, str):
                raw_digest = digest.removeprefix("sha256:").lower()
                if re.fullmatch(r"[0-9a-f]{64}", raw_digest):
                    return f"sha256:{raw_digest}"
            raise OllamaAPIError(
                "Ollama /api/tags returned an invalid model digest",
                endpoint="/api/tags",
            )
    raise ValueError(f"Ollama model tag is not installed: {model}")


def _validate_model_identity(
    *,
    tags_response: dict[str, Any],
    model_info: dict[str, Any],
    server_version: str,
    model: str,
    application_model: str,
    application_model_source: str,
) -> dict[str, Any]:
    if model != DEFAULT_OLLAMA_MODEL or application_model != model:
        raise ValueError(
            "Ollama comparison model does not match the application's "
            f"configured model {application_model!r}"
        )
    tag_digest = _model_tag_digest(tags_response, model)
    expected_digest = OLLAMA_BASELINE_METADATA["model_manifest_sha256"]
    if tag_digest != expected_digest:
        raise ValueError(
            "Installed Ollama tag digest changed: expected "
            f"{expected_digest}, found {tag_digest}. Inspect the model "
            "manifest before changing the pinned digest."
        )
    details = model_info.get("details")
    required_detail_fields = (
        "format",
        "family",
        "parameter_size",
        "quantization_level",
    )
    if not isinstance(details, dict) or any(
        not isinstance(details.get(key), str)
        for key in required_detail_fields
    ):
        raise OllamaAPIError(
            "Ollama /api/show response is missing required model details",
            endpoint="/api/show",
        )
    expected_details = {
        "format": OLLAMA_BASELINE_METADATA["model_format"],
        "family": OLLAMA_BASELINE_METADATA["model_family"],
        "parameter_size": OLLAMA_BASELINE_METADATA["model_type"],
        "quantization_level": OLLAMA_BASELINE_METADATA["quantization"],
    }
    if any(
        details.get(key) != expected_value
        for key, expected_value in expected_details.items()
    ):
        raise ValueError(
            "Installed Ollama model metadata differs from the inspected "
            f"model: expected {expected_details}, found {details}"
        )
    return {
        "tag": model,
        "manifest_digest": tag_digest,
        "config_digest": OLLAMA_BASELINE_METADATA["model_config_digest"],
        "model_layer_digest": OLLAMA_BASELINE_METADATA["model_layer_digest"],
        "server_version": server_version,
        "details": details,
        "application_model_source": application_model_source,
        "exact_hugging_face_checkpoint_match_verified": False,
    }


def _assert_output_artifacts_available(experiment_dir: Path) -> None:
    output_paths = (
        experiment_dir / "ollama_base_evaluation.json",
        experiment_dir / "ollama_base_predictions.jsonl",
        experiment_dir / "ollama_base_api_failure.json",
    )
    existing = [path.name for path in output_paths if path.exists()]
    if existing:
        raise FileExistsError(
            "Refusing to overwrite existing Ollama evaluator artifacts: "
            + ", ".join(existing)
        )


def _write_api_failure(
    experiment_dir: Path,
    error: OllamaAPIError,
    *,
    expected_examples: int,
) -> Path:
    failure_path = experiment_dir / "ollama_base_api_failure.json"
    _write_exclusive(
        failure_path,
        {
            "schema_version": 1,
            "status": "failed",
            "failure_kind": "ollama_api_error",
            "api_error_count": 1,
            "api_error": {
                "message": str(error),
                "endpoint": error.endpoint,
                "http_status": error.status_code,
            },
            "completed_examples": error.completed_examples,
            "invalid_model_outputs_completed": (
                error.invalid_model_outputs_completed
            ),
            "expected_examples": expected_examples,
        },
    )
    return failure_path


def _write_success_artifacts(
    experiment_dir: Path,
    rows: list[dict[str, Any]],
    predictions: list[dict[str, Any] | None],
    report: dict[str, Any],
) -> tuple[Path, Path]:
    if (
        len(predictions) != len(rows)
        or report.get("test_examples") != len(rows)
    ):
        raise ValueError(
            "Refusing to write a successful report for incomplete evaluation"
        )
    _assert_output_artifacts_available(experiment_dir)
    report_path = experiment_dir / "ollama_base_evaluation.json"
    prediction_path = experiment_dir / "ollama_base_predictions.jsonl"
    with prediction_path.open("x", encoding="utf-8") as handle:
        for row, prediction in zip(rows, predictions):
            handle.write(
                json.dumps(
                    {
                        "sample_id": row["sample_id"],
                        "source_group_id": row["_source_group_id"],
                        "expected": row["_target"],
                        "ollama_prediction": prediction,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
                + "\n"
            )
    _write_exclusive(report_path, report)
    return report_path, prediction_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run the unchanged local Ollama base model against the exact "
            "synthetic-600 test rows used by the QLoRA experiment."
        )
    )
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument(
        "--experiment-dir",
        type=Path,
        required=True,
        help="Downloaded/local experiment output containing evaluation.json",
    )
    parser.add_argument(
        "--ollama-url",
        default="http://127.0.0.1:11434",
    )
    parser.add_argument("--model", default=DEFAULT_OLLAMA_MODEL)
    parser.add_argument("--seed", type=int, default=20261212)
    parser.add_argument("--max-new-tokens", type=int, default=128)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    base_url = _validate_local_url(args.ollama_url)
    if args.model != DEFAULT_OLLAMA_MODEL:
        raise ValueError(
            f"Expected the unchanged application model {DEFAULT_OLLAMA_MODEL}"
        )
    if args.seed < 0 or args.max_new_tokens < 1:
        raise ValueError("seed must be non-negative and max tokens positive")

    experiment_dir = args.experiment_dir.resolve()
    experiment_report_path = experiment_dir / "evaluation.json"
    if not experiment_report_path.is_file():
        raise FileNotFoundError(
            f"Training evaluation report not found: {experiment_report_path}"
        )
    experiment_report = json.loads(
        experiment_report_path.read_text(encoding="utf-8")
    )
    run_status_path = experiment_dir / "run_status.json"
    if not run_status_path.is_file():
        raise FileNotFoundError(
            "Completed training status marker is missing: "
            f"{run_status_path}"
        )
    run_status = json.loads(run_status_path.read_text(encoding="utf-8"))
    if (
        run_status.get("status") != "completed"
        or experiment_report.get("status") != "completed"
    ):
        raise ValueError(
            "Refusing to evaluate an incomplete training experiment"
        )
    dataset_report, splits = validate_dataset(data_dir=args.data_dir)
    test_metadata = dataset_report["dataset"]["splits"]["test"]
    if (
        experiment_report.get("provenance") != "SYNTHETIC"
        or experiment_report.get("model_id") != MODEL_ID
        or experiment_report.get("model_revision") != MODEL_REVISION
        or experiment_report.get("test_split_sha256")
        != test_metadata["sha256"]
        or experiment_report.get("test_examples") != len(splits["test"])
    ):
        raise ValueError(
            "Experiment report does not match the pinned model and test split"
        )
    predictions_path = experiment_dir / "test_predictions.jsonl"
    if not predictions_path.is_file():
        raise FileNotFoundError(
            f"Test predictions are missing: {predictions_path}"
        )
    recorded_rows = [
        json.loads(line)
        for line in predictions_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    expected_ids = [row["sample_id"] for row in splits["test"]]
    if [row.get("sample_id") for row in recorded_rows] != expected_ids:
        raise ValueError(
            "Experiment predictions do not match test sample order"
        )

    _assert_output_artifacts_available(experiment_dir)
    application_model, application_model_source = (
        _application_model_setting()
    )
    if application_model != args.model:
        raise ValueError(
            "The application model resolves to "
            f"{application_model!r} from {application_model_source}; "
            f"the evaluator is pinned to {args.model!r}"
        )
    try:
        tags_response = _request_json(f"{base_url}/api/tags")
        model_info = _request_json(
            f"{base_url}/api/show",
            {"model": args.model},
        )
        version_response = _request_json(f"{base_url}/api/version")
        server_version = version_response.get("version")
        if not isinstance(server_version, str) or not server_version:
            raise OllamaAPIError(
                "Ollama version response is missing string version",
                endpoint="/api/version",
            )
        model_identity = _validate_model_identity(
            tags_response=tags_response,
            model_info=model_info,
            server_version=server_version,
            model=args.model,
            application_model=application_model,
            application_model_source=application_model_source,
        )
        ollama_predictions = _predict_ollama(
            base_url=base_url,
            model=args.model,
            rows=splits["test"],
            categories={
                row["_target"]["category"]
                for row in splits["train"]
                if row["_target"]["detected"]
            },
            seed=args.seed,
            max_new_tokens=args.max_new_tokens,
        )
    except OllamaAPIError as error:
        failure_path = _write_api_failure(
            experiment_dir,
            error,
            expected_examples=len(splits["test"]),
        )
        raise OllamaAPIError(
            f"{error}; unsuccessful evaluation details: {failure_path}",
            endpoint=error.endpoint,
            status_code=error.status_code,
            completed_examples=error.completed_examples,
            invalid_model_outputs_completed=(
                error.invalid_model_outputs_completed
            ),
        ) from error
    if len(ollama_predictions) != len(splits["test"]):
        raise ValueError(
            "Ollama returned an incomplete prediction list; no report written"
        )
    categories = sorted({
        row["_target"]["category"]
        for row in splits["train"]
        if row["_target"]["detected"]
    })
    ollama_metrics = score_predictions(
        splits["test"],
        ollama_predictions,
        categories,
    )
    report = {
        "schema_version": 1,
        "status": "completed",
        "provenance": "SYNTHETIC",
        "real_lab_performance_claim": False,
        "model": args.model,
        "model_identity": model_identity,
        "api_errors": {
            "count": 0,
            "note": "Any API error aborts evaluation and writes a failure artifact.",
        },
        "experiment_id": experiment_report.get("experiment_id"),
        "test_split_sha256": test_metadata["sha256"],
        "test_examples": len(splits["test"]),
        "independent_test_source_groups": (
            dataset_report["dataset"]["splits"]["test"]["source_groups"]
        ),
        "generation": {
            "temperature": 0,
            "seed": args.seed,
            "num_predict": args.max_new_tokens,
        },
        "metrics": ollama_metrics,
        "same_test_set_comparison": {
            "ollama_application_base": ollama_metrics,
            "pinned_hugging_face_base": (
                experiment_report["evaluation"]["base_model"]
            ),
            "fine_tuned_peft_adapter": (
                experiment_report["evaluation"]["fine_tuned_adapter"]
            ),
            "caveat": (
                "The installed Ollama GGUF digest is recorded separately; "
                "its exact upstream HF checkpoint revision is not known."
            ),
        },
        "warning": (
            "Synthetic pipeline experiment only. Do not present these metrics "
            "as real-lab or real-world detection performance."
        ),
    }
    report_path, _ = _write_success_artifacts(
        experiment_dir,
        splits["test"],
        ollama_predictions,
        report,
    )
    print(json.dumps({
        "report": str(report_path),
        "metrics": ollama_metrics,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
