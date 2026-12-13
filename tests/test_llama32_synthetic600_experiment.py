import contextlib
import http.client
import io
import json
import sys
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

from training.evaluate_llama32_ollama_baseline import (
    OllamaAPIError,
    _application_model_setting,
    _model_tag_digest,
    _predict_ollama,
    _request_json,
    _validate_model_identity,
    _validate_local_url,
    _write_api_failure,
    _write_success_artifacts,
)
from training.llama32_synthetic600_experiment import (
    MODEL_ID,
    MODEL_REVISION,
    OLLAMA_BASELINE_METADATA,
    EXPECTED_TRAINING_PACKAGES,
    _import_bitsandbytes,
    _validate_bitsandbytes_cuda_backend,
    _validate_cuda_qlora_runtime,
    _validate_python_runtime,
    _validate_torch_runtime_version,
    _validate_training_package_versions,
    _assert_output_directory_available,
    _create_run_directory,
    _get_hf_token,
    parse_model_output,
    score_predictions,
    validate_model_architecture,
    validate_source_group_integrity,
    validate_dataset,
)
import training.llama32_synthetic600_experiment as experiment


def test_synthetic_dataset_manifest_and_original_groups_validate():
    report, splits = validate_dataset()

    assert report["provenance"] == "SYNTHETIC"
    assert report["real_lab_performance_claim"] is False
    assert report["model"]["hugging_face_id"] == MODEL_ID
    assert report["model"]["hugging_face_revision"] == MODEL_REVISION
    assert report["dataset"]["expected_source_records"] == 200
    assert report["dataset"]["cross_split_source_groups"] == 0
    assert {
        role: len(rows)
        for role, rows in splits.items()
    } == {
        "train": 480,
        "validation": 60,
        "test": 60,
    }
    assert {
        role: report["dataset"]["splits"][role]["source_groups"]
        for role in ("train", "validation", "test")
    } == {
        "train": 160,
        "validation": 20,
        "test": 20,
    }
    assert all(
        row["_target"]["category"] != "benign"
        for rows in splits.values()
        for row in rows
    )


def test_model_config_must_match_pinned_llama32_3b_architecture():
    actual = {
        "architectures": ["LlamaForCausalLM"],
        "model_type": "llama",
        "hidden_size": 3072,
        "num_hidden_layers": 28,
        "num_attention_heads": 24,
        "num_key_value_heads": 8,
        "vocab_size": 128256,
    }

    assert validate_model_architecture(SimpleNamespace(**actual)) == actual
    with pytest.raises(ValueError, match="does not match"):
        validate_model_architecture(
            SimpleNamespace(**{**actual, "num_hidden_layers": 32})
        )


def test_python_and_pinned_package_versions_accept_colab_py313(monkeypatch):
    _validate_python_runtime((3, 13))
    with pytest.raises(RuntimeError, match="supports Python"):
        _validate_python_runtime((3, 14))
    with pytest.raises(RuntimeError, match="supports Python"):
        _validate_python_runtime((3, 9))

    installed = {
        **EXPECTED_TRAINING_PACKAGES,
        "torch": "2.14.1+cu130",
        "numpy": "2.2.0",
        "packaging": "24.2",
        "PyYAML": "6.0.2",
        "regex": "2024.11.6",
        "requests": "2.32.3",
        "filelock": "3.16.1",
        "tqdm": "4.67.1",
        "psutil": "6.1.0",
        "typing_extensions": "4.12.2",
    }

    def package_version(package):
        if package not in installed:
            raise experiment.importlib.metadata.PackageNotFoundError(package)
        return installed[package]

    monkeypatch.setattr(experiment.sys, "version_info", (3, 13, 0))
    monkeypatch.setattr(
        experiment.importlib.metadata,
        "version",
        package_version,
    )
    versions = _validate_training_package_versions()

    assert versions["torch"] == "2.14.1+cu130"
    assert versions["bitsandbytes"] == "0.51.0"
    assert versions["huggingface-hub"] == "0.36.0"
    assert versions["tokenizers"] == "0.21.1"
    assert versions["triton"] == "not-installed"


def test_qlora_requirements_match_driver_package_pins():
    requirements_path = (
        Path(__file__).resolve().parents[1]
        / "training"
        / "requirements-llama32-qlora.txt"
    )
    requirements = {
        name: version
        for line in requirements_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
        for name, version in [line.split("==", maxsplit=1)]
    }

    assert requirements == EXPECTED_TRAINING_PACKAGES


def test_bitsandbytes_import_failure_stops_before_model_loading(monkeypatch):
    def missing_module(name):
        assert name == "bitsandbytes"
        raise ImportError("native extension unavailable")

    monkeypatch.setattr(experiment.importlib, "import_module", missing_module)
    with pytest.raises(RuntimeError, match="could not be imported"):
        _import_bitsandbytes()


@pytest.mark.parametrize(
    "version",
    ["2.6.0", "2.14.1+cu130", "2.15.0+cu132"],
)
def test_torch_version_guard_accepts_bitsandbytes_supported_versions(version):
    _validate_torch_runtime_version(version)


@pytest.mark.parametrize("version", ["2.5.1+cu124", "3.0.0", "unknown"])
def test_torch_version_guard_rejects_unsupported_versions(version):
    with pytest.raises(RuntimeError, match="PyTorch|parse"):
        _validate_torch_runtime_version(version)


def test_bitsandbytes_backend_requires_cuda_binary_matching_torch_runtime():
    extension = SimpleNamespace(
        BNB_BACKEND="CUDA",
        lib=SimpleNamespace(compiled_with_cuda=True),
        get_available_cuda_binary_versions=lambda: ["12.8", "13.0"],
    )
    backend = _validate_bitsandbytes_cuda_backend(
        SimpleNamespace(cextension=extension),
        "13.0",
    )

    assert backend == {
        "backend": "CUDA",
        "runtime_version": "13.0",
        "available_cuda_binary_versions": ["12.8", "13.0"],
    }
    with pytest.raises(RuntimeError, match="no CUDA 13.0 binary"):
        _validate_bitsandbytes_cuda_backend(
            SimpleNamespace(
                cextension=SimpleNamespace(
                    BNB_BACKEND="CUDA",
                    lib=SimpleNamespace(compiled_with_cuda=True),
                    get_available_cuda_binary_versions=lambda: ["12.8"],
                )
            ),
            "13.0",
        )
    with pytest.raises(RuntimeError, match="CUDA-compiled"):
        _validate_bitsandbytes_cuda_backend(
            SimpleNamespace(
                cextension=SimpleNamespace(
                    BNB_BACKEND="CPU",
                    lib=SimpleNamespace(compiled_with_cuda=False),
                )
            ),
            "13.0",
        )


def test_cuda_qlora_preflight_executes_nf4_forward_and_records_gpu_runtime():
    calls = []

    class FakeLinear4bit:
        def __init__(self, *_args, **kwargs):
            assert kwargs["quant_type"] == "nf4"
            self.weight = SimpleNamespace(
                quant_type="nf4",
                quant_state=None,
            )

        def to(self, _device):
            self.weight.quant_state = object()
            return self

        def __call__(self, _inputs):
            calls.append("forward")
            return SimpleNamespace(shape=(2, 16))

    properties = SimpleNamespace(name="Tesla T4", total_memory=15_600_000_000)
    fake_torch = SimpleNamespace(
        __version__="2.14.1+cu130",
        version=SimpleNamespace(cuda="13.0"),
        cuda=SimpleNamespace(
            is_available=lambda: True,
            device_count=lambda: 1,
            get_device_capability=lambda _index: (7, 5),
            synchronize=lambda: None,
            empty_cache=lambda: None,
            get_device_properties=lambda _index: properties,
        ),
        device=lambda name: name,
        randn=lambda *_args, **_kwargs: object(),
        inference_mode=contextlib.nullcontext,
    )
    fake_bitsandbytes = SimpleNamespace(
        nn=SimpleNamespace(Linear4bit=FakeLinear4bit),
        cextension=SimpleNamespace(
            BNB_BACKEND="CUDA",
            lib=SimpleNamespace(compiled_with_cuda=True),
            get_available_cuda_binary_versions=lambda: ["13.0"],
        ),
    )

    result = _validate_cuda_qlora_runtime(
        fake_torch,
        fake_bitsandbytes,
        "float16",
    )

    assert calls == ["forward"]
    assert result["compute_capability"] == [7, 5]
    assert result["torch_version"] == "2.14.1+cu130"
    assert result["bitsandbytes_backend"]["runtime_version"] == "13.0"
    assert result["nf4_smoke_test"] == "passed"


def test_cuda_qlora_preflight_rejects_torch_without_cuda():
    fake_torch = SimpleNamespace(
        __version__="2.14.1+cu130",
        version=SimpleNamespace(cuda=None),
        cuda=SimpleNamespace(is_available=lambda: False),
    )
    with pytest.raises(RuntimeError, match="not a CUDA build"):
        _validate_cuda_qlora_runtime(fake_torch, SimpleNamespace(), "float16")


def test_output_parser_requires_schema_and_label_consistency():
    categories = {"SSH Brute Force"}

    assert parse_model_output(
        '{"detected":true,"category":"SSH Brute Force",'
        '"severity":"high","explanation":"evidence"}',
        categories,
    ) == {
        "detected": True,
        "category": "SSH Brute Force",
        "severity": "high",
        "explanation": "evidence",
    }
    assert parse_model_output(
        '{"detected":false,"category":"None",'
        '"severity":"low","explanation":"routine"}',
        categories,
    ) is not None
    assert parse_model_output(
        '{"detected":true,"category":"None",'
        '"severity":"high","explanation":"mismatch"}',
        categories,
    ) is None
    assert parse_model_output(
        '{"detected":true,"category":"SSH Brute Force",'
        '"severity":"high","explanation":"x","extra":1}',
        categories,
    ) is None
    assert parse_model_output(
        '{"detected":true,"detected":false,"category":"None",'
        '"severity":"low","explanation":"duplicate key"}',
        categories,
    ) is None
    assert parse_model_output("not-json", categories) is None


def test_metrics_report_invalid_outputs_separately_and_as_wrong():
    rows = [
        {
            "_target": {
                "detected": True,
                "category": "SSH Brute Force",
            },
        },
        {
            "_target": {
                "detected": False,
                "category": "None",
            },
        },
    ]
    prediction = {
        "detected": True,
        "category": "SSH Brute Force",
        "severity": "high",
        "explanation": "evidence",
    }

    result = score_predictions(
        rows,
        [prediction, None],
        ["SSH Brute Force"],
    )

    assert result["invalid_output_count"] == 1
    assert result["invalid_output_rate"] == 0.5
    assert result["detection_accuracy_all_examples_invalid_counts_wrong"] == 0.5
    assert result["detection_valid_only"]["f1_valid_predictions_only"] == 1.0
    assert result["category_valid_only"]["accuracy_valid_predictions_only"] == 1.0
    assert (
        result["category_all_examples_invalid_counts_wrong"][
            "accuracy_all_examples_invalid_counts_wrong"
        ]
        == 0.5
    )


def test_ollama_baseline_evaluator_refuses_non_loopback_urls():
    assert _validate_local_url("http://127.0.0.1:11434") == (
        "http://127.0.0.1:11434"
    )
    with pytest.raises(ValueError, match="restricted"):
        _validate_local_url("http://192.168.56.1:11434")
    with pytest.raises(ValueError, match="restricted"):
        _validate_local_url("https://127.0.0.1:11434")


def test_ollama_model_tag_digest_is_required_and_recorded():
    digest = "a" * 64

    assert _model_tag_digest(
        {"models": [{"name": "llama3.2:3b", "digest": digest}]},
        "llama3.2:3b",
    ) == f"sha256:{digest}"
    with pytest.raises(ValueError, match="not installed"):
        _model_tag_digest({"models": []}, "llama3.2:3b")
    with pytest.raises(OllamaAPIError, match="invalid model digest"):
        _model_tag_digest(
            {"models": [{"name": "llama3.2:3b", "digest": "unknown"}]},
            "llama3.2:3b",
        )
    with pytest.raises(OllamaAPIError, match="missing its models list"):
        _model_tag_digest({}, "llama3.2:3b")


def _ollama_details():
    return {
        "format": "gguf",
        "family": "llama",
        "parameter_size": "3.2B",
        "quantization_level": "Q4_K_M",
    }


def test_model_identity_rejects_unexpected_digest_metadata_and_app_override(
    monkeypatch,
):
    digest = OLLAMA_BASELINE_METADATA["model_manifest_sha256"]
    tags = {
        "models": [{
            "name": "llama3.2:3b",
            "digest": digest,
        }],
    }
    identity = _validate_model_identity(
        tags_response=tags,
        model_info={"details": _ollama_details()},
        server_version="0.5.0",
        model="llama3.2:3b",
        application_model="llama3.2:3b",
        application_model_source="test",
    )
    assert identity["manifest_digest"] == digest
    assert identity["server_version"] == "0.5.0"
    assert identity["exact_hugging_face_checkpoint_match_verified"] is False

    changed_tags = {
        "models": [{
            "name": "llama3.2:3b",
            "digest": "b" * 64,
        }],
    }
    with pytest.raises(ValueError, match="digest changed"):
        _validate_model_identity(
            tags_response=changed_tags,
            model_info={"details": _ollama_details()},
            server_version="0.5.0",
            model="llama3.2:3b",
            application_model="llama3.2:3b",
            application_model_source="test",
        )
    with pytest.raises(ValueError, match="metadata differs"):
        _validate_model_identity(
            tags_response=tags,
            model_info={"details": {**_ollama_details(), "quantization_level": "Q5_K_M"}},
            server_version="0.5.0",
            model="llama3.2:3b",
            application_model="llama3.2:3b",
            application_model_source="test",
        )
    with pytest.raises(ValueError, match="configured model"):
        _validate_model_identity(
            tags_response=tags,
            model_info={"details": _ollama_details()},
            server_version="0.5.0",
            model="llama3.2:3b",
            application_model="llama3.1:8b",
            application_model_source="test override",
        )
    with pytest.raises(OllamaAPIError, match="missing required model details"):
        _validate_model_identity(
            tags_response=tags,
            model_info={"details": {"format": "gguf"}},
            server_version="0.5.0",
            model="llama3.2:3b",
            application_model="llama3.2:3b",
            application_model_source="test",
        )

    monkeypatch.setenv("OLLAMA_MODEL", "llama3.1:8b")
    assert _application_model_setting() == (
        "llama3.1:8b",
        "process environment",
    )


def test_ollama_connection_failure_is_an_api_error(monkeypatch):
    def fail_connection(*_args, **_kwargs):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr("urllib.request.urlopen", fail_connection)
    with pytest.raises(OllamaAPIError, match="connection failed"):
        _request_json("http://127.0.0.1:11434/api/tags")


def test_ollama_api_error_is_not_a_model_invalid_prediction(monkeypatch):
    response = io.BytesIO(b'{"error":"model not loaded"}')
    monkeypatch.setattr("urllib.request.urlopen", lambda *_args, **_kwargs: response)

    with pytest.raises(OllamaAPIError, match="API error"):
        _request_json("http://127.0.0.1:11434/api/chat", {"model": "llama3.2:3b"})


def test_ollama_http_and_malformed_json_errors_abort(monkeypatch):
    def http_failure(*_args, **_kwargs):
        raise urllib.error.HTTPError(
            "http://127.0.0.1:11434/api/chat",
            503,
            "service unavailable",
            None,
            io.BytesIO(b""),
        )

    monkeypatch.setattr("urllib.request.urlopen", http_failure)
    with pytest.raises(OllamaAPIError, match="HTTP 503") as error:
        _request_json("http://127.0.0.1:11434/api/chat", {"model": "llama3.2:3b"})
    assert error.value.status_code == 503

    malformed_response = io.BytesIO(b"not-json")
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda *_args, **_kwargs: malformed_response,
    )
    with pytest.raises(OllamaAPIError, match="malformed JSON"):
        _request_json("http://127.0.0.1:11434/api/tags")

    def incomplete_response(*_args, **_kwargs):
        raise http.client.IncompleteRead(b"")

    monkeypatch.setattr("urllib.request.urlopen", incomplete_response)
    with pytest.raises(OllamaAPIError, match="response failed"):
        _request_json("http://127.0.0.1:11434/api/tags")


@pytest.mark.parametrize(
    "response",
    [
        {"message": {"role": "assistant"}},
        {"message": {"content": ""}},
        {"message": {"content": "   "}},
    ],
)
def test_missing_chat_content_aborts_inference(monkeypatch, response):
    monkeypatch.setattr(
        "training.evaluate_llama32_ollama_baseline._request_json",
        lambda *_args, **_kwargs: response,
    )
    with pytest.raises(
        OllamaAPIError,
        match="missing non-empty string message.content",
    ):
        _predict_ollama(
            base_url="http://127.0.0.1:11434",
            model="llama3.2:3b",
            rows=[{"messages": [{"role": "user", "content": "event"}]}],
            categories={"SSH Brute Force"},
            seed=1,
            max_new_tokens=128,
        )


def test_malformed_generated_text_counts_as_invalid_model_output(monkeypatch):
    monkeypatch.setattr(
        "training.evaluate_llama32_ollama_baseline._request_json",
        lambda *_args, **_kwargs: {"message": {"content": "not-json"}},
    )
    rows = [{
        "sample_id": "EVT001_V1",
        "messages": [{"role": "user", "content": "event"}],
        "_source_group_id": "EVT001",
        "_target": {"detected": True, "category": "SSH Brute Force"},
    }]
    predictions = _predict_ollama(
        base_url="http://127.0.0.1:11434",
        model="llama3.2:3b",
        rows=rows,
        categories={"SSH Brute Force"},
        seed=1,
        max_new_tokens=128,
    )

    assert predictions == [None]
    assert score_predictions(rows, predictions, ["SSH Brute Force"])[
        "invalid_output_count"
    ] == 1


def test_partial_evaluation_reports_api_failure_not_success(monkeypatch, tmp_path):
    call_count = 0

    def fail_on_second_row(*_args, **_kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            raise OllamaAPIError(
                "connection failed",
                endpoint="/api/chat",
            )
        return {
            "message": {
                "content": "not-json",
            },
        }

    monkeypatch.setattr(
        "training.evaluate_llama32_ollama_baseline._request_json",
        fail_on_second_row,
    )
    rows = [
        {
            "sample_id": f"EVT00{index}_V1",
            "messages": [{"role": "user", "content": "event"}],
            "_source_group_id": f"EVT00{index}",
            "_target": {"detected": True, "category": "SSH Brute Force"},
        }
        for index in (1, 2)
    ]
    with pytest.raises(OllamaAPIError) as error:
        _predict_ollama(
            base_url="http://127.0.0.1:11434",
            model="llama3.2:3b",
            rows=rows,
            categories={"SSH Brute Force"},
            seed=1,
            max_new_tokens=128,
        )
    assert error.value.completed_examples == 1

    failure_path = _write_api_failure(
        tmp_path,
        error.value,
        expected_examples=len(rows),
    )
    failure = json.loads(failure_path.read_text(encoding="utf-8"))
    assert failure["status"] == "failed"
    assert failure["api_error_count"] == 1
    assert failure["completed_examples"] == 1
    assert failure["invalid_model_outputs_completed"] == 1
    assert not (tmp_path / "ollama_base_evaluation.json").exists()
    with pytest.raises(ValueError, match="incomplete evaluation"):
        _write_success_artifacts(
            tmp_path,
            rows,
            [{"detected": True}],
            {"test_examples": len(rows)},
        )


def test_existing_training_output_is_preserved_and_detected(tmp_path):
    run_dir = tmp_path / "existing-run"
    status_path = _create_run_directory(run_dir)
    status = json.loads(status_path.read_text(encoding="utf-8"))
    assert status["status"] == "in_progress"

    with pytest.raises(FileExistsError, match="incomplete"):
        _assert_output_directory_available(run_dir)
    assert status_path.is_file()
    assert json.loads(status_path.read_text(encoding="utf-8"))["status"] == (
        "in_progress"
    )

    completed_dir = tmp_path / "completed-run"
    completed_dir.mkdir()
    completed_status = completed_dir / "run_status.json"
    completed_status.write_text(
        json.dumps({"status": "completed"}),
        encoding="utf-8",
    )
    saved_adapter = completed_dir / "adapter"
    saved_adapter.mkdir()
    adapter_marker = saved_adapter / "preserve.txt"
    adapter_marker.write_text("keep", encoding="utf-8")
    with pytest.raises(FileExistsError, match="Completed experiment"):
        _create_run_directory(completed_dir)
    assert adapter_marker.read_text(encoding="utf-8") == "keep"


def test_dataset_validator_rejects_source_group_split_leakage():
    with pytest.raises(ValueError, match="cross split boundaries"):
        validate_source_group_integrity(
            {
                "EVT001": {
                    1: "train",
                    2: "test",
                    3: "train",
                },
            },
            {"EVT001": {"train", "test"}},
            {"EVT001"},
        )


def test_hf_token_from_environment_variable(monkeypatch):
    monkeypatch.setenv("HF_TOKEN", "env-token-123")
    assert _get_hf_token() == "env-token-123"


def test_hf_token_from_colab_secrets(monkeypatch):
    monkeypatch.delenv("HF_TOKEN", raising=False)

    class FakeUserdata:
        @staticmethod
        def get(key):
            if key == "HF_TOKEN":
                return "colab-secret-token-456"
            raise KeyError(key)

    monkeypatch.setitem(sys.modules, "google.colab", SimpleNamespace(userdata=FakeUserdata))
    assert _get_hf_token() == "colab-secret-token-456"


def test_hf_token_missing_when_no_source_available(monkeypatch):
    monkeypatch.delenv("HF_TOKEN", raising=False)
    # Ensure google.colab is not importable or raises
    monkeypatch.delitem(sys.modules, "google.colab", raising=False)
    # Need to also remove google.colab.userdata if it exists
    if "google" in sys.modules:
        google_mod = sys.modules["google"]
        if hasattr(google_mod, "colab"):
            monkeypatch.delattr(google_mod, "colab", raising=False)

    assert _get_hf_token() is None


def test_hf_token_environment_variable_priority_over_colab(monkeypatch):
    monkeypatch.setenv("HF_TOKEN", "env-priority-token")

    class FakeUserdata:
        @staticmethod
        def get(key):
            if key == "HF_TOKEN":
                return "colab-should-not-be-used"
            raise KeyError(key)

    monkeypatch.setitem(sys.modules, "google.colab", SimpleNamespace(userdata=FakeUserdata))
    assert _get_hf_token() == "env-priority-token"
