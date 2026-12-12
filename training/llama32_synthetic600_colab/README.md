# Llama 3.2 3B Synthetic-600 QLoRA Colab Guide

This bundle prepares an isolated pipeline experiment. The dataset is
synthetic: 600 prompt rows are three variants of 200 source records, not 600
independent observations. Results are not evidence of real-lab or real-world
detection performance.

## Audit summary

- Hugging Face model: `meta-llama/Llama-3.2-3B-Instruct`
- Pinned revision: `0cb88a4f764b7a12671c53f0838cd831a0843b95`
- Expected configuration: `LlamaForCausalLM`, model type `llama`, hidden size
  3072, 28 layers, 24 attention heads, 8 KV heads, vocabulary 128256.
- Training: 4-bit NF4 with double quantization, BF16 when supported otherwise
  FP16, LoRA rank 16 / alpha 32 / dropout 0.05, targeting `q_proj`, `k_proj`,
  `v_proj`, `o_proj`, `gate_proj`, `up_proj`, and `down_proj`.
- Data: 480 train / 60 validation / 60 test rows, grouped by the original
  source ID. All three variants of each source remain in one split.
- Checkpoint selection uses validation loss. The test rows are sent to model
  inference only after training and best-checkpoint selection are complete.
- The same test rows and greedy decoding procedure are used for the base and
  adapter; invalid generated outputs are counted separately and count as
  incorrect in all-example scores.
- Outputs are never resumed or overwritten. A failed/interrupted run remains
  `in_progress`; retain it and select a new run directory for another attempt.
- No local model weights are part of this bundle. The first Colab training
  run downloads the gated Hugging Face model to Colab.

### Hardware/time planning (estimates, not measured)

A Colab T4 has 16 GB nominal VRAM. For 3B QLoRA, sequence length 512,
micro-batch 1, gradient checkpointing, and NF4, budget roughly 8–12 GiB of
GPU memory and start with at least 12 GiB free. Actual peak usage depends on
the Colab image, CUDA allocator, and other processes; this estimate has not
been verified on a T4. The source checkpoint download is several GB (roughly
6–7 GB); it is not the 4-bit in-memory footprint. Allow approximately
30–90 minutes for download, training, test generation, and saving on a T4.
This is a planning estimate only; network speed, Colab load, and GPU runtime
can change it substantially.

## Before running cells

1. In Colab select **Runtime → Change runtime type → T4 GPU** and start a
   fresh runtime. T4 allocation is subject to Colab availability.
2. Upload `llama32_synthetic600_colab_bundle.zip` using the Colab Files pane.
   Do not extract it until cell 8.
3. Accept Meta's gated model terms for the Hugging Face account used by your
   token. Add an `HF_TOKEN` secret in Colab's Secrets panel and grant the
   notebook access. Never put the token in the ZIP or print it.

Run these cells in order. Cells 1–7 only inspect the runtime, install pinned
software without dependency resolution, check gated metadata/config, and
exercise a tiny random NF4 layer. They do not download model weights or start
training.

## 1. Select and verify NVIDIA T4 GPU

```python
import subprocess

gpu_report = subprocess.check_output(
    [
        "nvidia-smi",
        "--query-gpu=name,memory.total",
        "--format=csv,noheader",
    ],
    text=True,
)
print(gpu_report)
assert "T4" in gpu_report, "Select a Colab T4 GPU runtime and reconnect."
```

## 2. Inspect Python, CUDA, PyTorch, and installed packages

```python
import importlib.metadata
import sys
import torch

print("Python:", sys.version)
print("PyTorch:", torch.__version__)
print("PyTorch CUDA runtime:", torch.version.cuda)
print("CUDA available:", torch.cuda.is_available())
print("Visible GPU count:", torch.cuda.device_count())
assert (3, 10) <= sys.version_info[:2] <= (3, 13), (
    "Use a Colab runtime with Python 3.10–3.13; do not replace Python in-place."
)
assert torch.version.cuda and torch.cuda.is_available(), (
    "Colab must provide a CUDA-enabled PyTorch build and an allocated GPU."
)
assert torch.cuda.device_count() == 1, "This profile expects exactly one GPU."
assert str(torch.__version__) == "2.14.1+cu130", (
    "This compatibility run targets PyTorch 2.14.1+cu130."
)
torch_release = tuple(int(part) for part in torch.__version__.split("+")[0].split(".")[:2])
assert (2, 6) <= torch_release < (3, 0), (
    "bitsandbytes 0.51.0 requires PyTorch >=2.6,<3; do not replace Colab Torch."
)
assert torch.version.cuda == "13.0", (
    "This compatibility check targets the reported PyTorch CUDA 13.0 runtime."
)

torch_before_install = {
    "version": str(torch.__version__),
    "cuda": torch.version.cuda,
}
for package in (
    "transformers",
    "peft",
    "accelerate",
    "bitsandbytes",
    "safetensors",
    "huggingface-hub",
    "tokenizers",
    "numpy",
):
    try:
        version = importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        version = "not installed"
    print(f"{package}: {version}")
```

## 3. Install only the pinned experiment dependencies

Torch is deliberately omitted from the requirements. `--no-deps` prevents
pip from changing Torch or any other Colab package transitively; only the
listed wheels are installed. This relies on Colab already providing their
runtime dependencies. If imports or the later checks fail, stop rather than
retrying with a resolver command that can replace Torch.

```python
%pip install --no-deps "transformers==4.51.3" "peft==0.15.2" "accelerate==1.6.0" "bitsandbytes==0.51.0" "safetensors==0.5.3" "huggingface-hub==0.36.0" "tokenizers==0.21.1"

import json
import subprocess

torch_after_install = json.loads(
    subprocess.check_output(
        [
            sys.executable,
            "-c",
            (
                "import json, torch; "
                "print(json.dumps({'version': str(torch.__version__), "
                "'cuda': torch.version.cuda}))"
            ),
        ],
        text=True,
    )
)
print("PyTorch before install:", torch_before_install)
print("PyTorch after install:", torch_after_install)
assert torch_after_install == torch_before_install, (
    "The dependency install changed Colab's PyTorch build. Stop, select a "
    "fresh T4 runtime, and do not install a replacement Torch wheel."
)
for package, expected in {
    "transformers": "4.51.3",
    "peft": "0.15.2",
    "accelerate": "1.6.0",
    "bitsandbytes": "0.51.0",
    "safetensors": "0.5.3",
    "huggingface-hub": "0.36.0",
    "tokenizers": "0.21.1",
}.items():
    actual = importlib.metadata.version(package)
    print(f"{package}: {actual}")
    assert actual == expected, f"Expected {package}=={expected}, found {actual}"
```

If Colab requests a kernel/runtime restart after installation, restart it,
re-run cells 1–3, and re-read the HF secret in cell 4. Do not continue with a
stale kernel.

## 4. Read `HF_TOKEN` from Colab Secrets

```python
import os
from google.colab import userdata

HF_TOKEN = userdata.get("HF_TOKEN")
assert HF_TOKEN and HF_TOKEN.strip(), (
    "Add HF_TOKEN in Colab Secrets and grant this notebook access."
)
os.environ["HF_TOKEN"] = HF_TOKEN
del HF_TOKEN
print("HF_TOKEN loaded from Colab Secrets (value hidden).")
```

## 5. Verify gated Hugging Face access and pinned revision

This requests repository metadata only; it does not download model weights.

```python
from huggingface_hub import HfApi

MODEL_ID = "meta-llama/Llama-3.2-3B-Instruct"
MODEL_REVISION = "0cb88a4f764b7a12671c53f0838cd831a0843b95"
model_info = HfApi().model_info(
    repo_id=MODEL_ID,
    revision=MODEL_REVISION,
    token=os.environ["HF_TOKEN"],
)
print("Resolved model revision:", model_info.sha)
assert model_info.sha == MODEL_REVISION, "Hugging Face resolved another revision."
```

Stop if this returns 401/403 or does not resolve to the pinned commit. Confirm
Meta access for the same Hugging Face account; do not change the pin to work
around an access error.

## 6. Verify pinned model configuration and architecture

`AutoConfig` reads the small config metadata only. It does not load model
weights.

```python
from transformers import AutoConfig

config = AutoConfig.from_pretrained(
    MODEL_ID,
    revision=MODEL_REVISION,
    token=os.environ["HF_TOKEN"],
)
actual_architecture = {
    key: getattr(config, key, None)
    for key in (
        "architectures",
        "model_type",
        "hidden_size",
        "num_hidden_layers",
        "num_attention_heads",
        "num_key_value_heads",
        "vocab_size",
    )
}
expected_architecture = {
    "architectures": ["LlamaForCausalLM"],
    "model_type": "llama",
    "hidden_size": 3072,
    "num_hidden_layers": 28,
    "num_attention_heads": 24,
    "num_key_value_heads": 8,
    "vocab_size": 128256,
}
print(actual_architecture)
assert actual_architecture == expected_architecture
config_commit = getattr(config, "_commit_hash", None)
if config_commit is not None:
    assert config_commit == MODEL_REVISION
```

## 7. Check GPU and bitsandbytes NF4 compatibility

This smoke test allocates only a tiny random layer. It does not fetch or train
a model.

```python
import bitsandbytes
import bitsandbytes.cextension as bnb_cextension

assert "T4" in torch.cuda.get_device_name(0)
capability = torch.cuda.get_device_capability(0)
assert capability == (7, 5), f"Expected Tesla T4 (SM 7.5), found {capability}"
free_bytes, total_bytes = torch.cuda.mem_get_info(0)
print("GPU:", torch.cuda.get_device_name(0))
print("Compute capability:", capability)
print("Free/total GPU memory (GiB):", free_bytes / 2**30, total_bytes / 2**30)
assert bnb_cextension.BNB_BACKEND == "CUDA"
assert bnb_cextension.lib.compiled_with_cuda
available_cuda_binaries = bnb_cextension.get_available_cuda_binary_versions()
print("bitsandbytes CUDA binaries:", available_cuda_binaries)
assert "13.0" in available_cuda_binaries, (
    "bitsandbytes must include the exact PyTorch CUDA 13.0 binary."
)

compute_dtype = (
    torch.bfloat16
    if torch.cuda.is_bf16_supported()
    else torch.float16
)
probe = bitsandbytes.nn.Linear4bit(
    16,
    16,
    bias=False,
    compute_dtype=compute_dtype,
    compress_statistics=False,
    quant_type="nf4",
).to("cuda")
assert probe.weight.quant_state is not None
assert probe.weight.quant_type == "nf4"
probe_input = torch.randn(2, 16, device="cuda", dtype=compute_dtype)
with torch.inference_mode():
    probe_output = probe(probe_input)
torch.cuda.synchronize()
assert tuple(probe_output.shape) == (2, 16)
del probe, probe_input, probe_output
torch.cuda.empty_cache()
print("CUDA and bitsandbytes NF4 smoke test passed.")
```

Stop if the selected device is not T4, CUDA is unavailable, the NF4 operation
fails, or available memory is substantially below the planning estimate.

## 8. Extract the uploaded bundle

Confirm the uploaded ZIP is named as below, or adjust `archive_path`. The
extractor rejects absolute paths and `..` path traversal. A fresh runtime
should not already have `/content/infra`.

```python
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

archive_path = Path("/content/llama32_synthetic600_colab_bundle.zip")
destination = Path("/content/infra")
assert archive_path.is_file(), f"Upload the bundle first: {archive_path}"
assert not destination.exists(), (
    f"{destination} already exists. Use a fresh Colab runtime rather than "
    "overwriting extracted files."
)
destination.mkdir(parents=True)
with ZipFile(archive_path) as bundle:
    for name in bundle.namelist():
        member = PurePosixPath(name)
        if member.is_absolute() or ".." in member.parts:
            raise ValueError(f"Unsafe bundle path: {name}")
    bundle.extractall(destination)
assert (destination / "training" / "llama32_synthetic600_experiment.py").is_file()
%cd /content/infra
```

## 9. Validate dataset hashes and source-group separation

The test split is validated here for integrity, not passed to training or
checkpoint selection. The driver validates the package again immediately
before training.

```python
import json
from pathlib import Path
from training.llama32_synthetic600_experiment import validate_dataset

dataset_report, dataset_splits = validate_dataset()
assert dataset_report["dataset"]["cross_split_source_groups"] == 0
assert dataset_report["validation"]["all_source_variants_confined_to_one_split"]
assert dataset_report["validation"]["test_rows_used_for_training_or_selection"] is False
validation_report_path = Path("training/colab_dataset_validation.json")
assert not validation_report_path.exists()
validation_report_path.write_text(
    json.dumps(dataset_report, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
print(json.dumps(dataset_report["dataset"]["splits"], indent=2, sort_keys=True))
```

## 10. Run training in a new Google Drive output directory

Writing the run directory to Drive preserves the run marker and checkpoints
if the Colab runtime disconnects. Drive-backed checkpoint I/O can be slower
than local `/content`. The command downloads the pinned model weights to
Colab and starts training; it is the first cell here that does so.

```python
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
from google.colab import drive

drive.mount("/content/drive")
drive_runs = Path("/content/drive/MyDrive/InfraSecure/experiments")
drive_runs.mkdir(parents=True, exist_ok=True)
run_name = "llama32_synthetic600_" + datetime.now(timezone.utc).strftime(
    "%Y%m%dT%H%M%SZ"
)
run_dir = drive_runs / run_name
assert not run_dir.exists(), "Choose a new, unused output directory."

subprocess.run(
    [
        sys.executable,
        "-m",
        "training.llama32_synthetic600_experiment",
        "--output-dir",
        str(run_dir),
    ],
    check=True,
)
print("Training command completed:", run_dir)
```

Do not rerun this cell with the same `run_dir` after a failure. The driver
refuses every existing output directory and does not resume incomplete runs.

## 11. Verify training completion and required artifacts

Only treat the run as successful if every assertion in this cell passes.

```python
import json

run_status_path = run_dir / "run_status.json"
run_status = json.loads(run_status_path.read_text(encoding="utf-8"))
assert run_status["status"] == "completed", run_status

required_files = (
    "adapter/adapter_config.json",
    "adapter/adapter_model.safetensors",
    "training_config.json",
    "dataset_validation.json",
    "test_predictions.jsonl",
    "evaluation.json",
)
for relative in required_files:
    artifact = run_dir / relative
    assert artifact.is_file() and artifact.stat().st_size > 0, (
        f"Missing or empty required output: {artifact}"
    )

evaluation = json.loads((run_dir / "evaluation.json").read_text(encoding="utf-8"))
assert evaluation["status"] == "completed"
assert evaluation["test_examples"] == 60
assert set(evaluation["evaluation"]) == {"base_model", "fine_tuned_adapter"}
assert evaluation["evaluation"]["base_model"]["examples"] == 60
assert evaluation["evaluation"]["fine_tuned_adapter"]["examples"] == 60
print("Run marker and required artifacts verified.")
```

## 12. Verify base and adapter evaluation on the same held-out rows

The training driver performs base and adapter inference after checkpoint
selection and adapter saving. This cell independently recomputes both metric
objects from the saved predictions and the validated test labels; it does not
train or tune anything.

```python
import json
from training.llama32_synthetic600_experiment import (
    score_predictions,
    validate_dataset,
)

dataset_report, dataset_splits = validate_dataset()
prediction_rows = [
    json.loads(line)
    for line in (run_dir / "test_predictions.jsonl")
    .read_text(encoding="utf-8")
    .splitlines()
    if line.strip()
]
test_rows = dataset_splits["test"]
assert len(prediction_rows) == len(test_rows) == 60
assert [item["sample_id"] for item in prediction_rows] == [
    item["sample_id"] for item in test_rows
]
categories = sorted({
    row["_target"]["category"]
    for row in dataset_splits["train"]
    if row["_target"]["detected"]
})
base_metrics = score_predictions(
    test_rows,
    [item["base_prediction"] for item in prediction_rows],
    categories,
)
adapter_metrics = score_predictions(
    test_rows,
    [item["fine_tuned_prediction"] for item in prediction_rows],
    categories,
)
evaluation = json.loads((run_dir / "evaluation.json").read_text(encoding="utf-8"))
assert base_metrics == evaluation["evaluation"]["base_model"]
assert adapter_metrics == evaluation["evaluation"]["fine_tuned_adapter"]
assert evaluation["test_split_sha256"] == (
    dataset_report["dataset"]["splits"]["test"]["sha256"]
)
print(json.dumps({
    "base_model": base_metrics,
    "fine_tuned_adapter": adapter_metrics,
}, indent=2, sort_keys=True))
```

## 13. Save and verify all experiment artifacts in Google Drive

The run itself is already written to Drive. Save the uploaded bundle and
pre-training validation report alongside it for a self-contained record.

```python
import shutil

saved_run = drive_runs / run_name
assert saved_run.is_dir()
assert json.loads(
    (saved_run / "run_status.json").read_text(encoding="utf-8")
)["status"] == "completed"
shutil.copy2(archive_path, saved_run / archive_path.name)
shutil.copy2(validation_report_path, saved_run / validation_report_path.name)
print("Drive experiment folder:", saved_run)
print("Saved artifacts:", len([path for path in saved_run.rglob("*") if path.is_file()]))
```

## Expected outputs and safe recovery

The completed run contains `adapter/adapter_config.json`,
`adapter/adapter_model.safetensors`, tokenizer files,
`training_config.json`, `dataset_validation.json`,
`test_predictions.jsonl`, `evaluation.json`, `run_status.json`, and
`checkpoints/checkpoint-*/trainer_state.json` plus Trainer checkpoint files.
The evaluation reports detection and category metrics, confusion matrices,
and invalid-output counts/rates separately for base and adapter predictions.

If interrupted, `run_status.json` remains `in_progress`; checkpoint files
already written to Drive are preserved. The driver intentionally has no
resume mode. Do not edit the status marker, delete checkpoints, or reuse the
same output folder. Inspect or copy the incomplete folder for diagnosis, then
start a new run with a new timestamped directory. The incomplete run is not a
successful result.

The Ollama GGUF is not proven to contain the same weights as this pinned
Hugging Face checkpoint. This experiment does not convert/import the adapter
into Ollama and does not establish real-world detection performance.
