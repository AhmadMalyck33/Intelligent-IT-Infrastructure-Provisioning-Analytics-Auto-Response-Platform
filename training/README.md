# Local CPU fine-tuning

The Colab notebook in this folder targets Llama 3.2 3B QLoRA and requires an allocated CUDA GPU. The current laptop has an Intel UHD 620 and no CUDA GPU, and Colab reports zero compute units. With only about 2.4 GiB of RAM currently free, `train_cpu_lora.py` instead applies standard float32 LoRA to the public `HuggingFaceTB/SmolLM2-135M-Instruct` model on the CPU.

This is a much smaller, different model; it does **not** fine-tune the existing Ollama `llama3.2:3b` model. Dataset files stay on the laptop. Only the public base-model weights are downloaded from Hugging Face. The adapter and evaluation artifacts are written locally under `training/outputs/`.

## Setup on Windows

From the repository root in PowerShell:

```powershell
& '.\backend\.venv\Scripts\python.exe' -m venv '.\training\.venv'
& '.\training\.venv\Scripts\python.exe' -m pip install --upgrade pip
& '.\training\.venv\Scripts\python.exe' -m pip install torch --index-url https://download.pytorch.org/whl/cpu
& '.\training\.venv\Scripts\python.exe' -m pip install -r '.\training\requirements-cpu.txt'
```

## Run

Use the prepared sanitized splits:

```powershell
& '.\training\.venv\Scripts\python.exe' '.\training\train_cpu_lora.py' `
  --train 'C:\Users\Ahmad\Downloads\infrasecure_training_data_200\train.jsonl' `
  --validation 'C:\Users\Ahmad\Downloads\infrasecure_training_data_200\validation.jsonl' `
  --test 'C:\Users\Ahmad\Downloads\infrasecure_training_data_200\test.jsonl'
```

The first run downloads the public 135M base checkpoint to the local Hugging Face cache. Training runs on CPU and may be slow. It compares base and fine-tuned outputs on the untouched test split and saves:

- `adapter/`: best-validation LoRA adapter and tokenizer files
- `evaluation.json`: training history and base-versus-adapter metrics
- `test_predictions.jsonl`: anonymized IDs and label/prediction fields only, without event text

Do not treat results on 20 test examples as strong evidence; there is only one held-out example per attack category.

## Current limitation

The adapter targets SmolLM2 135M, not Llama 3.2 3B, and uses the dataset schema `detected`, `category`, `severity`, and `explanation`. InfraSecure's existing Ollama integration uses a different response schema and is still configured for its existing model. Model serving/backend integration must be handled separately and must not overwrite `llama3.2:3b`.
