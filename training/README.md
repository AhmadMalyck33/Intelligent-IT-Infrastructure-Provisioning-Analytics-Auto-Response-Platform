# Local CPU fine-tuning

The Colab notebook in this folder targets Llama 3.2 3B QLoRA and requires an allocated CUDA GPU. The current laptop has an Intel UHD 620 and no CUDA GPU, and Colab reports zero compute units. With only about 2.4 GiB of RAM currently free, `train_cpu_lora.py` instead applies standard float32 LoRA to the public `HuggingFaceTB/SmolLM2-135M-Instruct` model on the CPU.

This is a much smaller, different model; it does **not** fine-tune the existing Ollama `llama3.2:3b` model. The training and evaluation scripts use `local_files_only=True` and therefore require a cached base checkpoint; they do not download data or model files. Dataset files, adapter weights, reports, and predictions stay on the laptop under `training/outputs/`.

## Setup on Windows

From the repository root in PowerShell:

```powershell
& '.\backend\.venv\Scripts\python.exe' -m venv '.\training\.venv'
& '.\training\.venv\Scripts\python.exe' -m pip install --upgrade pip
& '.\training\.venv\Scripts\python.exe' -m pip install 'torch==2.15.0+cpu' --index-url https://download.pytorch.org/whl/cpu
& '.\training\.venv\Scripts\python.exe' -m pip install -r '.\training\requirements-cpu.txt'
```

## Run

Use the prepared sanitized splits:

```powershell
& '.\training\.venv\Scripts\python.exe' '.\training\train_cpu_lora.py' `
  --train '<DATA_DIR>\train.jsonl' `
  --validation '<DATA_DIR>\validation.jsonl' `
  --test '<DATA_DIR>\test.jsonl' `
  --epochs 8 --learning-rate 0.0001 --lora-rank 8 --lora-alpha 16 `
  --lora-dropout 0.05 --gradient-accumulation-steps 4 `
  --class-balance-power 0.5 `
  --max-length 512 --max-new-tokens 96 --seed 42 --threads 4 `
  --early-stopping-patience 2 --early-stopping-min-delta 0.001
```

Replace `<DATA_DIR>` in the commands with the directory containing the prepared
`train.jsonl`, `validation.jsonl`, and `test.jsonl` files.

The CPU dependency versions are pinned in `requirements-cpu.txt`; the
PyTorch line is the CPU-only wheel. The base checkpoint is pinned to Hugging
Face revision `12fd25f77366fa6b3b4b768ec3050bf629380bac`. Training and
evaluation use `local_files_only=True`, so this exact revision must already be
present in the local Hugging Face cache and commands do not download model
files. Each generated `evaluation.json` records `base_model_revision`.

Training runs on CPU and may take over an hour on this laptop. The trainer uses single-example microbatches with gradient accumulation of four (effective batch size 4), exposes a normalized class-balance power, checks duplicate IDs and event text across splits, rejects truncation, and selects a checkpoint by all-example validation detection macro-F1 with early stopping. It records validation loss and task metrics for each epoch. Its output parser accepts only the exact JSON schema, known categories, supported severities, and consistent detection/category labels. It evaluates the base model and selected adapter on the same held-out test split and saves:

- `adapter/`: best-validation LoRA adapter and tokenizer files
- `evaluation.json`: reproducibility metadata, all-example and valid-only metrics, per-class results, confusion matrices, and invalid-output diagnostics
- `test_predictions.jsonl`: anonymized IDs, expected labels, predictions, and raw text for invalid model outputs. A model can echo its input in an invalid response, so treat this file and the evaluation report as local data and do not share them without review.

Invalid output is never converted into a valid classification: it is counted as wrong in all-example metrics, recorded separately from valid-only metrics, and requires human review. Reports include a confusion matrix with a separate invalid-output column. Do not treat results on 20 test examples as strong evidence; there are only five benign records and one example per attack category in this holdout.

## Audit findings and changes

- The prepared source has 200 records split into 160 training, 20 validation, and 20 test examples. All prepared records mapped back to their source labels, techniques, severities, and explanations after accounting for private-IP redaction; the source labels themselves have not been independently reviewed for correctness. The data are generic cybersecurity prose, not collected Ubuntu/Splunk events.
- The source has 150 detected and 50 benign records. Training has 120 detected and 40 benign examples; each attack category has only eight training examples. Balanced binary loss reduces the benign/detected imbalance, but does not solve the scarcity of examples per category.
- Sample IDs and normalized event text were checked across splits; no exact duplicate leakage or near-duplicate event-text pairs at the audited 0.60 similarity threshold were found. The prepared sources are disjoint by ID.
- A tokenizer audit using the stricter prompt found a longest full example of 336 tokens. The 512-token limit does not truncate these examples; training also verifies that the prompt token sequence is a prefix of each prompt-plus-answer sequence.
- The earlier fine-tuned adapter's six invalid outputs consisted of five contradictory `detected=true` / `category=None` responses and one category outside the taxonomy (`Network Monitoring`). The new parser preserves invalid reasons and raw generated text instead of silently discarding it.
- The previous prompt listed categories but did not explicitly require `detected` to agree with the category. The new prompt and parser constrain category names and enforce that consistency. The earlier evaluation did not retain raw invalid output/reasons or provide the new complete all-example and valid-only per-class breakdown.
- These schema changes target output reliability, but do not establish that the 135M model has enough capacity for reliable fine-grained classification.
- The new run keeps LoRA at rank 8 / alpha 16 / dropout 0.05, uses learning rate `1e-4`, a 512-token input limit, and effective batch size 4. These conservative CPU settings retain the existing adapter design; they are not evidence that larger rank or a larger model would help. The validation detection macro-F1 checkpoint criterion uses patience 2 and minimum improvement 0.001; the class-balance power can be reduced from 1.0 for a softer weighting of the detected/benign classes.
- The adapter remains a review-only experiment. Invalid or uncertain output must not trigger firewall changes, IP blocking, attack commands, or recovery operations.

### Standalone evaluation

After training, evaluate a saved adapter against the same split without retraining:

```powershell
& '.\training\.venv\Scripts\python.exe' '.\training\evaluate_cpu_lora.py' `
  --adapter-dir '.\training\outputs\<run-folder>\adapter' `
  --train '<DATA_DIR>\train.jsonl' `
  --validation '<DATA_DIR>\validation.jsonl' `
  --test '<DATA_DIR>\test.jsonl'
```

The evaluator checks split disjointness, loads the base checkpoint and adapter from local disk, and evaluates both models on exactly the same test rows. It creates a new `evaluation_<timestamp>` folder with `evaluation.json` and `test_predictions.jsonl`; it refuses to overwrite an existing folder. The JSON report includes the all-example and valid-only confusion matrices, per-class results, and invalid raw outputs.

## Latest local experiment

The final offline run is
`outputs/smollm2_135m_cpu_lora_20261208_104406_softbalance_valf1_complete/`.
It completed all eight epochs and selected epoch 7 using validation detection
macro-F1 (0.5805); the held-out test set was not used for checkpoint
selection. The standalone evaluator then reloaded the saved adapter and
reproduced the training report on the same 20 test rows.

| Metric | Base model | Fine-tuned adapter |
|---|---:|---:|
| Strictly valid outputs | 0/20 (0%) | 17/20 (85%) |
| Detection accuracy, all examples (invalid counts wrong) | 0% | 13/20 (65%) |
| Detection precision / recall, positive (`detected=true`) class | 0% / 0%* | 86.7% / 86.7% |
| Detection macro-F1, all examples | 0% | 43.3% |
| Category accuracy, all examples | 0% | 4/20 (20%) |
| Category macro-F1, all examples | 0% | 18.8% |

`*` The base model produced no valid outputs; its valid-only metrics are
undefined (`null`), not meaningful zero-valued estimates. Its all-example
scores are zero because all 20 malformed outputs count as wrong.

For the fine-tuned model, the all-example detection confusion matrix (actual
benign/detected rows; predicted benign/detected/invalid columns) is
`[[0, 2, 3], [2, 13, 0]]`. Among the 17 valid predictions, the matrix is
`[[0, 2], [2, 13]]`: all five benign examples were either incorrectly marked
detected or produced invalid output. Valid-only detection accuracy is
13/17 (76.5%); valid-only category accuracy is 4/17 (23.5%). The complete
per-class and category confusion matrices are in
`evaluation_verified/evaluation.json`; predictions and invalid raw outputs
are in `evaluation_verified/test_predictions.jsonl`. The three invalid tuned
outputs are contradictions (`detected=true`, `category=None`) on benign rows
`test-0017`, `test-0018`, and `test-0020`.

Compared with the earlier class-balanced adapter in
`outputs/smollm2_135m_cpu_lora_20261207_balanced/`, valid output rate rose
from 70% to 85%, all-example detection accuracy from 50% to 65%, and the
invalid count fell from six to three. Positive-class recall among valid
outputs rose from 63.6% to 86.7%, while precision fell from 100% to 86.7%.
Category accuracy fell from 25% to 20%. The final all-example detection
macro-F1 is 43.3%; the earlier report did not record this metric, and
recalculation from its saved confusion matrix gives 56.8%, so macro-F1
regressed. Category macro-F1 rose from 13.5% to 18.8%. These mixed results
do not establish a reliable classifier: this holdout has only five benign
rows and one example per attack category, and its source labels have not
been independently verified. The model must remain review-only and must not
trigger automated response.

## Benign-detection and category follow-up

The follow-up audit found 120 detected and 40 benign training examples. Each
of the 15 attack categories has eight training rows; validation and test each
have one row per attack category and five benign rows. The manifest says the
split is stratified by label and category (seed 42). IDs and exact event text
are disjoint across splits. This guards against exact duplicate leakage, but
does not make the 20-row holdout large or independently verified.

The 40 benign training narratives cover system, user, network, and application
activity, but commonly explain legitimacy with conspicuous phrases such as
approved, authorized, normal, or scheduled. The five held-out benign cases
include a read-only database report, a development API request, an MFA login,
a CI build artifact, and a normal product search. The LoRA model labelled the
report as data exfiltration and the build artifact as command injection; the
other three emitted contradictory `detected=true` / `category=None` JSON.
This pattern is not explained by class ratio alone: the previous run already
assigned benign examples a higher per-example loss weight (1.464 versus 0.845
for detected examples). That weight scales the whole completion, not the
classification fields separately.

With the exact training prompt and tokenizer, assistant targets range from
29 to 48 tokens (median 38). The `detected` and `category` key/value spans
occupy a median 12.5 tokens; the remaining target also trains severity,
explanation, and JSON syntax. These are ordinary tokenizer pieces, not
dedicated class tokens. This generative objective therefore spends much of
its loss on explanatory prose and format, and can emit a contradictory label
even when its explanation describes benign behavior. The labels map
consistently to the prepared source, but source correctness has not been
independently reviewed. Eight examples per attack category are too few to
establish robust fine-grained boundaries.

Rather than create unverifiable synthetic benign labels or blindly increase
their weight, the follow-up added two classification-oriented comparisons in
[`train_classification_heads.py`](./train_classification_heads.py):

1. A hierarchical SmolLM2 classifier: the cached base model is frozen and
   supplies final-prompt hidden-state features; a small binary head decides
   benign/detected, and a separate 15-way head assigns an attack category only
   after a positive decision. The heads have 9,809 trainable parameters. The
   checkpoint maximizes the mean of validation detection and category
   macro-F1; the detection threshold is selected on validation data. The saved
   artifact is a classification head, **not a new PEFT LoRA adapter**.
2. A two-stage Multinomial Naive Bayes baseline using word unigrams/bigrams,
   an equal-prior binary detector, and a conditional 15-category model. Its
   vocabulary is fitted on training text only; the binary threshold is chosen
   using validation macro-F1. This implementation uses only the existing
   Python standard library.

The comparison script verifies SHA-256 hashes for all three splits and
sample IDs/labels against the saved base-versus-LoRA evaluation before
reusing those predictions. The test set is not used for training, threshold
selection, or checkpoint selection. It reloads the saved head weights and
checks that they reproduce the test predictions. The head and Naive Bayes
methods output typed class IDs rather than generated JSON; their parser
invalid-output rate is **not applicable**, not a claimed 100% generation
validity rate. Their outputs always require review.

### Results on the same held-out 20 rows

| Model | Detection accuracy | Positive precision / recall | Detection macro-F1 | Specificity / FPR | Category accuracy / macro-F1 | Output format |
|---|---:|---:|---:|---:|---:|---|
| Base SmolLM2 | 0% | 0% / 0%* | 0% | N/A* | 0% / 0% | 0/20 valid JSON |
| Existing LoRA adapter | 65% | 86.7% / 86.7% | 43.3% | 0% / 100%** | 20% / 18.8% | 17/20 valid; 3 invalid |
| Frozen SmolLM2 + hierarchical head | 100% | 100% / 100% | 100% | 100% / 0% | 75% / 62.5% | Typed class IDs; parser metric N/A |
| Multinomial Naive Bayes | 90% | 100% / 86.7% | 88.1% | 100% / 0% | 70% / 57.3% | Typed class IDs; parser metric N/A |

`*` The base model had no valid outputs, so valid-only metrics and specificity
are undefined; all-example scores count its invalid outputs as wrong.
`**` Among the two benign rows with valid LoRA outputs, zero were correctly
classified benign (specificity 0%, FPR 100%); the other three benign rows
were invalid and are counted separately.

The hierarchical head's all-example detection matrix (actual benign/detected
rows by predicted benign/detected columns) is `[[5, 0], [0, 15]]`. Naive
Bayes produced `[[5, 0], [2, 13]]`: it avoided false positives but missed two
attacks. The LoRA matrix remains `[[0, 2, 3], [2, 13, 0]]` with an invalid
output column. Full per-class/category matrices and invalid examples are
available in
[`confusion_matrices.json`](./outputs/smollm2_135m_hierarchical_classifier_20261208_final/confusion_matrices.json)
and
[`evaluation.json`](./outputs/smollm2_135m_hierarchical_classifier_20261208_final/evaluation.json).
Held-out predictions are in
[`test_predictions.jsonl`](./outputs/smollm2_135m_hierarchical_classifier_20261208_final/test_predictions.jsonl).

The head correctly called all five benign rows benign, but miscategorized
five attack rows (data exfiltration, DoS, directory traversal, network
reconnaissance, and suspicious file modification). Naive Bayes miscategorized
five attacks and missed two attacks at the binary stage. These results are
promising on this fixed holdout, **not evidence of reliable generalization**:
there are only five benign test rows and one row per attack category, the
source labels are unverified, and both validation-based threshold selection
and class results are high-variance. The head's selected threshold was
0.0415; neither it nor the Naive Bayes scores are calibrated probabilities.
All outputs remain human-review-only.

The new candidate weights and report are
[`classifier_head.safetensors`](./outputs/smollm2_135m_hierarchical_classifier_20261208_final/classifier_head.safetensors),
[`classifier_head.json`](./outputs/smollm2_135m_hierarchical_classifier_20261208_final/classifier_head.json),
and
[`evaluation.json`](./outputs/smollm2_135m_hierarchical_classifier_20261208_final/evaluation.json).
The prior LoRA adapter remains unchanged at
[`adapter_model.safetensors`](./outputs/smollm2_135m_cpu_lora_20261208_104406_softbalance_valf1_complete/adapter/adapter_model.safetensors).
The optional application classifier loads only the PEFT LoRA adapter and is
disabled by default. The separate frozen classification head and Naive Bayes
baseline remain offline and are not loaded by the backend. None of these
predictions can trigger blocking, recovery, or infrastructure changes.

### Reproduce the follow-up

Use the same local dataset and the completed base/LoRA reference evaluation.
Choose an output path that does not already exist:

```powershell
& '.\training\.venv\Scripts\python.exe' '.\training\train_classification_heads.py' `
  --train '<DATA_DIR>\train.jsonl' `
  --validation '<DATA_DIR>\validation.jsonl' `
  --test '<DATA_DIR>\test.jsonl' `
  --reference-evaluation-dir '.\training\outputs\smollm2_135m_cpu_lora_20261208_104406_softbalance_valf1_complete\evaluation_verified' `
  --output-dir '.\training\outputs\<new-run-folder>' `
  --epochs 100 --patience 10 --learning-rate 0.01 --weight-decay 0.05 `
  --batch-size 4 --threads 4 --seed 42 --nb-alpha 1.0
```

The script uses the cached base model only (`local_files_only=True`) and
performs no network or infrastructure actions. A larger, independently
verified dataset with more benign operational contexts and multiple
independent examples per attack category is still needed before choosing a
production classifier.

## Current limitation

The original PEFT adapter targets SmolLM2 135M, not Llama 3.2 3B, and uses
the dataset schema `detected`, `category`, `severity`, and `explanation`.
The new classifier head does not generate severity or explanations and is not
a replacement PEFT adapter. The labels are preserved from the source dataset
and were not independently verified; the dataset is generic cybersecurity
prose rather than collected InfraSecure Ubuntu journal evidence. InfraSecure's
existing Ollama integration uses a different response schema and remains
configured for its existing model. The frozen head has no backend inference
service and must not replace or overwrite `llama3.2:3b`.

The optional application advisory uses the PEFT LoRA adapter only; it does not
load `classifier_head.safetensors`. New LoRA evaluation manifests identify the
artifact as `peft_lora_adapter`; new frozen-head manifests identify it as
`frozen_smollm2_linear_head` and record the pinned base revision, tokenizer
source, architecture, and final-prompt-token feature extraction. These artifact
types are not interchangeable. Existing run directories are preserved; reruns
must use a new output directory.

## Grouped cross-validation

The historical 20-row holdout has only five benign records, and the source
labels have not been independently verified. Its metrics—including the
100% detection accuracy reported for the frozen head—are exploratory, highly
uncertain estimates, not evidence of production performance. The run-grouped
experiment below is an additional evaluation; it does not replace or revise
any historical results.

[`grouped_cross_validation.py`](./grouped_cross_validation.py) consumes the
provenance-labeled JSONL from
[`export_grouped_cv_events.py`](../backend/scripts/export_grouped_cv_events.py).
It compares a fold-trained Multinomial Naive Bayes baseline, a binary linear
head trained on frozen SmolLM2 features, and a fresh binary LoRA adapter for
each fold. Runs (`group_id`) are kept wholly within a fold. Thresholds and
checkpoints are selected using inner training-run validation groups only.
The loader rejects inconsistent run/window IDs, mixed run provenance, host
mismatches, unsupported or label-confounded event sources, scenario and
collection-process shortcuts, duplicate event cursors, and cross-run exact or
near-duplicate event text (normalized character similarity at least 0.95).
Each label must have at least five independent run groups, and attack and
benign data must cover the same hosts and event sources.

The input labels are used exactly as assigned by run provenance; this
experiment does not independently verify them. It is binary, so it cannot
report attack-category metrics. Every report is explicitly marked
**exploratory**: fewer than ten independent groups in either class is flagged
as a size limitation, and provenance labels are not independently validated.
Predictions are for evaluation only and must not trigger infrastructure
actions.

Fold reports include mean ± standard deviation for precision, recall, F1,
specificity, balanced accuracy, false-positive rate, and invalid-output rate.
Pooled out-of-fold metrics are reported separately. Percentile 95% confidence
intervals resample complete run groups within label, and paired F1 comparisons
use the same resampled groups for every model. All models use identical outer
test groups and events; decision thresholds and checkpoints use inner
validation groups only. Invalid LoRA attack outputs count as false negatives;
invalid benign outputs count as true negatives, while both contribute to the
separate invalid-output rate.

The report stores the JSONL SHA-256, pinned model revision, fold/group
assignments, random-seed schedule, software versions, and training settings.
These records support repeatability but do not validate labels or make small
datasets representative.

Run only after a grouped JSONL export exists and contains at least five
independent run groups for **each** label (the default five folds also reserve
inner validation groups). The pinned SmolLM2 revision must already be in the
local Hugging Face cache; the script sets offline mode and does not download
model files:

```powershell
& '.\training\.venv\Scripts\python.exe' '.\training\grouped_cross_validation.py' `
  --input '<DATA_DIR>\grouped-cv-events.jsonl' `
  --output-dir '.\training\outputs\<new-cv-run-folder>' `
  --folds 5 --bootstrap-replicates 2000 --seed 42
```

The output directory must not already exist. The script writes
`grouped_cv_report.json` and `out_of_fold_predictions.jsonl` only after a
successful run.

### Current data readiness

No cross-validation metrics are reported here: the latest recorded audit
found 16 completed attack-provenance windows, zero benign workload windows,
and no grouped JSONL export. That dataset cannot satisfy the minimum number
of independent run groups for both labels, so the experiment has not been
run. See the [consolidated requirements audit](../documentation/consolidated-requirements-audit.md)
for the recorded collection status. New results should be added alongside
the historical holdout results only after the export passes the group-count
checks and all three models complete successfully.
