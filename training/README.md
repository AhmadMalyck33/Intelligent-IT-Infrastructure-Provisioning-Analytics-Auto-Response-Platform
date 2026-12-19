# Local CPU fine-tuning

The Colab notebook in this folder targets Llama 3.2 3B QLoRA and requires an allocated CUDA GPU. The current laptop has an Intel UHD 620 and no CUDA GPU, and Colab reports zero compute units. With only about 2.4 GiB of RAM currently free, `train_cpu_lora.py` instead applies standard float32 LoRA to the public `HuggingFaceTB/SmolLM2-135M-Instruct` model on the CPU.

This is a much smaller, different model; it does **not** fine-tune the
existing Ollama `llama3.2:3b` model. The training and evaluation scripts use
`local_files_only=True` and therefore require a cached base checkpoint; they
do not download data or model files. The synthetic source and splits are
versioned under `training/datasets/`; generated adapter weights, reports, and
predictions stay under the ignored `training/outputs/` directory.

## Setup on Windows

From the repository root in PowerShell:

```powershell
& '.\backend\.venv\Scripts\python.exe' -m venv '.\training\.venv'
& '.\training\.venv\Scripts\python.exe' -m pip install --upgrade pip
& '.\training\.venv\Scripts\python.exe' -m pip install 'torch==2.15.0+cpu' --index-url https://download.pytorch.org/whl/cpu
& '.\training\.venv\Scripts\python.exe' -m pip install -r '.\training\requirements-cpu.txt'
```

## Run

The versioned dataset package is `SYNTHETIC`, contains no real lab telemetry,
and is not 600 independent observations: its 600 split rows are three
deterministic prompt variants of 200 synthetic source records. The source and
all splits are listed in `training/dataset_manifest.json`. Training and
evaluation refuse to write metric reports unless each input path, row count,
source class, and SHA-256 matches that manifest.

After a run, check that each saved metric report resolves to manifest entries:

```powershell
& '.\training\.venv\Scripts\python.exe' '.\training\check_dataset_manifest.py' `
  --reports-dir '.\training\outputs\<RUN_FOLDER>'
```

Historical reports created before `dataset_files` references were added fail
this check by design; their input files cannot be linked to the new package
manifest and they must not be presented as reproducible results.

Train against the manifested files (choose a new output directory):

```powershell
& '.\training\.venv\Scripts\python.exe' '.\training\train_cpu_lora.py' `
  --epochs 8 --learning-rate 0.0001 --lora-rank 8 --lora-alpha 16 `
  --lora-dropout 0.05 --gradient-accumulation-steps 4 `
  --class-balance-power 0.5 `
  --max-length 512 --max-new-tokens 96 --seed 42 --threads 4 `
  --early-stopping-patience 2 --early-stopping-min-delta 0.001 `
  --output-dir '.\training\outputs\<NEW_RUN_FOLDER>'
```

The defaults point to the manifested package splits under
`training/datasets/infrasecure_synthetic_600/splits/`. Use `--train`,
`--validation`, and `--test` to select another manifested split set. A
sanitized real-lab or synthetic JSONL file can be registered with
`training/register_dataset.py`; the manifest stores metadata and hashes, not
the dataset contents.

For example, after exporting and independently reviewing a real lab dataset,
register it from the repository root with its actual source-control commit:

```powershell
& '.\backend\.venv\Scripts\python.exe' '.\training\register_dataset.py' `
  --file '.\path\to\reviewed-lab-events.jsonl' `
  --dataset-id 'ubuntu-lab-2026-01' `
  --role input `
  --source 'REAL lab' `
  --creation-script 'backend/scripts/export_grouped_cv_events.py' `
  --commit '<40-character-commit-sha>'
```

Registration records the JSONL path, row count, SHA-256, source, role,
dataset ID, creation script, and commit; it does not certify the labels.
Measured grouped-window evaluations additionally require explicit
`ground_truth_provenance` for every event and at least five independent runs
per label. Synthetic data is acceptable only for a validation-only dry run.
The checked-in manifest currently contains synthetic records only, so it
cannot support a real-lab performance claim.

The supplied package labels negative examples with category `benign`, while
the model schema uses `None` for a negative classification. The loader maps
that label to `None` in memory only; it does not edit the versioned JSONL
files, and reports record the mapping. The package splits are covered by a
loader test. This validates data compatibility, not a model-training run.

To regenerate these splits without overwriting existing files, use a new
output directory:

```powershell
& '.\training\.venv\Scripts\python.exe' `
  '.\training\regenerate_synthetic_dataset.py' `
  --source '.\training\datasets\infrasecure_synthetic_600\source\cybersecurity_event_dataset_200.jsonl' `
  --output-dir '.\training\datasets\infrasecure_synthetic_600\regenerated_20261210' `
  --seed 20261210
```

The wrapper records the regenerated file paths, source, row counts, hashes,
creation script, and package commit in the manifest. Each output directory
must be new; choose another name if it already exists.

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

- **SYNTHETIC:** The earlier reported experiments used synthetic generic cybersecurity prose, not collected Ubuntu/Splunk events. The exact files and split counts used for those metrics were not recovered. The supplied 600-row package is a different dataset and is explicitly not an exact match for those earlier results.
- The new package's source has 200 records and its splits have 480 training, 60 validation, and 60 test rows. Each of the 200 source records has three deterministic prompt variants, kept in the same split; the 600 rows are not 600 independent observations. The package is labelled `SYNTHETIC`, and its source and split file SHA-256 values and row counts are recorded in `training/dataset_manifest.json`. Hashes, counts, split regeneration, and metric-manifest checks have tests. The original source-row creation script and commit are unavailable in the supplied package; this provenance gap is recorded rather than guessed.
- The source has 150 detected and 50 benign records. Training has 120 detected and 40 benign examples; each attack category has only eight training examples. Balanced binary loss reduces the benign/detected imbalance, but does not solve the scarcity of examples per category.
- Sample IDs and normalized event text were checked across splits; no exact duplicate leakage or near-duplicate event-text pairs at the audited 0.60 similarity threshold were found. The prepared sources are disjoint by ID.
- A tokenizer audit using the stricter prompt found a longest full example of 336 tokens. The 512-token limit does not truncate these examples; training also verifies that the prompt token sequence is a prefix of each prompt-plus-answer sequence.
- The earlier fine-tuned adapter's six invalid outputs consisted of five contradictory `detected=true` / `category=None` responses and one category outside the taxonomy (`Network Monitoring`). The new parser preserves invalid reasons and raw generated text instead of silently discarding it.
- The previous prompt listed categories but did not explicitly require `detected` to agree with the category. The new prompt and parser constrain category names and enforce that consistency. The earlier evaluation did not retain raw invalid output/reasons or provide the new complete all-example and valid-only per-class breakdown.
- These schema changes target output reliability, but do not establish that the 135M model has enough capacity for reliable fine-grained classification.
- The new run keeps LoRA at rank 8 / alpha 16 / dropout 0.05, uses learning rate `1e-4`, a 512-token input limit, and effective batch size 4. These conservative CPU settings retain the existing adapter design; they are not evidence that larger rank or a larger model would help. The validation detection macro-F1 checkpoint criterion uses patience 2 and minimum improvement 0.001; the class-balance power can be reduced from 1.0 for a softer weighting of the detected/benign classes.
- The adapter remains a review-only experiment. Invalid or uncertain output must not trigger firewall changes, IP blocking, attack commands, or recovery operations.

### Standalone evaluation

After training, evaluate a saved adapter against the same manifested split
without retraining:

```powershell
& '.\training\.venv\Scripts\python.exe' '.\training\evaluate_cpu_lora.py' `
  --adapter-dir '.\training\outputs\<run-folder>\adapter' `
  --output-dir '.\training\outputs\<NEW_EVALUATION_FOLDER>'
```

The evaluator checks split disjointness, loads the base checkpoint and adapter from local disk, and evaluates both models on exactly the same test rows. It creates a new `evaluation_<timestamp>` folder with `evaluation.json` and `test_predictions.jsonl`; it refuses to overwrite an existing folder. The JSON report includes the all-example and valid-only confusion matrices, per-class results, and invalid raw outputs.

## Latest local experiment

> **SYNTHETIC historical result:** The earlier reported 180-example
> train/validation data and 20-example holdout were generated generic
> cybersecurity prose, not lab telemetry. Their exact files are unavailable,
> and the new 600-row package is not claimed to reproduce these metrics. No
> model was trained for the dataset-manifest task.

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

## Colab: real-window Llama 3.2 grouped CV

[`InfraSecure_Llama32_RealWindows_Colab.ipynb`](./InfraSecure_Llama32_RealWindows_Colab.ipynb)
is a **prepared, unrun** notebook for the same Llama 3.2 3B Instruct family
as the app's default `llama3.2:3b`. It accepts only the real provenance JSONL
from [`export_grouped_cv_events.py`](../backend/scripts/export_grouped_cv_events.py);
attack labels/categories come from the completed `AttackRun` technique ID,
and benign labels come from completed benign-workload run provenance. Model
targets contain only `label` and `category`.

The notebook performs run-grouped, category-aware five-fold CV, fails on
shortcut flags, cross-run event-ID/text duplicates, common sensitive
identifiers, insufficient groups, and categories missing from a training
fold. It compares a most-frequent baseline and TF-IDF/logistic-regression
baseline on the same held-out runs, then saves one new QLoRA adapter per fold.
The separate
[`compare_llama32_grouped_folds.py`](./compare_llama32_grouped_folds.py)
verifies the export hash and test-group assignments before comparing the base
checkpoint and matching fold adapter on identical test rows. Invalid generated
output count/rate is reported separately from label and category accuracy.
Prediction reports omit event text and raw generated text.

The app's configured model is the default Ollama tag `llama3.2:3b`; the
notebook uses gated Hugging Face `meta-llama/Llama-3.2-3B-Instruct`. This is
the same model family/size and instruct variant, but exact Ollama weight,
quantization, and chat-template equivalence is not established. Colab is a
third-party service: review and sanitize the real export locally before
uploading it, and do not upload secrets or identifiers. The notebook requires
an explicit manual approval flag and does not change existing adapters.

**Ollama loading is not done.** The notebook saves Hugging Face PEFT adapters;
it does not convert them or load them into Ollama. A separate compatibility
and conversion validation against the installed Ollama base is still
required. No real grouped export is currently present in this repository;
the most recent recorded audit had 16 attack windows and zero benign
workload windows. Therefore training and adapter comparison remain
unavailable until enough eligible real run groups exist. The notebook and
comparison script were not run; no new model metrics are claimed.

## Separate synthetic-600 Llama 3.2 QLoRA experiment

[`llama32_synthetic600_experiment.py`](./llama32_synthetic600_experiment.py)
is an isolated training driver for the existing 600-row **SYNTHETIC** dataset.
It is not the earlier SmolLM2 workflow, does not alter application inference,
and does not replace the Ollama `llama3.2:3b` tag. The pinned Hugging Face
checkpoint is `meta-llama/Llama-3.2-3B-Instruct` revision
`0cb88a4f764b7a12671c53f0838cd831a0843b95` (`LlamaForCausalLM`, model type
`llama`). The installed Ollama reference was inspected as a Llama-family
3.2B GGUF `Q4_K_M`; the local manifest does not prove that it came from this
exact Hugging Face revision, so the experiment claims compatible family and
size, not identical weights.

The prepared package contains 480/60/60 train/validation/test rows derived
from 160/20/20 source records, respectively. All three variants of each
source event are kept in one split. The driver validates the source and split
hashes against `dataset_manifest.json`, IDs, schema, labels, and group
boundaries before any training. The test split is absent from training and
checkpoint selection; base and adapter test inference happens only after the
validation-selected adapter has been saved. `training/llama32_synthetic600_config.json`
records the declared settings. Runtime software versions, CUDA/GPU identity,
actual hashes, adapter settings, and metrics are saved alongside each run.

### Validate without training

Run this first from the repository root; it does not load model weights,
contact Ollama, or start training:

```powershell
python '.\training\llama32_synthetic600_experiment.py' `
  --validate-only `
  --validation-report '.\training\llama32_synthetic600_dataset_validation.json'
```

The validation report is a reusable deliverable. The command refuses to
overwrite it; choose a new path after the first successful generation.

### GPU runtime and training

Training requires a CUDA GPU, compatible CUDA-enabled PyTorch, accepted
Meta Llama license, and Hugging Face access to the pinned gated checkpoint.
The current local Python environment has no PyTorch installed and no CUDA
runtime; **training has not been run and no adapter or model metrics exist**.
Do not install the CUDA experiment dependencies into the app's Python
environment. The experiment supports Python 3.10–3.13 and requires PyTorch
>=2.6,<3. The requirements pin Transformers 4.51.3, PEFT 0.15.2, Accelerate
1.6.0, bitsandbytes 0.51.0, Safetensors 0.5.3, Hugging Face Hub 0.36.0, and
Tokenizers 0.21.1. The bitsandbytes 0.51.0 release declares Python >=3.10 and
PyTorch >=2.6,<3; its documented Linux CUDA support includes SM75-class
hardware. The driver checks these package pins, PyTorch version, CUDA-enabled
GPU, native bitsandbytes CUDA backend and matching CUDA binary, and executes a
small real NF4 forward operation before it creates a run directory or
downloads model weights. These are compatibility gates, not evidence that the
reported Colab T4 environment has passed them; only run the live checks on
that Colab runtime.

**Current first-run instructions:** use the [dedicated synthetic-600 Colab
guide](./llama32_synthetic600_colab/README.md) and
[`llama32_synthetic600_colab_bundle.zip`](./llama32_synthetic600_colab_bundle.zip).
It supersedes the older bundle recipe and cell order below; do not use the
legacy steps for the prepared first run.

#### Legacy Colab procedure (superseded; use the dedicated guide)

The historical bundle recipe and cells below are retained for context only.
They are superseded by the dedicated guide and bundle above. In particular,
do not use an old normal-resolver `pip install` command: follow the guide's
`--no-deps` install and PyTorch before/after assertion so Colab's CUDA-enabled
Torch is not replaced.

```powershell
$env:LLAMA32_COLAB_BUNDLE = Join-Path $env:TEMP 'llama32_synthetic600_colab.zip'
@'
import os
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

files = [
    "training/llama32_synthetic600_experiment.py",
    "training/dataset_provenance.py",
    "training/dataset_manifest.json",
    "training/requirements-llama32-qlora.txt",
    "training/datasets/infrasecure_synthetic_600/source/cybersecurity_event_dataset_200.jsonl",
    "training/datasets/infrasecure_synthetic_600/splits/train.jsonl",
    "training/datasets/infrasecure_synthetic_600/splits/validation.jsonl",
    "training/datasets/infrasecure_synthetic_600/splits/test.jsonl",
]
root = Path.cwd()
archive = Path(os.environ["LLAMA32_COLAB_BUNDLE"])
with ZipFile(archive, "w", ZIP_DEFLATED) as output:
    for relative_name in files:
        source = root / relative_name
        if not source.is_file():
            raise FileNotFoundError(source)
        output.write(source, relative_name)
print(archive)
'@ | python -
```

#### Colab steps

1. In Colab choose **Runtime → Change runtime type → T4 GPU** and start a
   fresh runtime. T4 availability is not guaranteed by Colab.
2. Accept Meta's gated model terms on the Hugging Face model page using the
   account for your token. In Colab's **Secrets** panel, add `HF_TOKEN` and
   grant the notebook access. Never print the token or put it in the ZIP.
3. Upload `llama32_synthetic600_colab.zip` using the Colab Files pane, then
   extract it:

   ```python
   from pathlib import Path
   from zipfile import ZipFile

   archive = "/content/llama32_synthetic600_colab.zip"  # actual uploaded name
   destination = Path("/content/infra")
   with ZipFile(archive) as source:
       if any(".." in Path(name).parts for name in source.namelist()):
           raise ValueError("Unexpected path in uploaded experiment bundle")
       source.extractall(destination)
   %cd /content/infra
   ```

4. Inspect Python/GPU first, then install only the pinned experiment packages:

   ```python
   import json
   import subprocess
   import sys
   import torch

   print("Python:", sys.version)
   print("PyTorch:", torch.__version__)
   print("CUDA runtime:", torch.version.cuda)
   assert (3, 10) <= sys.version_info[:2] <= (3, 13), (
       "Use Python 3.10–3.13; do not replace Python in-place."
   )
   torch_before = {
       "version": str(torch.__version__),
       "cuda": torch.version.cuda,
   }
   !nvidia-smi
   %pip install --no-deps -r training/requirements-llama32-qlora.txt

   torch_after = json.loads(subprocess.check_output(
       [
           sys.executable,
           "-c",
           "import json, torch; print(json.dumps({'version': "
           "str(torch.__version__), 'cuda': torch.version.cuda}))",
       ],
       text=True,
   ))
   assert torch_after == torch_before, (
       "PyTorch changed; stop and reconnect a fresh CUDA runtime."
   )
   ```

5. Check the actual package versions, GPU, and quantization kernel. This
   small smoke test uses random in-memory values only; it does not fetch or
   train a model:

   ```python
   import os
   import torch
   import bitsandbytes
   from google.colab import userdata
   from training.llama32_synthetic600_experiment import (
       _validate_cuda_qlora_runtime,
       _validate_training_package_versions,
   )

   os.environ["HF_TOKEN"] = userdata.get("HF_TOKEN")
   assert os.environ["HF_TOKEN"], "HF_TOKEN secret is not available"
   print(_validate_training_package_versions())
   print("PyTorch:", torch.__version__)
   print("PyTorch CUDA runtime:", torch.version.cuda)
   assert torch.version.cuda, "Colab PyTorch is not CUDA-enabled"
   assert torch.cuda.is_available(), "No CUDA GPU is available"
   assert torch.cuda.device_count() == 1, "Expected exactly one visible GPU"
   assert torch.version.cuda == "13.0", "This profile targets CUDA 13.0"
   gpu_name = torch.cuda.get_device_name(0)
   print("GPU:", gpu_name)
   assert "T4" in gpu_name, "Requested T4 was not allocated"
   dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
   print(_validate_cuda_qlora_runtime(torch, bitsandbytes, dtype))
   ```

6. Confirm gated access and pinned architecture using only the small model
   config, then validate the dataset:

   ```python
   from transformers import AutoConfig
   from training.llama32_synthetic600_experiment import (
       MODEL_ID, MODEL_REVISION, validate_model_architecture
   )

   config = AutoConfig.from_pretrained(
       MODEL_ID, revision=MODEL_REVISION, token=os.environ["HF_TOKEN"]
   )
   print(validate_model_architecture(config))
   !python training/llama32_synthetic600_experiment.py --validate-only
   ```

   Stop if access returns 401/403, versions differ from the lock, the GPU
   check fails, or the architecture/dataset checks fail.

7. Select a unique output directory. The driver adds `run_status.json`,
   refuses every existing folder, labels failed starts `in_progress`, and
   marks success only after evaluation is written. It never resumes or
   overwrites a partial/completed experiment.

   ```python
   from datetime import datetime, timezone
   from pathlib import Path

   run_dir = Path("training/outputs") / (
       "llama32_synthetic600_" +
       datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
   )
   assert not run_dir.exists(), "Choose a new run directory"
   !python training/llama32_synthetic600_experiment.py --output-dir {run_dir}
   ```

   Training downloads the pinned gated model weights and may take a long
   time. If the runtime stops or the command fails, keep the incomplete
   directory and use a different run name; inspect its status/checkpoints
   before deciding what to do next.

8. Colab `/content` is ephemeral. After a successful run, mount Drive and
   copy the completed run folder to a new destination:

   ```python
   from google.colab import drive
   import shutil

   drive.mount("/content/drive")
   saved = Path("/content/drive/MyDrive/InfraSecure/experiments") / run_dir.name
   saved.parent.mkdir(parents=True, exist_ok=True)
   shutil.copytree(run_dir, saved)  # refuses to overwrite an existing folder
   print(saved)
   ```

The default experiment profile uses seed `20261212`, three epochs, learning
rate `1e-4`, batch size 1 with gradient accumulation 8, max sequence length
512, 4-bit NF4 with double quantization, and rank-16 LoRA. It saves the PEFT
adapter under `adapter/` and refuses to reuse an existing run directory.
The exact run config, dependency/runtime versions, dataset hashes, validation
report, and test predictions are written to that new directory. The package
split seed is `20261210`; both seeds are recorded separately.
Python/Torch/CUDA and transitive tokenizer/HF client versions plus GPU name,
memory, device count, and compute capability are recorded in the run config.
The run sets seeds but does not request fully deterministic CUDA kernels;
repeat runs can differ across GPU/runtime/library versions.
`run_status.json` stays `in_progress` after an interrupted or failed run and
becomes `completed` only after `evaluation.json` is written. Never reuse an
incomplete run directory; choose a new timestamped path. Checkpoints and
adapters from existing runs are preserved.

Expected output files include `adapter/adapter_config.json`,
`adapter/adapter_model.safetensors`, tokenizer files, `training_config.json`,
`dataset_validation.json`, `test_predictions.jsonl`, `evaluation.json`, and
`checkpoints/checkpoint-*/trainer_state.json` (training/evaluation log
history). Trainer progress is also shown in the Colab cell; there is no
separate plain-text training log.

The report includes detection accuracy/precision/recall/F1, category
per-class metrics and confusion matrices, and invalid-output rate. Invalid
responses count as incorrect in all-example scores and are also reported
separately from valid-only metrics. Base and adapter use exactly the same 60
test rows (20 independent source records). These synthetic results are only
pipeline/adaptor experiments; they are not evidence of real-lab or
real-world detection performance.

### Compare the unchanged Ollama baseline

After retrieving a completed experiment output directory to the local machine
with Ollama running, evaluate the unchanged application model on the identical
test set:

```powershell
python '.\training\evaluate_llama32_ollama_baseline.py' `
  --experiment-dir '.\training\outputs\llama32_synthetic600'
```

The evaluator is restricted to loopback HTTP at port 11434, requires the
`llama3.2:3b` tag, checks the inspected manifest digest and Llama/3.2B/Q4_K_M
metadata, and checks `OLLAMA_MODEL` from the process environment or
`backend/.env`. The evaluator records the model identity and refuses a changed
tag, and records the Ollama server version from `/api/version`. API,
connection, and malformed metadata/response-shape errors abort evaluation and
write a separate `ollama_base_api_failure.json`; malformed model-generated
text remains an invalid prediction. A successful evaluation report is
written only after all 60 responses complete. The expected tag digest is the
SHA-256 of the locally inspected manifest file; because the Ollama service was
unavailable during preparation, its `/api/tags` digest could not be compared
live. If the API
returns a different digest, stop and inspect before changing the pin.
The backend uses `OLLAMA_MODEL` when present and otherwise defaults to
`llama3.2:3b`. The evaluator checks the process environment and `backend/.env`;
if the backend is launched with a service-manager-only override, verify that
setting separately and run the evaluator with the same environment.

### PEFT adapter and Ollama compatibility

The training output is a Hugging Face PEFT LoRA adapter, not an Ollama model
and not a replacement for the application's configured tag. Its loading and
inference are exercised by the post-training HF test evaluation, but direct
PEFT-adapter import into Ollama is not claimed or tested here. A potential Ollama path is to load the PEFT adapter onto the exact pinned HF
base **in non-quantized FP16/BF16**, merge it, convert the merged model to GGUF
with a pinned compatible `llama.cpp` revision, and import the GGUF using a
**new, experimental Ollama tag**. The merge base should be the same HF
revision; the 4-bit training copy itself should not be assumed mergeable or
identical to a full-precision base. Then smoke-test output and record the
produced GGUF/model digests. Do not use the application tag for this
experiment, do not alter `OLLAMA_MODEL`, and do not claim Ollama integration
until the full conversion/import/inference procedure succeeds. Conversion is
a manual, unverified follow-up and is intentionally not automated by the
training driver.

All prepared Llama-32 files are separate from the existing SmolLM2 adapter
directories and from backend inference code. The original source-record
generator/commit is unavailable, the 600 rows are only variants of 200
synthetic records, and each attack category has very few independent source
records. The test set is therefore small and synthetic; collect and
independently label real lab telemetry before making any operational
performance claim.
