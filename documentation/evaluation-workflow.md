# Splunk-backed detection-rule evaluation

The labeled-evaluation endpoint executes each validated SPL rule in candidate,
approved, or active status through the configured Splunk Management REST API.
It evaluates held-out, completed attack-run windows containing labeled attack
and benign SSH or auditd journal events. It does not fine-tune or retrain the
AI model.

## Requirements

- The AI rule must be a saved `SPL` rule whose query and source event passed
  the existing Splunk syntax/source validation.
- The source and labeled samples must be structured, non-test-only
  `journald:` events from the same registered system on the allowlisted lab
  network, and must use the same supported unit/source pair as the rule.
  Supported pairs are `ssh.service` / `systemd:journal:ssh` and `auditd` /
  `systemd:journal:auditd`; auditd is identified by `SYSLOG_FACILITY=22`.
- Every labeled sample's `AttackRun` must be completed and have valid start
  and end timestamps; the sample timestamp must fall inside that run.
- Each run must have one consistent, evidence-backed label. Attack labels
  require completed verified scenario evidence; benign labels require
  validated benign-workload provenance. Caller-provided label reasons are not
  ground truth. The dataset must include at least five independent attack runs
  and five benign runs, with the rule's source event included in its training
  partition.
- Run windows must not overlap. This prevents events from the source/training
  run from entering a held-out query window.
- Splunk REST credentials and TLS verification must be configured. A failed
  Splunk query returns an error and does not create an evaluation record.
- Generic evaluation-record endpoints cannot mark an evaluation completed or
  modify completed evidence; only the Splunk-backed workflow can create a
  completed evaluation.

## Submit labeled runs

The **Evaluation & Comparison** page has a **Run held-out evaluation** control
for Splunk-validated rules. It assembles compatible labeled run groups from
saved lab evidence and stays disabled until at least five attack and five
explicit benign groups are available. Starting an evaluation requires a
separate confirmation; AI analysis and attack simulations never start one
automatically. The backend remains authoritative and reports dataset or
Splunk errors without recording a completed evaluation.

The rule selector shows each rule's technique, source target, connectivity, and
validation state. Reachable lab targets are listed first and selected by
default unless the user chooses another rule. A locally valid candidate that
still needs Splunk validation remains visible; **Validate selected rule in
Splunk** runs the read-only syntax and source-event checks. It cannot be
evaluated until both checks pass.

The UI explains how many compatible groups are missing for the selected rule.
Attack groups must use the same technique, registered lab system, host, and
journal source as that rule. The benign collector supports the legacy Vagrant
target at `192.168.56.30` and only the verified managed `target05` VM at
`192.168.56.34`. For target05, it confirms the registered VirtualBox UUID,
running state, guest hostname, address, and SSH service before collecting.
it does not start a stopped VM. From the repository root, run it once for each
of five separate benign run groups using the selected target's registered
system ID:

```powershell
python backend\scripts\benign_admin_workload.py --system-id 3 --duration-seconds 90 --sessions 3 --minimum-events 1
```

Replace `3` with the registered system ID.
Each invocation runs only bounded routine administration and stores genuine
journal events that pass the benign-event checks. If the selected rule uses a
different target, those benign runs are incompatible; do not combine data
from different lab systems. Managed targets other than target05 remain
unsupported. Multiple samples from one benign run do not satisfy the
independent-run minimum.

Start the backend from `backend`. Retrieve IDs from `GET /api/ai-rules/` and
`GET /api/log-samples/`, then submit each sample with its run-level label to
`POST /api/evaluations/run-labeled`:

```json
{
  "ai_rule_id": 2,
  "labeled_events": [
    {
      "log_sample_id": 5,
      "is_positive": true
    },
    {
      "log_sample_id": 6,
      "is_positive": false
    }
  ]
}
```

This is only a payload-shape example, not a sufficient dataset. Include the
source event and all labeled samples from at least five completed attack
runs and five completed benign runs. Give every sample from the same
`attack_run_id` the same label. The rule's source run is always held in the
training partition; its source event is never searched as test data.

The split is stratified by attack run, not by individual event: approximately
70% of runs are assigned to training and 30% to test, while retaining both
classes in each partition and keeping the source run in training. Small or
imbalanced datasets may require a different integer ratio; the actual run
IDs and resulting fractions are recorded with the evaluation. The training
partition is recorded for leakage control; it does not retrain the already
generated AI rule.

## Splunk searches and confusion counts

For each held-out run, the backend submits bounded SPL searches for the
validated AI rule and, when technique-specific catalog entries exist, both
baseline rules:

1. A count of all journal events for the validated source, index, and host
   within that run's timestamp window.
2. The AI rule's validated phrase search over the same exact window.
3. The technique's checked-in Splunk-style baseline rule.
4. The technique's checked-in manual baseline rule.

Each baseline rule is evaluated over the same held-out windows as the AI rule.
Each baseline's `BaselineComparison` stores the rule text, window queries and
counts, confusion matrix, and measured attack-window detection delay. The
manual rule's authoring duration is optional and remains null unless supplied.
Catalogs currently define rules for the ten implemented technique IDs. These
locally authored rules and their live Splunk behavior are **Implemented-
unverified**; mocked-response tests do not establish live detection
performance.

For the AI rule and each baseline, the workflow also submits a backend-built
query ending in `| stats min(_time) AS first_detection_time`. Time-to-detect
for that window is the earliest matching event time minus
`AttackRun.started_at`.
`Evaluation.time_to_detect` stores the mean of the available attack-window
delays in seconds. Attack windows with no matching timestamp are recorded as
null with a reason; they are not assigned an artificial delay. If no attack
window has a matching timestamp, the mean and weighted confidence score are
null, with the reason recorded in `evaluation_details`.

The weighted confidence score is:

```text
confidence_score = 0.5 * recall
                 + 0.3 * (1 - false_positive_rate)
                 + 0.2 * speed_score
speed_score = max(0, 1 - mean_time_to_detect_seconds / 60)
```

The workflow records the weights, inputs, speed score, per-attack-window
timestamps/delays, and any missing-data reasons in `evaluation_details`.

Confusion counts use one classification outcome per independent held-out run
window (`hit_count > 0` is detected); event and hit totals remain diagnostic
counts, not additional independent observations.

The SPL time picker is bounded to the run, then `_time` is filtered against
the exact UTC start/end timestamps. For a held-out attack run, rule hits and
misses count as TP and FN. For a held-out benign run, they count as FP and
TN. A held-out window with no indexed events for the validated source is
rejected rather than reported as a successful evaluation.

The resulting `Evaluation.evaluation_details` stores:

- requested and actual train/test fractions, attack-run IDs, and sample IDs;
- the source sample/run and confirmation that it was excluded from test;
- every test window's UTC start/end, baseline query, executed rule query,
  total event count, hit count, and miss count; attack windows also include
  their minimum-timestamp query and measured delay or an unavailable reason;
- aggregate TP/FP/TN/FN counts, precision, recall, F1, accuracy, and FPR.
- an `always_negative_sanity_check` in evaluation details, labelled
  `sanity_check_only`; it is not stored as a paired rule comparison.

Paired baseline comparisons are stored in the same database transaction as
the evaluation. If no detection timestamp is available, baseline
time-to-detect and confidence are null rather than fabricated. An additive
migration makes the baseline confidence column nullable; it has not been
applied to any database as part of this implementation. The computed
confidence score and time-to-detect are evaluation metrics only; automatic
response remains disabled and evaluation results do not trigger it.

## Dashboard evidence views

The MITRE view renders a technique-by-tactic heat map from completed,
non-test, actual-lab held-out evaluations and their recorded windows. A cell
is green when all included attack runs are fully detected with no observed
benign false positives, red when all included attack runs are missed, and
yellow when attack detection is partial or a benign false positive is
recorded. Cells without usable attack evidence are grey and labelled
“Untested”; unavailable source data is labelled separately. Where a run
appears in more than one evaluation, its latest valid evaluation window is
used. Each applicable cell shows the unique attack and benign run counts
supporting it. Tactic columns are limited to tactics mapped by the displayed
technique catalog.

The evaluation view also lists each recorded Splunk-style or manual baseline
next to its linked AI evaluation for the same technique. Recall and
false-positive rates use recorded evaluation metrics/confusion counts; delays
use recorded measured window summaries. Missing or invalid measurements are
shown as “Not measured”; the dashboard does not fill them with zeroes. The
data-transformation helpers have Node unit tests, but the live-data rendering
has not been verified against a connected lab dashboard.

## Grouped-window rule evaluation CLI

`backend/scripts/evaluate_grouped_windows.py` evaluates the latest validated
saved SPL rule for each technique represented in an exporter JSONL file, along
with that technique's Splunk-style and manual catalog rules. Invoke it from the
repository root with a new output directory:

```powershell
python backend/scripts/evaluate_grouped_windows.py `
  --input path\to\grouped-windows.jsonl `
  --output-dir path\to\new-evaluation-report `
  --dry-run
```

The input must be registered in `training/dataset_manifest.json`. A measured
evaluation requires a `REAL lab` manifest source, explicit structured
ground-truth provenance for every row, and intact dataset hash/row-count
metadata. `SYNTHETIC` inputs are accepted only with `--dry-run`, which validates
the data and writes a validation-only report without querying Splunk. Reports
include the input dataset ID, manifest reference, dataset SHA-256, and manifest
SHA-256.

Preflight requires at least five independent attack runs and five benign
workload runs for every technique, with the selected rule's host and source.
It uses the existing deterministic 70/30 run-grouped split and pins each AI
rule's entire source run to training, so that source event cannot enter a test
window. It evaluates rules against identical test windows using the same
bounded Splunk event-count, detection-count, and first-detection-time
searches. The CLI does not train a model or write evaluation records to the
database.

The default 2,000-replicate, label-stratified bootstrap resamples whole run
groups and reports 95% percentile intervals for recall, false-positive rate,
and measured mean detection delay. A minimum of 100 replicates is required.
`evaluation.csv` contains the rule text, per-label train/test run IDs, exact
test-window timestamps, counts, metrics, intervals, unmeasured delay-window
reasons, and optional manual authoring time; `evaluation.md` summarizes the
same results. Blank metrics mean not measured. The always-negative result is
included as a labelled sanity check, not as a rule baseline. If any technique
fails the run-count preflight, the CLI exits nonzero and writes an
insufficient-data report without querying Splunk. `--dry-run` also avoids all
Splunk queries and writes a clearly marked validation-only report. Existing
output directories are never overwritten.

The CLI has focused tests using mocked Splunk query results for split/source
exclusion, metrics, bootstrap intervals, dry-run behavior, and insufficient
run counts. No live evaluation has been run through this CLI; generated
measurements remain unverified until explicitly run against the lab.

## Repeated single-technique pipeline runner

`backend/scripts/run_technique_pipeline.py` runs the existing simulation,
evidence collection, AI-rule generation and validation, labeled evaluation,
baseline persistence, and dashboard-summary verification in sequence for one
system and technique. It stops at the first failed check, waits for recovery
to clear before starting each simulation, and records each stage's status and
duration, VM-reported failure reason, pipeline failure reason, IDs, and
evaluation metrics in JSON and Markdown reports. Dashboard counts are
aggregate cross-checks; the runner also verifies the records returned by
their individual APIs. A pipeline PASS is not a detection-accuracy verdict.

The runner's read-only preflight requires an active `lab` system in
`192.168.56.0/24`, a loopback API URL, one independent completed verified
attack sample for the selected technique, and at least five independent
completed benign workload samples for that same system and journal source.
The requested simulations must bring the attack set to at least five runs.
The evaluation service's other constraints still apply, including usable
non-overlapping run windows and the rule source event remaining out of test.
The runner carries forward each newly generated attack group for subsequent
iterations. It does not generate benign data or fill missing labels.

From the repository root, supply IDs for existing eligible records and a
previously unused report directory. These prompts are not database lookups;
use IDs already confirmed through the API:

```powershell
$systemId = [int](Read-Host "Active allowlisted lab system ID")
$attackSampleId = [int](Read-Host "Verified attack sample ID")
$benignSampleId1 = [int](Read-Host "First independent benign sample ID")
$benignSampleId2 = [int](Read-Host "Second independent benign sample ID")
$benignSampleId3 = [int](Read-Host "Third independent benign sample ID")
$benignSampleId4 = [int](Read-Host "Fourth independent benign sample ID")
$benignSampleId5 = [int](Read-Host "Fifth independent benign sample ID")
$python = ".\backend\.venv\Scripts\python.exe"

& $python .\backend\scripts\run_technique_pipeline.py `
  --system-id $systemId `
  --technique T1059.004 `
  --runs 4 `
  --attack-log-sample-id $attackSampleId `
  --benign-log-sample-id $benignSampleId1 `
  --benign-log-sample-id $benignSampleId2 `
  --benign-log-sample-id $benignSampleId3 `
  --benign-log-sample-id $benignSampleId4 `
  --benign-log-sample-id $benignSampleId5 `
  --output-dir ".\reports\pipeline-preflight"
```

Only after reviewing the preflight report and explicitly approving persistent
lab records, run the same command with `--execute` and a different,
previously unused output directory such as `.\reports\pipeline-execution`.
`--execute` is required to submit simulations.
The API must already be running on loopback with `INFRASECURE_API_KEY`
configured in `backend/.env`; the API key is never written to the report.
Simulation submissions are spaced by at least 155 seconds by default to
respect the existing rate limit. The runner does not launch VMs, train
models, apply migrations, or operate a browser. Refresh the dashboard
separately to see its current state.

Mocked API tests cover the successful multi-run lifecycle, recovery polling,
fail-fast behavior, preflight-only mode, allowlist checks, and refusal to
overwrite reports. They do not prove a live end-to-end run. This runner has
not been executed against the API or lab; its live behavior and resulting
measurements remain **Implemented-unverified**.

## Offline grouped cross-validation

The research pipeline in `training/grouped_cross_validation.py` is separate
from the Splunk-backed endpoint above. It consumes the immutable JSONL export
created by `backend/scripts/export_grouped_cv_events.py` and compares
Multinomial Naive Bayes, a frozen SmolLM2 linear head, and a fresh LoRA adapter
using identical outer-fold test groups and events. All events from an
`AttackRun` stay in one group. Threshold selection and model checkpoint
selection use only inner training/validation groups, never outer test groups.

The exporter retains source event text and provenance rather than deleting
evidence. Before model loading, the evaluator rejects inconsistent run,
window, host, label/provenance, or journal-source fields; attack/benign host
or source confounding; scenario/run/host/timestamp/collection-process
shortcuts; duplicate event cursors; and exact or near-duplicate event text
across different runs (normalized character similarity >= 0.95). Events must
map to supported SSH or auditd journal sources. A dataset must have at least
five independent run groups per label; ten per label is the lower threshold
used to flag insufficient group counts in the report.

Per-fold mean and standard deviation and pooled out-of-fold metrics are
reported separately for precision, recall, F1, specificity, balanced
accuracy, false-positive rate, and invalid-output rate. The 95% percentile
confidence intervals resample complete run groups within label. Paired F1
comparisons use the same sampled groups for all models. Invalid LoRA output
is reported separately; an invalid attack output counts as a false negative,
and an invalid benign output counts as a true negative for specificity/FPR.
Dataset SHA-256, pinned model revision, fold assignments, random seeds,
software versions, and training settings are recorded for reproducibility.

These are exploratory research measurements, not independently verified
detection results. Labels reflect run provenance and are not independently
validated; fewer than ten independent groups in either class is explicitly
reported as a size limitation. The pipeline does not alter source labels,
create synthetic data, or use the historical 20-row holdout to select model
settings. Its predictions must not trigger blocking, recovery, or
infrastructure changes.

## Verification status and limitations

Mocked Splunk REST responses verify query creation/polling, held-out-window
counts, persistence, split behavior, source-event exclusion, and API error
handling. Live Splunk REST connectivity was also confirmed. Two read-only
smoke searches ran saved rule 2 over non-source attack-run windows 5 and 10:
each base search returned five SSH events and the rule search returned zero
hits. These searches did not produce TP/FP/TN/FN measurements and were not a
formal holdout evaluation.

The additive `attack_runs.test_name` migration was applied to the configured
database with approval; Alembic now reports revision `f4a12d9b7c63`. The
migration only adds a nullable column and does not alter existing records.
The database has only one eligible SSH attack sample, which is the rule's
source event in run 6; runs 5 and 10 have scope-event samples rather than
labeled SSH samples. There are not enough independent, labeled attack and
benign SSH runs to execute the required run-grouped holdout.

The user ran the updated Ansible playbook from Kali against the single host
`192.168.56.30`. Earlier recaps included `ok=15 changed=6`,
`ok=14 changed=2`, and `ok=13 changed=2` as the audit plugin configuration
was corrected. The final rerun after fixing the forwarder reported
`ok=16 changed=2 unreachable=0 failed=0 skipped=1`; it deployed the
credential-independent forwarder and restarted the existing telemetry
service. Auditd and `/sbin/audisp-syslog` were active, and the plugin emitted
events with `SYSLOG_FACILITY=22`, matching the forwarder's filter.

The first facility-22 marker, `INFRASECURE_AUDIT_PROBE_20261204T122621Z`,
was not found in Splunk because the target still had the older SSH-only
forwarder. After the final deployment, a Splunk search found two records for
`INFRASECURE_AUDIT_PROBE_20261204T123955Z`, with source
`systemd:journal:auditd`, host `fyp-linux-target`, and sourcetype `_json`.
This verifies audit forwarding end to end; the two probe records are not
scenario samples or evaluation outcomes.

No workload collection, live scenario, new run/sample record, or formal
evaluation was performed. No project database records were changed, and no
restore or rebuild was performed. Automatic response remains disabled. The
new evaluation workflow is still not live-verified as a complete holdout
evaluation.
A historical two-sample in-sample smoke evaluation is still present in the
development database and was recorded before this change. Its rule source
event was included in its evaluation, so it is not evidence for the
holdout workflow. The new endpoint requires multiple completed, disjoint,
run-timestamped attack and benign windows and will not reproduce that
two-sample evaluation.
