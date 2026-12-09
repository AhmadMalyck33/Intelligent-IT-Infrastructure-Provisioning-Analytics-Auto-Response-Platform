# Splunk-backed detection-rule evaluation

The labeled-evaluation endpoint now executes each validated SPL candidate or
active rule through the configured Splunk Management REST API. It evaluates
held-out, completed attack-run windows containing labeled attack and benign
SSH or auditd journal events. It does not fine-tune or retrain the AI model.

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
- Each run must have one consistent label. The dataset must include at least
  two attack runs and two benign runs, with the rule's source event included
  in its training partition.
- Run windows must not overlap. This prevents events from the source/training
  run from entering a held-out query window.
- Splunk REST credentials and TLS verification must be configured. A failed
  Splunk query returns an error and does not create an evaluation record.
- Generic evaluation-record endpoints cannot mark an evaluation completed or
  modify completed evidence; only the Splunk-backed workflow can create a
  completed evaluation.

## Submit labeled runs

Start the backend from `backend`. Retrieve IDs from `GET /api/ai-rules/` and
`GET /api/log-samples/`, then submit each sample with its run-level label and
reason to `POST /api/evaluations/run-labeled`:

```json
{
  "ai_rule_id": 2,
  "labeled_events": [
    {
      "log_sample_id": 5,
      "is_positive": true,
      "label_reason": "SSH journal event records an invalid-user attempt."
    },
    {
      "log_sample_id": 6,
      "is_positive": false,
      "label_reason": "Routine successful SSH login from a benign workload."
    }
  ]
}
```

This is only a payload-shape example, not a sufficient dataset. Include the
source event and all labeled samples from at least two completed attack
runs and two completed benign runs. Give every sample from the same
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

For each held-out run, the backend submits two bounded SPL searches:

1. A baseline count of all journal events for the rule's validated source,
   index, and host within that run's timestamp window.
2. The AI rule's validated phrase search over the same exact window.

For each held-out attack run, it also submits a backend-built phrase search
ending in `| stats min(_time) AS first_detection_time`. Time-to-detect for that
window is the earliest matching event time minus `AttackRun.started_at`.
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

The related always-negative `BaselineComparison` is stored in the same
database transaction. The computed confidence score and time-to-detect are
evaluation metrics only; automatic response remains disabled and evaluation
results do not trigger it.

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
