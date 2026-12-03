# Labeled detection-rule evaluation

InfraSecure evaluates a saved SPL candidate against explicitly labeled,
collected journal samples. The endpoint replays the already validated rule
conditions against those stored samples; it does not run a new Splunk search,
train the AI model, or establish that a real attack succeeded.

## Requirements

The rule must be a saved SPL candidate or active rule with successful Splunk
syntax validation and a confirmed match to its source event. Its source and all
evaluation samples must be collected `journald:` events from a registered
private lab system. Test-only samples, duplicate sample IDs, invalid labels,
and data sets missing either positive or negative examples are rejected.

## Run a labeled evaluation

Start the backend from `backend` as described in the project setup
documentation. Submit the rule ID and a label with a written reason for each
sample:

```powershell
$body = @{
    ai_rule_id = 2
    labeled_events = @(
        @{
            log_sample_id = 5
            is_positive = $true
            label_reason = "Native SSH journal event contains the Invalid user pattern."
        },
        @{
            log_sample_id = 6
            is_positive = $false
            label_reason = "Safe shell telemetry is not an SSH authentication event."
        }
    )
} | ConvertTo-Json -Depth 6

Invoke-RestMethod -Method Post `
    -Uri http://127.0.0.1:5001/api/evaluations/run-labeled `
    -ContentType application/json -Body $body
```

The sample and rule IDs above refer to the current development database and
may differ in another installation. Retrieve available records from
`GET /api/log-samples/` and `GET /api/ai-rules/` before using the endpoint.
Each labeled event needs a unique positive `log_sample_id`, a boolean
`is_positive`, and a non-empty `label_reason` (up to 500 characters).

## What is calculated

For each labeled sample, the evaluator applies the validated rule's SSH unit,
host, phrase, and seven-day time-window conditions to its stored journal
fields. It stores the resulting TP, FP, TN, and FN counts and calculates
precision, recall, F1, accuracy, and false-positive rate. It also stores an
always-negative baseline, which predicts every event as negative. Undefined
precision or rates remain `null` in the detailed metrics rather than being
presented as measured values.

The evaluator writes an `Evaluation` and a linked `BaselineComparison` in one
database transaction. The dashboard reads the stored metrics, displays the
confusion matrix and evaluation scope, and marks confidence and detection time
as **Not measured** when no measurement exists.

## Verified result and limitations

On 2026-12-03, the endpoint evaluated candidate rule 2 against stored lab
samples 5 and 6:

- Sample 5 is a non-test-only `ssh.service` journal entry containing `Invalid
  user`; it was labeled positive for this specific log-pattern rule. This does
  **not** mean authentication succeeded or the host was compromised.
- Sample 6 is a non-test-only controlled safe-shell event from a session scope;
  it was labeled negative for this SSH-specific rule.
- The result was TP=1, FP=0, TN=1, FN=0; precision=1.0, recall=1.0, F1=1.0,
  accuracy=1.0, and false-positive rate=0.0.
- The always-negative baseline had TP=0, FP=0, TN=1, FN=1 and 0.0 recall.
- Confidence and time-to-detect were not measured.

Sample 5 is the source event from which this candidate rule was generated, so
this is an **in-sample smoke test**. The rule was not evaluated on an
independent holdout set. The result is not representative performance,
generalization, or proof of a production alert firing. More independently
labeled events are required for those claims.
