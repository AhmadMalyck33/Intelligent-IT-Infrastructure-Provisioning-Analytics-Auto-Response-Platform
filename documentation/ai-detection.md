# Local AI detection workflow

InfraSecure can analyze a collected SSH journal log with Ollama on the same
computer. It does not send log content to a remote model service, train or
load a fine-tuned adapter, activate generated rules, or execute remediation.

## Configuration and endpoints

The defaults are `OLLAMA_BASE_URL=http://127.0.0.1:11434` and
`OLLAMA_MODEL=llama3.2:3b`. The AI service rejects non-loopback model URLs.
Install/start Ollama and make sure the selected model appears in its local
model inventory before using inference.

Start the backend from `backend`:

```powershell
py -3.12 .\run.py
```

Check Ollama and the configured model:

```powershell
Invoke-RestMethod http://127.0.0.1:5001/api/ai-rules/model-status
```

Analyze a collected log sample:

```powershell
$body = @{ log_sample_id = 5 } | ConvertTo-Json
$analysis = Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:5001/api/ai-rules/analyze-event `
  -ContentType application/json -Body $body
$analysis.analysis
```

Generated rules are stored as **candidate** records linked to their source log.
The model's structured response is schema-checked; its proposed match phrase
must be selected from exact, stable phrases in the event and the backend builds
a restricted, read-only SPL search. Validate a generated rule against Splunk:

```powershell
$ruleId = $analysis.analysis.ai_rule_id
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:5001/api/ai-rules/$ruleId/validate"
```

Validation runs the generated search, records whether Splunk accepted it and
whether it matched the source event, and leaves the rule as a candidate. It
does not enable the rule as an alert.

## Verified evidence and limitations

On 2026-12-03, local Ollama reported `llama3.2:3b` available. The model
analyzed stored SSH journal sample 5 from the Ubuntu lab target and returned a
structured result with an informational severity and a safe review
recommendation. It did **not** classify this single failed login as
suspicious; that is not evidence that an attack succeeded or that the machine
was compromised.

The generated `Invalid user` search phrase matched the source message. Splunk
accepted the read-only SPL search and returned 14 matching events; the exact
source event was among them. This verifies query syntax and a match, not a
production alert firing or a measured detection rate. The AI rule remains a
candidate pending human review.

Only collected SSH journal events from registered private lab systems are
accepted. Test-only records and unsupported sources are rejected. MITRE
techniques are not assigned by the language model; one authentication failure
does not justify a brute-force mapping.

Separately, an offline CPU LoRA experiment fine-tuned
`HuggingFaceTB/SmolLM2-135M-Instruct` on 160 sanitized training rows, selected
epoch 7 using validation detection macro-F1, and evaluated both the base model
and reloaded adapter on the same untouched 20-row holdout. The base model
produced 0/20 valid outputs. The adapter produced 17/20 valid outputs (85%),
65% exact detection accuracy when invalid outputs count as wrong, positive
detection precision and recall of 86.7% each, detection macro-F1 of 43.3%,
category accuracy of 20%, and category macro-F1 of 18.8%. Its all-example
detection confusion matrix (actual benign/detected by predicted
benign/detected/invalid) was `[[0, 2, 3], [2, 13, 0]]`. All five benign test
rows were either marked detected or returned an invalid result; three
contradictory outputs (`detected=true`, `category=None`) were correctly
rejected. The earlier adapter had 50% detection accuracy and 25% category
accuracy, so category accuracy regressed even though validity and detection
recall improved. With only five benign rows and one row per attack category,
and no independent label verification, this does not establish a reliable
classifier. The model remains review-only and must not trigger automated
response. See the [training report](../training/README.md#latest-local-experiment)
and local evaluation artifacts under `training/outputs/`. This adapter is not
the configured Ollama `llama3.2:3b` model and is not integrated into this
inference workflow.

The follow-up compared that base/adapter pair with two typed classifiers on
the exact same held-out rows. A hierarchical head over frozen SmolLM2 features
classified all five benign rows correctly and reached 100% detection and 75%
category accuracy; a word n-gram Naive Bayes model reached 90% detection and
70% category accuracy. Their output is direct class IDs, not generated
explanatory JSON, and the head is not a PEFT LoRA adapter. These encouraging
results are still only 20 examples with unverified labels; they do not
establish generalization. The candidate outputs are review-only, have
uncalibrated confidence values, and are not connected to the Ollama workflow
or any automated response. See the
[benign-detection follow-up report](../training/README.md#benign-detection-and-category-follow-up).
