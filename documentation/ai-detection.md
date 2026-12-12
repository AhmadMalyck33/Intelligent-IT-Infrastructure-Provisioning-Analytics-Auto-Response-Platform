# Local AI detection workflow

InfraSecure can analyze eligible collected journal logs with Ollama on the same
computer. It does not send log content to a remote model service, train or
execute remediation. The optional local classifier is an advisory PEFT LoRA
model, disabled by default; it cannot create or activate rules.

## Separate model architectures

| Component | Architecture and purpose | Serving status |
|---|---|---|
| Operational rule generation | Local Ollama `llama3.2:3b` proposes the candidate analysis. The backend validates the response and builds restricted SPL. The local Ollama tag is not an immutable revision, so the status API reports its revision as `null`. | Operational, subject to local Ollama availability and human review. |
| Optional application classifier | SmolLM2-135M-Instruct with a PEFT LoRA adapter; it generates a structured classification advisory. This is a causal-language-model adapter, **not** a frozen classification head. Its base revision is `12fd25f77366fa6b3b4b768ec3050bf629380bac`. | CPU-only, lazy-loaded, disabled by default, human-review-only. |
| Frozen SmolLM2 classification head | The pinned base model and tokenizer are frozen. The feature extractor applies the tokenizer chat template with an assistant generation prefix, then takes the final-layer hidden state at the last non-padding prompt token. Training-split mean/scale normalization feeds separate linear detection and conditional-category heads. Output is typed class scores, not generated explanatory text. | Offline research only; no backend inference service loads `classifier_head.safetensors`. |
| Naive Bayes baseline | Two-stage Multinomial Naive Bayes over lowercased word unigrams and adjacent bigrams, with the shared instruction prefix removed. Vocabulary is fit on training data only. | Offline research only. |

`GET /api/ai-rules/model-status` preserves the Ollama status fields and adds a
`models` inventory. Each entry reports `model_name`, `model_revision`,
`artifact_type`, `artifact_version`, and `status`. The inventory explicitly
labels the frozen head and Naive Bayes as `offline_not_served`; it does not
suggest that the LoRA adapter is that head. `null` revisions/versions mean the
runtime does not expose an immutable value for that field. For the offline
head, `artifact_version` is the format version emitted by future training runs;
it does not assert that older saved run directories contain the newer metadata.

## Configuration and endpoints

The defaults are `OLLAMA_BASE_URL=http://127.0.0.1:11434` and
`OLLAMA_MODEL=llama3.2:3b`. The AI service rejects non-loopback model URLs.
Install/start Ollama and make sure the selected model appears in its local
model inventory before using inference.

The fine-tuned SmolLM2 classifier is separately controlled by
`AI_CLASSIFIER_ENABLED` (default `false`) and
`AI_CLASSIFIER_ADAPTER_DIR`, which must point to a local trained `adapter`
directory. For example, set the path to
`<REPO_ROOT>\training\outputs\<run-folder>\adapter`. Enabling it requires the
CPU training dependencies from `training/requirements-cpu.txt` in the
backend's Python environment; follow the
[training setup instructions](../training/README.md#setup-on-windows) for the
CPU-only PyTorch wheel. The classifier loads lazily on the first eligible
analysis, uses local files only, and places both the base model and adapter on
CPU. Its base model is pinned to
`HuggingFaceTB/SmolLM2-135M-Instruct` revision
`12fd25f77366fa6b3b4b768ec3050bf629380bac`.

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

The dashboard offers the same workflow: open **Security Logs**, choose
**Analyze with local AI** on an eligible event, then open the saved candidate
under **AI Detection Rules** and choose **Validate read-only search in Splunk**.
The dashboard checks local model readiness and only enables analysis for
supported journal records linked to a completed run with verified evidence on
a private lab system. Direct API requests are subject to the same backend
provenance checks. This uses the configured Ollama base model; it does not
fine-tune or load the offline SmolLM2 research adapter.

The backend runs with Flask's debug reloader disabled. Restart `backend\run.py`
after changing backend source so the running API loads the updated code; the
model-status endpoint can report Ollama available even while an older backend
process is still serving requests.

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

The backend also checks authentication-failure claims against the source
journal unit and explicit failure text before saving or validating a rule.
Unsupported claims are shown as rejected analysis and are not sent to Splunk.
Legacy candidates are checked again when reanalyzed or validated; an
unsupported record is reported as rejected without rewriting its stored
history. For auditd `PROCTITLE` events, the model receives a decoded command
name and option flags with argument values redacted, while matching and
provenance checks continue to use the original journal message.

Controlled attack-run samples carry a stable `_splunk_event_id`. Their
acknowledged HEC records use `source="infrasecure:journald"` and include the
attack-run ID and original structured journal event. The generated search
scopes to that source, run, host, and event ID; validation also checks the
returned event ID, run ID, event origin, test-only flag, and exact journal
message. This avoids treating a different event with a common phrase as a
match. Older candidates created with the native-forwarder source mapping are
updated to the run-linked HEC query when the user explicitly revalidates them.
Samples without a stable InfraSecure event ID continue to use the allowlisted
native journal source mapping.

When enabled, the classifier's validated `detected`, category, severity, and
explanation are stored under `analysis_result.classifier`, together with its
model name, pinned revision, PEFT artifact type/version, status, and
`requires_human_review: true`. Invalid model output or unavailable local files
are recorded with a status/error code, not treated as a clean classification.
This result is advisory only: the classifier does not construct SPL, create
an `AIRule`, or change a rule's status. An `AIRule` is still created only by
the existing Ollama analysis after its independent phrase and query
validation, and remains a candidate for human review.
The adapter does not provide a calibrated probability, so no numeric
confidence score is synthesized.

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

Only collected journal events from registered private lab systems with a
completed, evidence-verified run, supported collection provenance, and an
allowlisted unit/source pair are accepted: `ssh.service` maps to
`systemd:journal:ssh`, while facility-22 audit events map to `auditd` and
`systemd:journal:auditd`. Test-only records and unsupported pairs are rejected.
The backend builds SPL using the proper HEC or native-forwarder source and
verified run/event identity; the language model can suggest only the event
phrase, which must pass the existing validation. MITRE techniques are not
assigned by the language model; one authentication failure does not justify
a brute-force mapping.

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
and local evaluation artifacts under `training/outputs/`. This adapter is not the configured Ollama `llama3.2:3b` model. Its optional
advisory integration does not replace Ollama or the backend's rule validation.

The follow-up compared that base/adapter pair with two typed classifiers on
the exact same held-out rows. A hierarchical head over frozen SmolLM2 features
classified all five benign rows correctly and reached 100% detection and 75%
category accuracy; a word n-gram Naive Bayes model reached 90% detection and
70% category accuracy. Their output is direct class IDs, not generated
explanatory JSON, and the head is not a PEFT LoRA adapter. These encouraging
results are still only 20 examples with unverified labels; they do not
establish generalization. The candidate outputs are review-only, have
uncalibrated confidence values, and must not trigger automated response. The
frozen-head and Naive Bayes outputs remain separate from the Ollama workflow.
See the
[benign-detection follow-up report](../training/README.md#benign-detection-and-category-follow-up).
The head artifact metadata records its exact base revision, tokenizer source,
hidden size, feature extraction/pooling method, categories, and weights file.
New training runs also record an artifact type and version. Existing output
directories and weights are not rewritten to retrofit that metadata.
