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

Separately, a CPU LoRA adapter was trained for `HuggingFaceTB/SmolLM2-135M-Instruct`
using 160 sanitized training rows, 20 validation rows, and a 20-row holdout.
The best validation loss was 1.579. On the holdout, the adapter produced valid
JSON for 20/20 examples, with 75% detection accuracy, 30% category accuracy,
and 40% severity accuracy; it incorrectly flagged all five benign examples.
These small-sample results are exploratory and not suitable for automated
response. The adapter is not the configured Ollama `llama3.2:3b` model and is
not integrated into this inference workflow.
