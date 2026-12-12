# Consolidated project-document compliance audit

Audit baseline: 2026-12-04, against Version 4.0 of the supplied
`Final_Consolidated_Project_Document.pdf`. Latest local code/test verification:
2026-12-10. A separate read-only dashboard/database snapshot was verified
2026-12-11.

This is an evidence-based status report, not a claim that the project is
finished. “Implemented” describes code; “verified” requires a test or observed
lab result. Simulated, manually approved, pending, stale, and test-only records
are called out separately.

## Executive status

**The current project does not yet fulfill every requirement in the document.**
The API, CMDB-style models, local Ollama inference, basic dashboard, limited
lab simulations, labeled evaluation, reversible firewall executor, and a
manually approved snapshot restore exist. User-run evidence now verifies
scenario execution, auditd collection, HEC acknowledgement, and per-run
restoration for three recent scenarios. It does not establish held-out
detection performance or complete all requirements.

The read-only dashboard/API snapshot on 2026-12-11 showed 8 systems, 40 attack
runs, 94 log samples, 9 candidate AI rules, 2 evaluations, 2 baseline
comparisons, 4 auto-response records, 23 recovery records, and 161 provisioning
log entries. The database
contained 26 completed, 12 failed, 1 pending, and 1 running attack run. Of the
40 evidence states, 9 were `verified`, 1 `missing`, 2
`execution_unverified`, and 28 `legacy_unverified`; record totals must not be
interpreted as successful executions.

Runs 40-42 completed with scenario-specific auditd evidence, HEC acknowledgements
of 7/7 events, verified restoration, and removed snapshots. They were not
included in a completed held-out Splunk evaluation. Run 39 completed the
T1059.004 action but had no journal marker, so no log sample was forwarded and
HEC was not attempted; its saved record contains no collector error explaining
the missing marker. Target06 provisioning records show an earlier `vagrant-up`
and test-account-password step succeeded before Ansible failed. After several
separate attempts, a later execution recorded successful Ansible
configuration, VM verification, recovery-baseline creation, and dashboard
registration (system 10 at `192.168.56.35`). The latest execution's records do
not include `vagrant-up` because the VM already existed. These are stored
execution records, not a current VirtualBox state check; five-machine
provisioning is unverified. Stale runs 2 and 4 remain pending/running without
timestamps. The two evaluation rows are a pending record and an in-sample
smoke test; the latter's apparent perfect metrics do not represent held-out
performance, and it has no measured detection delay.

All 94 stored log samples lacked a `parsed_data.label` or
`parsed_data.ground_truth_label`. The live reanalysis endpoint rejected the
unsupported SSH-authentication claim for sample 81, and validation returned
HTTP 422; its historical rule record was left unchanged and remains a
candidate. This fixes unsafe promotion of that claim, but does not demonstrate
reliable AI detection.

The latest non-integration test run passed 516 tests with 1 integration test
deselected and 81.78% application coverage. Nine frontend tests passed and
frontend JavaScript syntax checks passed. Pyflakes, Bandit (no medium/high
findings), pip-audit, YAML parsing, and both Vagrant configuration validations
passed. PowerShell parser checks passed, but Pester/PSScriptAnalyzer were not
verified because the installed Pester was 3.4.0 while CI requires 5.7.1 and
the current execution policy blocked loading the tests. The configured
database was read-only during this audit; its migration revision was at head
and `flask db check` found no pending operations. Integration tests, fresh
provisioning, training, and performance benchmarks were not run.

## Functional requirements

| Requirement | Status | Evidence and remaining gap |
|---|---|---|
| FR-1: One-command isolated lab provisioning, preflight, retries, detailed per-step database logs | **Partially implemented; one target eventually provisioned and registered** | Vagrant definitions support additional Ubuntu guests and Ansible targets multiple hosts. The lab uses the `192.168.56.0/24` host-only network for target traffic and retains Vagrant NAT for management; it is not air-gapped. Splunk HEC is configured at the host address `192.168.56.1`. The capacity-aware PowerShell provisioner performs preflight and records database-backed per-step logs. Read-only records show target06 was started and its test-account password set, then had Ansible/verification/baseline failures across separate attempts; a later execution succeeded at Ansible configuration, VM verification, recovery-baseline creation, and dashboard registration as system 10 at `192.168.56.35`. The dashboard currently records it as registered, but the VM was not checked live during this audit. Five-machine deployment and automatic resume/recovery from failed attempts remain unverified. The latest user-run Kali playbook targeted `192.168.56.30` and reported `ok=16 changed=2 unreachable=0 failed=0 skipped=1`; it deployed the updated forwarder independently of HEC credentials and restarted the existing service. A fresh audit probe appeared in Splunk as `systemd:journal:auditd`. |
| FR-2: Register every provisioned system and track identity, configuration, evaluation history | **Partially implemented** | The `systems` model/API and related attack/evaluation records exist. Provisioning does not automatically register a guest after successful setup; evaluation history is linked through runs rather than a verified provisioning workflow. |
| FR-3: Run predefined MITRE scenarios and capture telemetry through the API | **Partially implemented** | Ten fixed scenarios have unit-tested implementations, cleanup traps, target-generated UTC start/end timestamps, technique IDs, and stable test names; execution remains loopback-only and restricted to the lab allowlist. User-run records 40-42 verify T1136.001, T1082, and T1548.003 execution, scenario-specific auditd evidence, 7/7 HEC acknowledgements, and restoration. Run 39 (T1059.004) completed but its journal marker was missing and HEC was not attempted. T1053.003, T1070.002, T1087.001, T1016, T1057, and T1098.004 are not live-verified. These runs are not held-out rule detections. The independent audit-forwarding probe was also observed in Splunk as `systemd:journal:auditd` on `fyp-linux-target`. |
| FR-4: Local fine-tuned AI generates a rule, explanation, and remediation | **Partially implemented** | Local Ollama inference with `llama3.2:3b`, structured output validation, candidate SPL construction, explanation, and remediation exist. The earlier 180-example train/validation results and 20-example holdout are labelled **SYNTHETIC**: they used generic cybersecurity prose, not lab telemetry. The exact files used for those metrics were not recovered. The separate `HuggingFaceTB/SmolLM2-135M-Instruct` LoRA adapter achieved 65% detection accuracy and 20% category accuracy on a 20-row holdout, and misclassified or rejected all five benign rows. A frozen-base hierarchical classification head then achieved 100% detection and 75% category accuracy on those same rows; a word n-gram Naive Bayes baseline achieved 90% and 70%. These exploratory results use unverified labels and a tiny holdout; the new head is not a LoRA adapter, neither candidate is integrated into Ollama/backend, and neither is safe for automated response. |
| FR-5: Automatically evaluate every generated rule, measure rate/FPR/latency, score confidence, compare baselines | **Partially implemented** | The labeled-evaluation workflow submits validated SPL searches to Splunk REST over held-out, timestamped attack and benign `AttackRun` windows, groups the 70/30 split by run, keeps its source run in training, excludes that event from test queries, and stores executed queries, windows, and counts. It builds a minimum-timestamp search for each attack test window, stores the mean observed delay, and computes the weighted confidence score; missing detection timestamps produce null metrics with reasons. Two technique-specific baseline catalogs (Splunk-style and manual) now have entries for the ten implemented technique IDs. Both are evaluated against the same held-out windows as the AI rule and stored as `BaselineComparison` rows with rule text, window results, TP/FP/TN/FN, and delay; optional manual authoring time remains null when not provided. The always-negative comparison is now a labelled sanity check in evaluation details, not a paired comparison row. Mocked Splunk tests cover paired results and null delay/confidence. An **implemented-unverified** grouped-window CLI (`backend/scripts/evaluate_grouped_windows.py`) preflights a minimum of five attack and five benign run groups per technique, holds the selected AI rule's source run out of test, and writes CSV/Markdown outputs with per-technique and pooled metrics and run-group bootstrap intervals. Five focused tests passed with mocked Splunk responses, including no-query checks for dry-run and insufficient-run paths; the CLI has not been run against live Splunk and does not persist database comparisons. The catalogs have not been validated against live Splunk, no new live baseline measurements have been recorded, and the nullable-confidence migration is present at the configured database's current migration head. Generic CRUD endpoints cannot mark or edit completed evaluations; only this workflow can persist a completed result. Earlier live Splunk connectivity, read-only smoke searches, and audit-forwarding observations remain evidence of connectivity/forwarding only, not baseline or TP/FP/TN/FN performance. Evaluation is not automatic for every generated rule. |
| FR-6: Automatically block high-confidence detections and log the action | **Partially implemented; confidence gate unit-tested; live gated response unverified** | The fixed, reversible 60-second lab SSH executor and its network effect were verified in a separately approved test. The webhook now requires a completed evaluation linked by ID, checks that it belongs to the configured lab target, and gates using the stored `Evaluation.confidence_score` against configurable `AUTO_RESPONSE_CONFIDENCE_THRESHOLD` (default 0.8). Null and below-threshold scores are suppressed; eligible decisions are logged with score, threshold, technique, target, and reason. Mocked tests cover these gates, allowlist rejection, and disabled execution. The LLM's self-reported confidence is not used. `AUTO_RESPONSE_EXECUTION_ENABLED` remains false by default. No live confidence-gated webhook or alert-triggered automatic block has been verified; the Splunk webhook must supply the stored evaluation ID. |
| FR-7: Automatically snapshot each target before a simulation and restore after it | **Partially implemented; recent per-run restoration observed** | `AttackSimulationService._run_scenario` calls `AttackRunSnapshotService.begin_for_attack` before the scenario and `restore_after_attack` afterward. Unit tests cover identity/state validation, recovery locks, snapshots, guest checks, restoration, and retention. User-run records 40-42 report completed recovery, post-restore verification, and removed snapshots; this is live evidence for those runs, not proof of every failure path or target. Run 39 also reports completed post-restore verification but retained its snapshot because evidence/HEC prerequisites were not met. Fallback reprovisioning is not implemented. Per-run rollback occurs only within a loopback, allowlisted, user-initiated controlled simulation; it is not triggered by an AI prediction or Splunk alert. |
| Task-specific: collect labeled benign admin workload events | **Implemented in code; live collection unverified** | A configurable host-side CLI supports 3–50 Vagrant SSH sessions, normal read-only admin activity, temporary-file cleanup, and a guarded apt update limited to the configured private host mirror. Matching native SSH/audit journal events are stored with benign labels, event timestamps, workload/session IDs, and a linked `BENIGN` run. Focused tests and CLI `--help` have passed. Auditd-to-Splunk forwarding is now verified; the collector remains unrun. No benign samples or 200-event dataset were collected. |
| Task-specific: dataset manifest and reproducible splits | **Verified: manifest/hash/count/regeneration/loader tests; Implemented-unverified: model-report enforcement; Missing: original source provenance** | `training/dataset_manifest.json` lists the supplied synthetic source file and train/validation/test files with source class, row counts, SHA-256, creation script, and commit fields. The 600 split rows reproduce from the packaged source and script; they are three template variants of 200 synthetic records, not 600 independent events. The package-provided commit and file hashes match the package metadata. The source-record creator and commit are explicitly unavailable and remain missing; the new 600-row package is not the exact dataset used for historical metrics. The training loader maps the package's negative `benign` category to the model's `None` label in memory without modifying source files; model reports record this mapping. Tests verify that all three package splits load with this normalization, preserve their hashes, reproduce deterministically, and reject unmanifested metric references. Training/evaluation reports carry manifest references and are coded to fail validation when a referenced file or metadata is absent; model-training workflows were not run. |
| Task-specific: repeated one-technique pipeline runner | **Implemented-unverified** | `backend/scripts/run_technique_pipeline.py` provides a read-only preflight and requires `--execute` to submit simulations. It checks the loopback API and allowlisted active lab system, waits for recovery clearance, serially performs simulation, collection, rule generation/validation, labeled evaluation, persistence checks, and dashboard-summary count checks, then stops at the first failure. It writes JSON and Markdown run reports without overwriting an existing output directory and preserves both the VM-reported failure reason and pipeline-stage failure reason. Six mocked runner tests verify two successful iterations, recovery polling, fail-fast behavior, preflight-only behavior, target/URL rejection, report preservation, and serialized report content. No live API call, simulation, VM operation, or pipeline run was performed; live results and measurements remain unverified. |

## Non-functional, research, and dashboard requirements

| Requirement | Status | Evidence and remaining gap |
|---|---|---|
| NFR-1: Full setup under 30 minutes | **Implemented-unverified** | `backend/scripts/measure_provisioning_steps.py` exports elapsed time for logged provisioning steps from an existing execution ID. It reports a total and compares it with the 30-minute target only when preflight and all expected target steps through dashboard registration have successful start/terminal records. The script and real measurement have not been run; no pass/fail result exists. This does not establish a clean-machine benchmark. Five simultaneous VMs are not validated and exceed the document's stated in-scope 2–3 system lab. |
| NFR-2: Dashboard state under 3 seconds | **Implemented-unverified; browser target unmeasured** | `backend/scripts/measure_dashboard_api_latency.py` is configured for 20 repetitions, median and nearest-rank p95, and a 3-second p95 comparison. It measures the dashboard HTML HTTP response and the concurrent read-only initial-data API requests over loopback, excluding the Splunk-connectivity endpoint. It does not measure browser rendering, JavaScript/CSS loading, or rendered dashboard state, and it has not been run. No measured pass/fail result exists. |
| NFR-3: Simulations restricted to isolated/host-only network | **Partially implemented** | Simulation APIs are loopback-only and target fixed private lab addresses on the host-only network. Vagrant NAT is retained for VM management, so the lab is not air-gapped. |
| NFR-4: Core AI runs locally without a paid third-party API | **Partially implemented** | Ollama inference is configured for loopback. An optional CPU SmolLM2 LoRA advisory path is disabled by default; the frozen classification head and Naive Bayes remain separate offline experiments. Broader model validation remains incomplete. |
| Confidence-scoring algorithm | **Implemented in the labeled workflow; unit-tested; live values unverified** | The workflow computes `0.5 * recall + 0.3 * (1 - false_positive_rate) + 0.2 * speed_score`, where `speed_score = max(0, 1 - mean_time_to_detect_seconds / 60)`. When no attack-window detection timestamp is available, time-to-detect and confidence are stored as null with an explanation rather than an invented value. |
| Base-vs-fine-tuned research result | **Partially implemented** | The base SmolLM2 model, current LoRA adapter, frozen-base hierarchical classifier head, and two-stage Naive Bayes baseline were compared on the same hashed 20-row holdout. Detection/category accuracy was 0%/0% for the base model (0 valid outputs), 65%/20% for the LoRA adapter, 100%/75% for the typed classifier head, and 90%/70% for Naive Bayes. Both typed classifiers got all five benign rows right; the head still miscategorized five attacks. Labels are unverified and the holdout is too small for generalization claims; outputs remain review-only and are not evidence about the configured Ollama model. |
| Task-specific: same-family Llama 3.2 real-window Colab CV | **Implemented-unverified; real data missing** | `training/InfraSecure_Llama32_RealWindows_Colab.ipynb` prepares per-fold QLoRA training for gated Hugging Face `meta-llama/Llama-3.2-3B-Instruct`, the same family/size and instruct variant as the app's default `llama3.2:3b`. The notebook requires run-provenance JSONL, uses attack-run groups, checks leakage/sensitive indicators, reports most-frequent and TF-IDF/logistic baselines, and saves new fold adapters without touching existing adapters. `training/compare_llama32_grouped_folds.py` verifies source hash and identical test-run assignments before comparing base and per-fold adapters; invalid-output rate is separate. The exporter now includes technique/category fields sourced from run provenance. No real export is available (latest recorded audit: 16 attack windows, zero benign workload windows); notebook, training, and comparison were not run. Ollama conversion/loading is explicitly not implemented, and equivalence of HF weights/template to the installed Ollama build is unverified. |
| Four documented dashboard wireframes | **Partially implemented; evidence views added and helper-tested** | The dashboard has seven navigation sections and a selectable rule-detail panel. The live overview loaded its counts and recent run evidence from the backend on 2026-12-11. Technique rows use recorded run/evaluation evidence. A technique-by-tactic heat map derives green detected, red missed, yellow partial/false-positive, and grey untested cells from completed non-test lab holdout windows, with attack/benign run counts. A per-technique table compares each stored Splunk-style/manual baseline with its linked AI evaluation and displays “Not measured” for unavailable metrics. Node tests cover the pure evidence transforms and missing metrics; live rendering of the heat map and comparison views remains unverified. Other wireframe requirements remain incomplete. |
| `/api/results/summary` | **Implemented, full backend suite passed** | The aggregate endpoint reports database counts by module and execution status, including provisioning-log totals, without interpreting pending/completed records as verified outcomes. The browser consumes this endpoint for overview totals and still loads detailed resource endpoints for evidence and metrics. |
| Testing strategy | **Partially implemented** | The latest non-integration platform test run passed 516 tests with one integration test deselected; application coverage was 81.78%. Nine frontend tests passed, with JavaScript syntax checks, Pyflakes, Bandit (no medium/high findings), pip-audit, YAML parsing, and Vagrant configuration validation also passing. Eight focused measurement-script tests passed using mocked provisioning records and HTTP responses; the measurement scripts, Colab notebook, and Llama training/comparison were not run. The automated test suite made no live API requests, started no VMs, performed no provisioning, and produced no timing measurements. Snapshot creation, restoration, retention, and failure paths have mocked unit tests; separate user-run records 40-42 now provide live evidence of successful per-run restoration for three scenarios. A separate CPU LoRA train-and-reload evaluation is verified on a 20-row synthetic holdout, but it is not a platform end-to-end evaluation. Two live, read-only rule-search smoke checks were executed. No 20+ independent SPL validation queries, five repeatable full end-to-end platform runs, clean-machine provisioning benchmark, or fallback-reprovisioning test has been verified. Pester/PSScriptAnalyzer checks remain unverified in this environment. |
| Target platform and telemetry stack | **Partially implemented** | The lab is Linux-first, with Ubuntu targets, Kali as the configured Ansible controller, and Splunk HEC configured on the host at `192.168.56.1`. Target traffic uses the host-only `192.168.56.0/24` network; Vagrant NAT is retained for management, so the lab is not air-gapped. On `.30`, auditd is active, expected rules are loaded, the corrected syslog plugin emits facility-22 events, and the updated `infrasecure-telemetry.service` forwards audit events to Splunk. Windows guests and Sysmon telemetry are not implemented. |

## Earlier observed lab and database facts (2026-12-04 to 2026-12-10)

The operational checks below document earlier read-only observations. The
2026-12-11 live dashboard/database snapshot is summarized in Executive status
above; do not treat these older counts, VM power states, or migration revisions
as current.

- `infrastructure\multi-machine\Vagrantfile` defines one or more additional
  Ubuntu guests with 1 GB RAM and 1 vCPU each. Its README recommends starting
  one additional guest at a time. No guest creation was performed for this
  audit.
- Four-target Vagrant configuration validation passed without creating guests.
The Kali inventory was verified to target only `192.168.56.30`. An earlier
run using an old playbook copy returned `ok=5 changed=0` and omitted auditd;
subsequent playbook runs corrected the audit plugin path, empty `args =`
parser error, and syslog facility. The final user-run playbook reported
`ok=16 changed=2 unreachable=0 failed=0 skipped=1`, deployed the
credential-independent journal forwarder, and restarted the existing
telemetry service. Read-only checks confirmed facility 176 at plugin
startup and facility 22 on a fresh journal event. A read-only check over
  Vagrant SSH independently confirmed hostname `fyp-linux-target`, target IP
  `192.168.56.30`, NAT management IP `10.0.2.15`, active/enabled auditd, and
  the expected loaded execve, cron, SSH-key, and `/var/log` rules. The playbook
  skipped independent HEC setup because credentials were not supplied. A
  transient, read-only VirtualBox share exposes only `infrastructure\ansible`
  to Kali; `.vagrant` state/private keys were not shared.
- Vagrant reports `default` running and `target02` powered off. The host had
  about 3.23 GB free RAM at the time checked.
- The database has stale/incomplete records: attack run 4 is `running` with no
  timestamps; attack run 2 and some response/evaluation records are pending.
  Their presence is not proof of execution.
- The database is at Alembic revision `7e2a41c9b653`; the new
  `provisioning_logs` table currently has zero execution records. A read-only
  API smoke test confirmed the results summary and provisioning-log list both
  return HTTP 200.
- Additive migration `f4a12d9b7c63` added the nullable
  `attack_runs.test_name` column to the configured project database after
  explicit approval. Alembic now reports this revision as current. The
  migration adds a column and does not delete or overwrite existing records.
- The benign workload collector and its persistence tests are present, but no
  workload was run against the VM and no benign sample records or 200-event
  collection were created. Auditd-to-Splunk forwarding is verified below.
- The new rule evaluator has tested REST-job creation, polling, result
  parsing, query windows, run-grouped splitting, and count persistence with
  mocked Splunk responses. The configured Splunk REST service returned
  `connected=true`. Two read-only searches ran the saved rule 2 against
  non-source `AttackRun` windows 5 and 10: each window had five matching
  index/source/host SSH events and zero rule hits. These are smoke results,
  not TP/TN measurements; no evaluation record was written.
- The configured database is at revision `f4a12d9b7c63` following the
  authorized additive migration. Only one eligible SSH attack sample is
  recorded, and it is rule 2's source event in run 6. Runs 5 and 10 have
  scope-event samples, not labeled SSH samples. There are not enough
  independent attack and benign SSH runs for the required run-grouped
  holdout; no formal evaluation was persisted.
- A unique benign execve probe was found by `ausearch` in the target's
  `/var/log/audit/audit.log`. The target's auditd startup log reported
  `Option builtin_syslog line 3 is obsolete - using /sbin/audisp-af_unix`.
  The earlier plugin config had an invalid empty `args =` line, skipped the
  plugin, and found no plugins. After that was removed, the plugin started.
  A fresh read-only check confirmed its process and journal initialization
  with one active plugin; the configured dispatcher is `/sbin/audisp-syslog`.
  The first post-fix marker
  `INFRASECURE_AUDIT_PROBE_20261204T115710Z` had `SYSLOG_FACILITY=1`;
  moving `args = LOG_LOCAL6 LOG_INFO` into the plugin config corrected the
  facility. The marker `INFRASECURE_AUDIT_PROBE_20261204T122621Z` then reached
  journald with `SYSLOG_FACILITY=22`, but its initial Splunk searches returned
  zero because the installed target forwarder still contained only SSH
  source logic. After the final playbook run deployed the updated forwarder,
  Splunk returned two records for
  `INFRASECURE_AUDIT_PROBE_20261204T123955Z`, source
  `systemd:journal:auditd`, host `fyp-linux-target`, sourcetype `_json`.
  This verifies audit forwarding end to end; it is not evidence of scenario
  detection or evaluation performance. The telemetry service was active and
  recent logs showed no HEC errors. No scenarios, workload collection, new
  run/sample/evaluation records, restore, or rebuild were performed during
  this verification. No project database records were changed. Automatic
  response remains disabled.
- Recovery record 2 is the real, explicitly approved restore of the fixed
  `target02` baseline snapshot. The restored guest's hostname, private IP,
  Vagrant SSH access, marker removal, and powered-off cleanup were verified.
  Recovery record 1 is only a test fixture.
- One manually approved response test verified the temporary SSH block from
  `.31` to `.30`, observed dropped packets, verified expiry/connectivity
  recovery, and left automatic response disabled.
- A Splunk HEC acknowledgement represents acceptance, not detection. The
  independently forwarded native SSH event and scheduled Splunk rule have
  separate evidence; neither proves generalized detection performance.

## Grouped cross-validation data audit (verified 2026-12-08)

The configured PostgreSQL database was queried read-only. It contains 28
`attack_runs`: 16 completed, 10 failed, 1 pending, and 1 running. The 16
completed rows have both run timestamps. Fifteen use a mapped ATT&CK technique;
the remaining completed SSH authentication simulation is `UNMAPPED` and is
not counted as a technique. Completed runs span `.30`, `.32`, and `.34` and
represent controlled lab simulations, not evidence of system compromise.

| Technique | Completed timestamped runs |
|---|---:|
| T1059.004 | 4 |
| T1548.003 | 4 |
| T1082 | 2 |
| T1098.004 | 2 |
| T1057 | 1 |
| T1070.002 | 1 |
| T1087.001 | 1 |

T1053.003, T1016, and T1136.001 have no completed timestamped runs; T1136.001
has two failed attempts. The database has 17 `log_samples`: 15 controlled
simulation events, one authentication-failure event, and one test-only
`Process Creation` fixture. Each completed run has one stored log sample.
There are no stored benign-labeled log samples and no observed benign activity
types. The current grouped-window counts are 16 attack-provenance windows
(including the `UNMAPPED` run) and 0 benign workload windows.

Stored event records have no ground-truth `parsed_data.label`. The benign
collector assigns `benign` only after validating native journal evidence, but
has not produced records. The labeled rule-evaluation endpoint takes explicit
labels and reasons, then checks event timestamps against run windows; it does
not infer all dataset labels from timestamps. One Ollama prediction is attached
to a stored sample, but it is a prediction, not ground truth. Nine repository
`test_predictions.jsonl` files contain 20 report rows each; they are overlapping
prediction artifacts, not raw telemetry. The training scripts' default source
JSONL paths are outside the repository.

The stale pending run 2 and running run 4 remain unchanged. The proposed
`backend/scripts/abandon_stale_attack_runs.py` is dry-run by default and
requires one or more repeated `--run-id` arguments. Before proposing any
change, it verifies each selected run is pending or running, has no start or
completion timestamp, and has either no log samples or only test-only samples.
With `--apply`, it appends a reason to `description` and marks only those
validated rows abandoned; it deletes nothing. It has not been run; approval is
required before applying it.

Failure evidence is incomplete because simulation exceptions are not persisted
on `AttackRun`:

- Runs 7, 8, 9, and 20 have no linked recovery details or stored failure
  message. Their persisted status alone does not identify a cause.
- Run 17's recovery completed, but its run row contains no exception message.
  The controlled-simulation documentation records a T1136.001 account name
  exceeding Linux's 32-character limit (42 characters); the current code
  limits the generated account name to 32 characters. The database does not
  store a direct run-to-error-message link.
- Run 19's recovery details identify a live snapshot timeout and manual
  recovery; the simulation did not execute.
- Runs 22 and 23 have `AttackSnapshotError` recovery details and
  `simulation_executed=false`; both failed before their scenario command.
  Their specific underlying exception messages were not persisted.
- Runs 27 and 28 were attempted while recovery record 11 for run 26 was still
  `running` (10:38:35–10:44:17 +05:00). The snapshot service rejects a second
  operation while a recovery is active; neither run created a recovery record
  or collected a log event.

The read-only exporter is
`backend/scripts/export_grouped_cv_events.py`. It queries completed attack and
benign workload windows, reads `journalctl --output=json` over Vagrant SSH,
adds a five-second grace period on each side, labels only from run provenance,
and refuses to start a VM or overwrite an export. Export was not run: the
legacy `.30` VM is powered off, target03 (`.32`) is not created in Vagrant,
and target05 (`.34`) is saved. No grouped JSONL was created.

At source-code level both collection paths use the systemd journal and JSON
journal records. The exporter uses one collector and format for both classes.
Empirical attack/benign field parity, marker-leak counts, and benign activity
types remain unverified because there are no benign windows and the relevant
VMs are not running. The exporter reports these as unverified rather than
claiming a match. Its leak checks retain marker text and report it; they do not
remove it.

| Readiness measure | Verified value | Minimum requested | Status |
|---|---:|---:|---|
| Mapped techniques with completed runs | 7 | 8 | Missing |
| Runs per mapped technique | 1–4 | 10 | Missing |
| Benign events | 0 | 200 | Missing |
| Distinct benign activity types | 0 | 5 | Missing |
| Attack / benign windows | 16 / 0 | Both classes | Missing benign windows |

The exporter has not been run, and no model was trained or evaluated for this
audit.

## Collection reliability implementation (code-only, verified 2026-12-08)

Added `backend/scripts/collect_attack_plan.py`. It requires `--system-id` and
accepts an explicit sequential `--plan SCENARIO=COUNT` list. Requests are
restricted to the loopback API, the selected system's API routes, and the
current allowlisted scenario names; the script verifies that the selected
system is active, registered as a lab system, and addressed inside
`192.168.56.0/24`.
Before each attempt it polls the existing recovery API until no recovery has
`running` status or the configured timeout expires. It verifies run status,
timezone-aware ordered timestamps, at least one stored log, and terminal
recovery status. It writes one flushed CSV row per attempt with a UTC log
timestamp, run timestamps where available, recovery status, and a normalized
failure category. Only an explicitly identified recovery lock gets one retry;
all other failures stop the plan. The first lock row reports
`retry_happened=false`; a second attempt row reports `true`.

The script has tests for loopback and API-route restrictions, system and lab
checks, ordered plans, recovery polling and timeout, lock-only retry, stopping
after other failures, postcondition verification, and CSV output. It was not
run against the live API; no collection request or simulation was made.
The repository test suite passed: 326 tests.

Added nullable `attack_runs.failure_reason` with migration
`c8d11a4e7b20_add_attack_failure_reason`. The simulation lifecycle now assigns
safe categories for recovery locks, snapshot/scenario/recovery timeouts,
evidence failures, SSH failures, and scenario/recovery errors, exposes the
category in the attack-run API representation, and preserves both the
scenario and recovery categories when both fail. The migration has not been
applied to the configured database. The migration test uses mocked Alembic
operations; it does not upgrade or downgrade a live database.

The exporter now accepts `--pilot` without an `--output` argument. It uses
the existing completed attack and benign-workload run windows, performs the
same read-only journald collection and leak/source checks, prints marker
counts per label, observed field parity and event counts per window, and
returns without calling the JSONL writer. A mocked test verifies both labels
and that no file writer is invoked. Pilot mode was not run against Vagrant or
the database.

For a future, explicitly approved collection, an example invocation is:

```powershell
$SYSTEM_ID = [int](Read-Host 'Registered lab system ID')
& .\backend\.venv\Scripts\python.exe .\backend\scripts\collect_attack_plan.py `
  --system-id $SYSTEM_ID `
  --plan safe_shell_telemetry=2 `
  --csv-log .\collection-outcomes.csv
```

For a future read-only pilot, use:

```powershell
& .\backend\.venv\Scripts\python.exe .\backend\scripts\export_grouped_cv_events.py --pilot
```

T1136.001 production code already limits the generated account identifier to
22 characters, making the `infra_sim_` account name at most 32 characters.
That implementation was present before this task and was not changed here.
The updated test constructs the historical 32-character ID, demonstrates the
42-character legacy account name and its `useradd: invalid user name`
condition, then verifies the existing 32-character bound. The smallest
proposed change (already present in the current implementation; not newly
applied in this task) is:

```diff
- account_id={shlex.quote(run_id)}
+ account_id={shlex.quote(run_id[:22])}
```

No VM was started, no simulation was run, no model was trained, no database
migration was applied, and no existing database row was edited or deleted
during this implementation.

## Work order to reach defensible compliance

1. Complete provisioning orchestration around the existing preflight and
   database execution-log path, with explicit per-VM selection and resource
   checks.
2. Resolve stale run records through an auditable, non-destructive workflow;
   collect benign workload data only on an approved disposable VM.
3. Perform a valid held-out live Splunk evaluation using labeled, independent
   attack and benign run groups; do not treat the in-sample smoke result or HEC
   acknowledgement as detection evidence.
4. Improve and independently validate the local fine-tuning dataset and
   base-vs-adapter evaluation. The existing CPU-trained SmolLM2 adapter has
   poor benign-event results and must not be used for automated response.
5. Keep automated response disabled until a held-out evaluation and a live,
   confidence-gated webhook path are independently verified.
6. Exercise per-run restoration and its failure paths on an explicitly
   approved disposable VM, then design and test fallback reprovisioning.
7. Measure dashboard rendering/API latency and provisioning duration, then
   complete repeatable end-to-end tests with evidence-preserving reports.

The PDF contains potentially conflicting expectations: its in-scope section
limits the lab to 2–3 systems, while earlier project instructions requested
five VMs; it also requests unattended rollback while the project safety rules
require explicit restore approval. This audit follows the safer 2–3-system,
approval-gated interpretation unless those constraints are formally revised.
