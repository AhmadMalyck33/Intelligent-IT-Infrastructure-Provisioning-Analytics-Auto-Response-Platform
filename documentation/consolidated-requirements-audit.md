# Consolidated project-document compliance audit

Audit baseline: 2026-12-04, against Version 4.0 of the supplied
`Final_Consolidated_Project_Document.pdf`.

This is an evidence-based status report, not a claim that the project is
finished. “Implemented” describes code; “verified” requires a test or observed
lab result. Simulated, manually approved, pending, stale, and test-only records
are called out separately.

## Executive status

**The current project does not yet fulfill every requirement in the document.**
The API, CMDB-style models, local Ollama inference, basic dashboard, limited
lab simulations, labeled evaluation, reversible firewall executor, and a
manually approved snapshot restore exist. Per-run snapshot/restore automation
is implemented and unit-tested in the controlled-simulation path, but its
live-VM behavior is unverified. Other automatic workflows and research
evidence described in the PDF are missing or unverified.

The local development database currently contains 3 registered systems, 8
attack-run records, 4 log samples, 2 candidate AI rules, 2 evaluations, 2
baseline comparisons, 4 response records, and 2 recovery records. These counts
are not counts of successful real executions. In particular, records include
pending/running API fixtures, one two-sample in-sample smoke evaluation, and
test-only response/recovery evidence. Attack run 4 is still marked `running`
without start/completion timestamps; evaluation 1 and response records 1 and
2 are pending. Treat those records as unresolved/unverified until investigated.

The latest full test run passed 246 tests, including the Splunk-backed
evaluation workflow with mocked REST responses, benign workload collector,
scenario cleanup/timestamp, auditd-forwarder, API, and documentation checks.
A separate temporary PostgreSQL database
successfully ran the complete migration chain, `db check`, a downgrade to
`base`, and a second upgrade/check cycle; that temporary database was removed.
Test results do not verify the unimplemented features or every
document-level performance target.

## Functional requirements

| Requirement | Status | Evidence and remaining gap |
|---|---|---|
| FR-1: One-command isolated lab provisioning, preflight, retries, detailed per-step database logs | **Partially implemented** | Vagrant definitions support additional Ubuntu guests and Ansible targets multiple hosts. The lab uses the `192.168.56.0/24` host-only network for target traffic and retains Vagrant NAT for management; it is not air-gapped. Splunk HEC is configured at the host address `192.168.56.1`. A local-only, database-backed per-step log model/API and additive migration are implemented, but no orchestrator uses them yet. The latest user-run Kali playbook targeted `192.168.56.30` and reported `ok=16 changed=2 unreachable=0 failed=0 skipped=1`; it deployed the updated forwarder independently of HEC credentials and restarted the existing service. A fresh audit probe appeared in Splunk as `systemd:journal:auditd`. Comprehensive host preflight, retries, and a single end-to-end provisioning flow are still missing. |
| FR-2: Register every provisioned system and track identity, configuration, evaluation history | **Partially implemented** | The `systems` model/API and related attack/evaluation records exist. Provisioning does not automatically register a guest after successful setup; evaluation history is linked through runs rather than a verified provisioning workflow. |
| FR-3: Run predefined MITRE scenarios and capture telemetry through the API | **Partially implemented** | Ten fixed scenarios now have unit-tested implementations, cleanup traps, target-generated UTC start/end timestamps, technique IDs, and stable test names; execution remains loopback-only and restricted to Ubuntu `.30`. No scenario in this code revision has been run on the VM. T1059.004 and SSH journal forwarding have historical lab evidence from the earlier implementation; the other nine techniques—T1053.003, T1070.002, T1136.001, T1087.001, T1082, T1016, T1057, T1098.004, and T1548.003—are not live-verified. After deploying the updated forwarder, `INFRASECURE_AUDIT_PROBE_20261204T123955Z` was found in Splunk with source `systemd:journal:auditd`, host `fyp-linux-target`, and sourcetype `_json` (two matching audit records). Scenario execution and the formal evaluation remain unverified. |
| FR-4: Local fine-tuned AI generates a rule, explanation, and remediation | **Partially implemented** | Local Ollama inference with `llama3.2:3b`, structured output validation, candidate SPL construction, explanation, and remediation exist. The separate `HuggingFaceTB/SmolLM2-135M-Instruct` LoRA adapter achieved 65% detection accuracy and 20% category accuracy on a 20-row holdout, and misclassified or rejected all five benign rows. A frozen-base hierarchical classification head then achieved 100% detection and 75% category accuracy on those same rows; a word n-gram Naive Bayes baseline achieved 90% and 70%. These exploratory results use unverified labels and a tiny holdout; the new head is not a LoRA adapter, neither candidate is integrated into Ollama/backend, and neither is safe for automated response. |
| FR-5: Automatically evaluate every generated rule, measure rate/FPR/latency, score confidence, compare baselines | **Partially implemented** | The labeled-evaluation workflow submits validated SPL searches to Splunk REST over held-out, timestamped attack and benign `AttackRun` windows, groups the 70/30 split by run, keeps its source run in training, excludes that event from test queries, and stores executed queries, windows, and counts. It now builds a `stats min(_time)` query for each attack test window, stores the mean observed delay, and computes the weighted confidence score; missing detection timestamps produce null metrics with reasons in `evaluation_details`. These paths have mocked Splunk tests, but no live metric values have been recorded. Generic CRUD endpoints cannot mark or edit completed evaluations; only this workflow can persist a completed result. Splunk REST connectivity is currently verified, and read-only rule-search smoke checks on non-source runs 5 and 10 each returned 5 SSH events and 0 rule hits. A post-deployment search found two records for the fresh audit probe under `systemd:journal:auditd`, on `fyp-linux-target` with sourcetype `_json`. This verifies forwarding, not TP/FP/TN/FN performance. The additive `attack_runs.test_name` migration is applied, but the database still lacks enough eligible, labeled attack/benign SSH runs. No new sample or evaluation record was written. A prior two-sample in-sample evaluation remains historical and is not evidence for the new workflow. Evaluation is not automatic for every generated rule, and the only baseline is always-negative. |
| FR-6: Automatically block high-confidence detections and log the action | **Partially implemented** | A fixed, reversible 60-second lab SSH block can be executed and its network effect was verified in a separately approved test. The Splunk webhook path was verified in dry-run; `AUTO_RESPONSE_EXECUTION_ENABLED` is false. No measured confidence-score threshold gates the response, and no alert-triggered automatic block has been verified. |
| FR-7: Automatically snapshot each target before a simulation and restore after it | **Partially implemented; unit-tested; per-run live verification pending** | `AttackSimulationService._run_scenario` calls `AttackRunSnapshotService.begin_for_attack` before the scenario and `restore_after_attack` afterward. The service records the original VM state, validates VM identity/state and recovery locks, takes a per-run snapshot, verifies the guest, restores the snapshot, checks the marker and original power state, and retains or deletes the snapshot according to HEC acknowledgement and cleanup outcome. `tests/test_attack_run_snapshot_service.py` covers these paths using mocked VM commands. This is code/test evidence, not proof of live per-run execution. The repo documents a separate explicitly approved `target02` restore with guest checks; that does not verify the per-run path. Fallback reprovisioning is not implemented. The per-run rollback occurs only within a loopback, allowlisted, user-initiated controlled simulation; it is not triggered by an AI prediction or Splunk alert. |
| Task-specific: collect labeled benign admin workload events | **Implemented in code; live collection unverified** | A configurable host-side CLI supports 3–50 Vagrant SSH sessions, normal read-only admin activity, temporary-file cleanup, and a guarded apt update limited to the configured private host mirror. Matching native SSH/audit journal events are stored with benign labels, event timestamps, workload/session IDs, and a linked `BENIGN` run. Focused tests and CLI `--help` have passed. Auditd-to-Splunk forwarding is now verified; the collector remains unrun. No benign samples or 200-event dataset were collected. |

## Non-functional, research, and dashboard requirements

| Requirement | Status | Evidence and remaining gap |
|---|---|---|
| NFR-1: Full setup under 30 minutes | **Unverified** | No clean-machine elapsed-time benchmark was run. The PC reports about 15.85 GB total and 3.23 GB free RAM at audit time; the existing `default` VM is running and `target02` is powered off. Five simultaneous VMs are not validated and exceed the document's stated in-scope 2–3 system lab. |
| NFR-2: Dashboard state under 3 seconds | **Unverified** | The dashboard loads individual API resources; no repeatable page-load or API latency measurement is recorded. |
| NFR-3: Simulations restricted to isolated/host-only network | **Partially implemented** | Simulation APIs are loopback-only and target fixed private lab addresses on the host-only network. Vagrant NAT is retained for VM management, so the lab is not air-gapped. |
| NFR-4: Core AI runs locally without a paid third-party API | **Partially implemented** | Ollama inference is configured for loopback and was previously verified locally. A separate SmolLM2 CPU LoRA run is complete, but its adapter is not integrated into the application; broader model validation remains incomplete. |
| Confidence-scoring algorithm | **Implemented in the labeled workflow; unit-tested; live values unverified** | The workflow computes `0.5 * recall + 0.3 * (1 - false_positive_rate) + 0.2 * speed_score`, where `speed_score = max(0, 1 - mean_time_to_detect_seconds / 60)`. When no attack-window detection timestamp is available, time-to-detect and confidence are stored as null with an explanation rather than an invented value. |
| Base-vs-fine-tuned research result | **Partially implemented** | The base SmolLM2 model, current LoRA adapter, frozen-base hierarchical classifier head, and two-stage Naive Bayes baseline were compared on the same hashed 20-row holdout. Detection/category accuracy was 0%/0% for the base model (0 valid outputs), 65%/20% for the LoRA adapter, 100%/75% for the typed classifier head, and 90%/70% for Naive Bayes. Both typed classifiers got all five benign rows right; the head still miscategorized five attacks. Labels are unverified and the holdout is too small for generalization claims; outputs remain review-only and are not evidence about the configured Ollama model. |
| Four documented dashboard wireframes | **Partially implemented** | The dashboard has seven navigation sections and a selectable rule-detail panel. Technique coverage currently summarizes recorded technique IDs rather than providing the documented tactic-by-technique detected/missed/partial heat map. The comparison view does not yet compare AI, Splunk-default, and manual rules per technique. |
| `/api/results/summary` | **Implemented, full backend suite passed** | The aggregate endpoint reports database counts by module and execution status, including provisioning-log totals, without interpreting pending/completed records as verified outcomes. A read-only request against the migrated database returned HTTP 200. The dashboard still loads its detailed resource endpoints; this summary is not yet consumed by the browser. |
| Testing strategy | **Partially implemented** | The latest full platform test run passed 246 tests, including mocked Splunk REST evaluation calls, scenario cleanup/timestamp, auditd-forwarder configuration, API, and documentation consistency checks. Snapshot creation, restoration, retention, and failure paths have mocked unit tests. A separate CPU LoRA train-and-reload evaluation is verified on a 20-row holdout, but it is not a platform end-to-end evaluation. Two live, read-only rule-search smoke checks were executed. No 20+ independent SPL validation queries, five repeatable full end-to-end platform runs, clean-machine provisioning benchmark, live per-run snapshot/restore verification, or fallback-reprovisioning test has been verified. |
| Target platform and telemetry stack | **Partially implemented** | The lab is Linux-first, with Ubuntu targets, Kali as the configured Ansible controller, and Splunk HEC configured on the host at `192.168.56.1`. Target traffic uses the host-only `192.168.56.0/24` network; Vagrant NAT is retained for management, so the lab is not air-gapped. On `.30`, auditd is active, expected rules are loaded, the corrected syslog plugin emits facility-22 events, and the updated `infrasecure-telemetry.service` forwards audit events to Splunk. Windows guests and Sysmon telemetry are not implemented. |

## Current observed lab and database facts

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

1. Audit forwarding is verified. Complete the provisioning
   preflight/retry/orchestration that uses the database execution-log path;
   retain explicit per-VM selection and resource checks.
2. Resolve stale/pending database records without deleting evidence, then
   run scenarios and workload collection only on an explicitly designated
   disposable VM; preserve every existing record.
3. Implement a measured evaluation contract, latency collection, confidence
   formula, and comparable baselines before connecting a score to response.
4. Improve and independently validate the local fine-tuning dataset and
   base-vs-adapter evaluation. The existing CPU-trained SmolLM2 adapter has
   poor benign-event results and must not be used for automated response.
5. Add confidence-gated response in dry-run first; keep execution disabled
   until lab allowlists, expiry, and firewall verification pass.
6. Live-verify the implemented per-run snapshot/restore workflow on an
   explicitly approved disposable VM, then design and test fallback
   reprovisioning. Do not run it against an existing VM without approval and
   a verified recovery plan.
7. Complete the heat map, comparison/rule details, summary API, and measurable
   dashboard performance, then run repeatable end-to-end tests.

The PDF contains potentially conflicting expectations: its in-scope section
limits the lab to 2–3 systems, while earlier project instructions requested
five VMs; it also requests unattended rollback while the project safety rules
require explicit restore approval. This audit follows the safer 2–3-system,
approval-gated interpretation unless those constraints are formally revised.
