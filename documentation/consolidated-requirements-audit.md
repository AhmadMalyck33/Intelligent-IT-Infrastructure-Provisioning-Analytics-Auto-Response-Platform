# Consolidated project-document compliance audit

Audit baseline: 2026-12-03, against Version 4.0 of the supplied
`Final_Consolidated_Project_Document.pdf`.

This is an evidence-based status report, not a claim that the project is
finished. “Implemented” describes code; “verified” requires a test or observed
lab result. Simulated, manually approved, pending, stale, and test-only records
are called out separately.

## Executive status

**The current project does not yet fulfill every requirement in the document.**
The API, CMDB-style models, local Ollama inference, basic dashboard, limited
lab simulations, labeled evaluation, reversible firewall executor, and a
manually approved snapshot restore exist. Important automatic workflows and
research evidence described in the PDF are missing or unverified.

The local development database currently contains 3 registered systems, 8
attack-run records, 4 log samples, 2 candidate AI rules, 2 evaluations, 2
baseline comparisons, 4 response records, and 2 recovery records. These counts
are not counts of successful real executions. In particular, records include
pending/running API fixtures, one two-sample in-sample smoke evaluation, and
test-only response/recovery evidence. Attack run 4 is still marked `running`
without start/completion timestamps; evaluation 1 and response records 1 and
2 are pending. Treat those records as unresolved/unverified until investigated.

The latest full backend test run passed 211 tests after the results-summary
and provisioning-log changes. A separate temporary PostgreSQL database
successfully ran the complete migration chain, `db check`, a downgrade to
`base`, and a second upgrade/check cycle; that temporary database was removed.
Test results do not verify the unimplemented features or every
document-level performance target.

## Functional requirements

| Requirement | Status | Evidence and remaining gap |
|---|---|---|
| FR-1: One-command isolated lab provisioning, preflight, retries, detailed per-step database logs | **Partially implemented** | Vagrant definitions support additional Ubuntu guests and Ansible targets multiple hosts. A local-only, database-backed per-step log model/API and additive migration are now implemented, but no orchestrator uses them yet. Comprehensive host preflight, provisioning retry policy, and a single end-to-end flow are still missing. The lab has a host-only interface, but Vagrant also configures NAT; a fully air-gapped network is not established. Do not change existing VM/network settings without reviewing impact. |
| FR-2: Register every provisioned system and track identity, configuration, evaluation history | **Partially implemented** | The `systems` model/API and related attack/evaluation records exist. Provisioning does not automatically register a guest after successful setup; evaluation history is linked through runs rather than a verified provisioning workflow. |
| FR-3: Run predefined MITRE scenarios and capture telemetry through the API | **Partially implemented** | Two fixed safe scenarios exist on the Ubuntu `.30` lab target: safe shell telemetry (`T1059.004`) and one no-password invalid-user SSH event (`UNMAPPED`). Native journal forwarding to Splunk and controlled event storage were verified. The document's 10–15-technique coverage, Atomic Red Team integration, and broad per-target execution are not implemented. |
| FR-4: Local fine-tuned AI generates a rule, explanation, and remediation | **Partially implemented** | Real local Ollama inference with `llama3.2:3b`, structured output validation, candidate SPL construction, explanation, and remediation exist. No LoRA training has been performed; there is no verified 30–50-pair training dataset or base-vs-fine-tuned comparison across 10–15 techniques. |
| FR-5: Automatically evaluate every generated rule, measure rate/FPR/latency, score confidence, compare baselines | **Partially implemented** | A manually invoked labeled-sample evaluator computes TP/FP/TN/FN, precision, recall, F1, accuracy, and FPR. The verified result is only a two-sample in-sample smoke test. Evaluation is not automatic for every generated rule; detection latency and the specified confidence score are not measured. The stored completed evaluation has `confidence_score=0.0`, while its details correctly say confidence is not measured. The only computed baseline is always-negative, not Splunk-default/manual. |
| FR-6: Automatically block high-confidence detections and log the action | **Partially implemented** | A fixed, reversible 60-second lab SSH block can be executed and its network effect was verified in a separately approved test. The Splunk webhook path was verified in dry-run; `AUTO_RESPONSE_EXECUTION_ENABLED` is false. No measured confidence-score threshold gates the response, and no alert-triggered automatic block has been verified. |
| FR-7: Automatically snapshot each target before a simulation and restore after it | **Not implemented as specified** | A fixed VM/snapshot recovery service has performed one explicitly approved manual restore and post-restore checks. It is not automatically bound to attack runs, does not snapshot each target, and has no verified fallback re-provisioning. Automatically restoring a VM rolls back disk state and remains approval-gated; the PDF's unattended behavior must not be enabled without explicit risk review. |

## Non-functional, research, and dashboard requirements

| Requirement | Status | Evidence and remaining gap |
|---|---|---|
| NFR-1: Full setup under 30 minutes | **Unverified** | No clean-machine elapsed-time benchmark was run. The PC reports about 15.85 GB total and 3.23 GB free RAM at audit time; the existing `default` VM is running and `target02` is powered off. Five simultaneous VMs are not validated and exceed the document's stated in-scope 2–3 system lab. |
| NFR-2: Dashboard state under 3 seconds | **Unverified** | The dashboard loads individual API resources; no repeatable page-load or API latency measurement is recorded. |
| NFR-3: Simulations restricted to isolated/host-only network | **Partially implemented** | Simulation APIs are loopback-only and target fixed private lab addresses. The Vagrant guests also have a NAT adapter, so the environment is not proven air-gapped. |
| NFR-4: Core AI runs locally without a paid third-party API | **Partially implemented** | Ollama inference is configured for loopback and was previously verified locally. Fine-tuning and a complete local-model research pipeline are not verified. |
| Confidence-scoring algorithm | **Not implemented** | The document's weighted detection/FPR/speed formula is not computed. Detection latency is currently absent, so a defensible score cannot yet be produced. |
| Base-vs-fine-tuned research result | **Not implemented** | No trained LoRA adapter, dataset provenance/count, reproducible benchmark, or measured comparison is present. Do not claim training or improvement. |
| Four documented dashboard wireframes | **Partially implemented** | The dashboard has seven navigation sections and a selectable rule-detail panel. Technique coverage currently summarizes recorded technique IDs rather than providing the documented tactic-by-technique detected/missed/partial heat map. The comparison view does not yet compare AI, Splunk-default, and manual rules per technique. |
| `/api/results/summary` | **Implemented, full backend suite passed** | The aggregate endpoint reports database counts by module and execution status, including provisioning-log totals, without interpreting pending/completed records as verified outcomes. A read-only request against the migrated database returned HTTP 200. The dashboard still loads its detailed resource endpoints; this summary is not yet consumed by the browser. |
| Testing strategy | **Partially implemented** | Backend tests exist and the latest complete run passed 211 tests. No evidence yet of 20+ independent SPL validation queries, five repeatable full end-to-end runs, clean-machine provisioning benchmark, snapshot-failure fallback test, or systematic base-vs-fine-tuned benchmark. |
| Target platform and telemetry stack | **Partially implemented** | Current demonstrated guest workflow is Ubuntu. A Windows 10/11 guest with Sysmon telemetry is not verified. Native Linux SSH journald forwarding exists; it is not equivalent to Sysmon or a Splunk Universal Forwarder. |

## Current observed lab and database facts

- `infrastructure\multi-machine\Vagrantfile` defines one or more additional
  Ubuntu guests with 1 GB RAM and 1 vCPU each. Its README recommends starting
  one additional guest at a time. No guest creation was performed for this
  audit.
- Four-target Vagrant configuration validation passed without creating guests.
  Windows has Vagrant installed but no `ansible-playbook` command or usable
  WSL Linux distribution; the existing Ansible controller is in the separate
  Kali VM, and no host-side orchestration bridge to it is configured.
- Vagrant reports `default` running and `target02` powered off. The host had
  about 3.23 GB free RAM at the time checked.
- The database has stale/incomplete records: attack run 4 is `running` with no
  timestamps; attack run 2 and some response/evaluation records are pending.
  Their presence is not proof of execution.
- The database is at Alembic revision `7e2a41c9b653`; the new
  `provisioning_logs` table currently has zero execution records. A read-only
  API smoke test confirmed the results summary and provisioning-log list both
  return HTTP 200.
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

## Work order to reach defensible compliance

1. Establish a safe host-to-Ansible-controller path, then complete the
   provisioning preflight/retry/orchestration that uses the database
   execution-log path; retain explicit per-VM selection and resource checks.
2. Resolve stale/pending database records without deleting evidence, then
   expand only safe, evidenced lab scenarios and telemetry.
3. Implement a measured evaluation contract, latency collection, confidence
   formula, and comparable baselines before connecting a score to response.
4. Build and verify a local fine-tuning dataset/pipeline and base-vs-adapter
   evaluation only when suitable compute and real labeled examples are
   available.
5. Add confidence-gated response in dry-run first; keep execution disabled
   until lab allowlists, expiry, and firewall verification pass.
6. Design snapshot/rollback automation and fallback around narrowly scoped
   disposable VMs. Do not destroy/rebuild or restore an existing VM
   automatically without explicit approval and a verified recovery plan.
7. Complete the heat map, comparison/rule details, summary API, and measurable
   dashboard performance, then run repeatable end-to-end tests.

The PDF contains potentially conflicting expectations: its in-scope section
limits the lab to 2–3 systems, while earlier project instructions requested
five VMs; it also requests unattended rollback while the project safety rules
require explicit restore approval. This audit follows the safer 2–3-system,
approval-gated interpretation unless those constraints are formally revised.
