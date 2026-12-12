# Controlled attack simulations

## Current supported scenarios

The loopback-only simulation endpoint supports ten fixed, reversible
scenarios on either the legacy Ubuntu lab target at `192.168.56.30` or a
verified, InfraSecure-managed VirtualBox target (for example `target03` at
`192.168.56.32`). It does not accept arbitrary commands or target addresses.
Destroyed or unverified managed VMs are not eligible.

| Technique | Scenario | Test name saved in `AttackRun` | Safety boundary |
|---|---|---|---|
| T1059.004 | `safe_shell_telemetry` | `test_safe_shell_telemetry` | Emits one unique logger marker; cleanup has no state to remove. |
| T1053.003 | `cron_comment_file` | `test_cron_comment_file_cleanup` | Creates a comment-only `/etc/cron.d` file, never an executable schedule; removes only that unique file. |
| T1070.002 | `log_removal_canary` | `test_log_canary_cleanup` | Creates and removes a unique canary below `/var/log`; never clears or edits existing logs. |
| T1136.001 | `temporary_local_account` | `test_temporary_local_account_cleanup` | Creates a locked system account with no home and a no-login shell; removes that account. |
| T1087.001 | `account_discovery` | `test_local_account_discovery_cleanup` | Performs a read-only local account lookup. |
| T1082 | `system_information_discovery` | `test_system_information_discovery_cleanup` | Runs a read-only `uname` query. |
| T1016 | `network_configuration_discovery` | `test_network_configuration_discovery_cleanup` | Reads local interface information; sends no network traffic. |
| T1057 | `process_discovery` | `test_process_discovery_cleanup` | Reads the local process list. |
| T1098.004 | `authorized_keys_sidecar` | `test_authorized_keys_sidecar_cleanup` | Creates a comment-only sidecar beside `authorized_keys`, not a key file; removes only that sidecar. |
| T1548.003 | `sudo_timestamp_lifecycle` | `test_sudo_timestamp_cleanup` | Validates non-interactive sudo and invalidates only this session's sudo timestamp. |

Each scenario script installs an exit cleanup trap before changing state.
The target prints UTC start and end times with microsecond precision; the end
time is taken after cleanup. Both are stored in the `AttackRun` record with
the technique ID and stable test name. A unique execution ID is generated for
each run and included in the target marker, scenario-specific temporary
artifacts, and evidence records. Execution status is based on the fixed target
command and target-reported timestamps; it is separate from evidence status.
If cleanup fails, the run is failed rather than reported as successful.

### Execution and evidence status

The API and persisted `AttackRun` distinguish whether the scenario ran from
whether independent evidence verified its action:

| `evidence_status` | Meaning |
|---|---|
| `pending` | Evidence assessment has not completed yet. |
| `verified` | Scenario-specific action evidence passed its signature and correlation checks. SSH-auth failure uses a matching username-specific SSH journal event. |
| `partial` | Relevant audit records were collected, but they did not satisfy the scenario-specific signature. |
| `marker_only` | The unique generic logger marker was collected, but no independent action evidence was established. |
| `missing` | No usable action evidence or generic marker was collected. |
| `execution_unverified` | The target command or its start/end timestamps did not establish execution. |
| `legacy_unverified` | Existing database record created before evidence-status tracking. |

`execution_status=completed` does not imply `evidence_status=verified`.
Generic logger markers are explicitly not action evidence. Auditd candidates
are grouped by audit event serial and checked against the scenario signature;
records are constrained to the expected host and inclusive execution time
window. Where the event carries the execution ID it is used directly;
otherwise correlation uses host, time, audit event ID, and process metadata.
The evidence details preserve provenance, event references, process metadata,
rejected-event counts, and missing-evidence reasons.

Journal evidence, auditd evidence, and Splunk HEC acknowledgement are reported
separately. HEC acknowledgement confirms delivery only; it does not verify the
scenario action. Automatic snapshot restoration proceeds even if evidence
collection or HEC delivery fails. A baseline snapshot is deleted only after
restoration and original power-state verification, full HEC acknowledgement,
and `evidence_status=verified`; otherwise it remains available with a recorded
retention reason.

The generic logger marker is collected from the run's time-bounded journal
window using its unique execution ID, then matched against the complete marker
message and expected host/time window. Collection does not depend on
`SYSLOG_IDENTIFIER` matching the logger tag.

For auditd-required scenarios, `journal_evidence` describes the generic
simulation marker (or SSH-specific action evidence); facility-22 action records
are reported separately under `auditd_evidence`, even though both originate
from systemd journal collection. Thus a missing generic marker can coexist with
verified auditd action evidence. The dashboard labels this state explicitly.

These scenarios and cleanup paths have mocked unit-test coverage. The
repository records a live `target03` attempt of `temporary_local_account` that
failed before matching journal evidence was collected. The available audit
does not establish that this attempt's recovery record corresponds to a
successful per-run restore verification; live verification of the
per-simulation snapshot/restore path remains pending. The generated account
name was 42 characters, so the scenario now limits it to 32. The failure's
original command output was unavailable; live verification of this fix and
Splunk indexing remains pending.

### Per-simulation snapshot/restore: implemented and unit-tested

Before each simulation, the host verifies the registered target identity and
its VirtualBox UUID and records the original power state. A running VM is
gracefully shut down before a run-specific cold snapshot is taken; a powered-off
VM is snapshotted without starting it. The host then boots the guest without
provisioning, verifies its identity, runs the fixed scenario, collects
journal/audit evidence, and attempts HEC delivery. It restores and verifies the
snapshot and returns the VM to its original powered-on/off state. If evidence
is unverified or HEC fails/is not configured, restoration still proceeds and
the snapshot is retained; the dashboard reports the outcomes separately. If
evidence is verified and HEC acknowledges all events, snapshot deletion is
attempted only after restoration and original power-state verification. If
deletion fails, the VM remains restored and the snapshot is retained with the
cleanup error recorded. A failed restoration leaves the recovery record and
snapshot available for manual recovery and marks the run failed.

The lifecycle is implemented in
`AttackSimulationService._run_scenario` and
`AttackRunSnapshotService.begin_for_attack` / `restore_after_attack`.
`tests/test_attack_run_snapshot_service.py` uses mocked Vagrant and VirtualBox
operations to cover snapshot setup, restore and original power-state checks,
snapshot retention/deletion conditions, and restoration failures. These tests
do not establish live VM behavior. The separately documented approved
`target02` manual restore is live-verified, but it is not a live verification
of this per-simulation automation. No fallback reprovisioning is implemented.

Cold snapshots avoid saving guest memory but require a shutdown and boot, so a
complete run can take several minutes. Older retained snapshots that include
memory are resumed according to their recorded recovery metadata. Failed
Vagrant commands include a bounded portion of their output to help diagnose
scenario failures.

The separate **single failed SSH authentication** scenario makes one SSH
request from the target back to its own loopback address, using a generated
nonexistent account. The client is configured not to use passwords, public
keys, or interactive authentication. The target's SSH journal must show the
expected invalid-user failure before the run can complete.

The authentication scenario is recorded with technique ID `UNMAPPED`, which is
not a MITRE technique and is excluded from MITRE coverage. One no-password
failure does not establish password guessing or brute force, so no ATT&CK
technique is claimed for it. Neither scenario demonstrates that a target was
compromised. The simulation endpoint accepts requests only from loopback
clients, and neither scenario accepts arbitrary commands or target addresses.

## Lab network, telemetry, and technique scope

Ubuntu targets use the `192.168.56.0/24` host-only network for lab traffic.
Vagrant retains its NAT interface for VM management; the lab is not air-gapped.
Splunk HEC is configured at the host's lab address, `192.168.56.1`. The Flask
API remains bound to loopback. Keep simulations within the explicitly
allowlisted private lab addresses.

SSH journald forwarding has prior verification. On `192.168.56.30`, auditd
and the expected rules are active. Earlier attempts exposed and fixed three
issues: an obsolete `builtin_syslog` path, an empty plugin `args =` line that
prevented plugin startup, and a facility mismatch (`SYSLOG_FACILITY=1`
instead of `22`). The role now configures `/sbin/audisp-syslog` with
`args = LOG_LOCAL6 LOG_INFO` in `/etc/audit/plugins.d/syslog.conf`; the plugin
starts and fresh events reach journald with `SYSLOG_FACILITY=22`.

The target initially had an older SSH-only forwarder, so the first facility-22
probe did not appear in Splunk. The user then reran the role; the final recap
was `ok=16 changed=2 unreachable=0 failed=0 skipped=1`. The updated
credential-independent forwarder was deployed and the existing telemetry
service restarted. A subsequent Splunk search found two records for
`INFRASECURE_AUDIT_PROBE_20261204T123955Z`, with source
`systemd:journal:auditd`, host `fyp-linux-target`, and sourcetype `_json`.
Audit forwarding is therefore verified end to end. These probe records do
not verify execution of any attack scenario or the formal evaluation.

| Technique | Name | Status |
|---|---|---|
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Implemented; run 39 completed, but journal marker was missing and HEC was not attempted |
| T1053.003 | Scheduled Task/Job: Cron | Implemented; live-lab verification pending |
| T1070.002 | Indicator Removal: Clear Linux or Mac System Logs | Implemented; live-lab verification pending |
| T1136.001 | Create Account: Local Account | Implemented; run 40: auditd evidence, HEC acknowledged, restoration verified |
| T1087.001 | Account Discovery: Local Account | Implemented; live-lab verification pending |
| T1082 | System Information Discovery | Implemented; run 41: auditd evidence, HEC acknowledged, restoration verified |
| T1016 | System Network Configuration Discovery | Implemented; live-lab verification pending |
| T1057 | Process Discovery | Implemented; live-lab verification pending |
| T1098.004 | Account Manipulation: SSH Authorized Keys | Implemented; live-lab verification pending |
| T1548.003 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Implemented; run 42: auditd evidence, HEC acknowledged, restoration verified |

All ten techniques have code implementations and unit tests. User-run
records 40-42 verify execution, scenario-specific auditd evidence, HEC
acknowledgement, and restoration for T1136.001, T1082, and T1548.003. Run 39
completed the T1059.004 action but did not collect its unique journal marker;
the record contains no collector error explaining why. The other six
techniques remain live-lab verification pending. HEC acknowledgement does not
count as held-out rule detection. Audit forwarding is also verified
independently. The separate
`single_ssh_auth_failure` scenario remains `UNMAPPED`; do not map one failed
login to T1110.

## Collecting benign administrative samples

The host-side collector runs ordinary administrative activity in separate
Vagrant SSH sessions on the registered Ubuntu lab target `192.168.56.30`.
It reads new native journal events after each session and stores qualifying
SSH-login and interactive-user auditd execve events as `benign` `LogSample`
records. Each sample retains its journal timestamp, workload ID, session ID,
and source event. The related `AttackRun` is labeled `BENIGN` and records its
session start/end times; this is data collection, not an ATT&CK simulation.

The workload covers read-only process, account, and cron listings, temporary
file edits under a uniquely named `/tmp` directory, and a guarded `apt update`
attempt in the first session. The apt update is skipped unless all detected
HTTP(S) package mirrors are exactly `192.168.56.1` and no apt hooks are
configured. Each session removes only its own temporary file and directory.
The default is five sessions over 1,800 seconds, with a goal of 200 events;
at least three sessions must yield matching native events before any records
are stored. If fewer than the requested event count are collected, the
collected records are retained and the command exits with status 2 so they
are not silently discarded.

Before using the command, confirm the selected system is the approved lab
target, auditd and the expected execve/syslog forwarding configuration are
active, and the database has the additive migration that adds
`attack_runs.test_name`. The script checks the registered target, Vagrant
guest IP, auditd rule, forwarding plugin, and migration column before it
starts. It never applies a migration itself.

From the repository's `backend` directory in PowerShell, use the registered
system ID from `GET /api/systems/`:

```powershell
Set-Location C:\FYP\IT-Infrastructure-Platform\backend
& .\.venv\Scripts\python.exe .\scripts\benign_admin_workload.py `
    --system-id 4 `
    --duration-seconds 1800 `
    --sessions 5 `
    --minimum-events 200
```

Replace the example system ID with the registered `.30` lab target's ID.
Adjust the session count, total activity duration, interval, or event target
only as needed; the target and Vagrant guest remain fixed to the allowlisted
lab IP. Do not use this command against a non-lab or non-allowlisted system.

The collector and persistence behavior have unit tests only. The additive
migration is applied to the configured project database, but the collector
has not been run against a VM because auditd-to-Splunk forwarding is not
verified. No 200-event dataset has been collected. Therefore do not report
the benign workload as live-verified or the sample goal as achieved.

## Run it from the dashboard

1. In a PowerShell terminal, start the Flask API from the backend directory:

   ```powershell
   Set-Location C:\FYP\IT-Infrastructure-Platform\backend
   & .\.venv\Scripts\python.exe .\run.py
   ```

   The API listens only on `127.0.0.1:5001`; port `5000` is used by another
   local service on this development PC.
2. In a second PowerShell terminal, serve the dashboard on loopback:

   ```powershell
   Set-Location C:\FYP\IT-Infrastructure-Platform
   & .\backend\.venv\Scripts\python.exe -m http.server 5501 `
       --bind 127.0.0.1 --directory .\frontend
   ```

3. Open `http://127.0.0.1:5501/` (not the `file://` HTML path).
4. Select **MITRE ATT&CK Technique Coverage**.
5. Confirm the registered legacy target or verified managed VM (such as
   `target03`) is available in the target selector. Destroyed VMs are omitted.
6. Choose a scenario and confirm the prompt. The SSH option makes exactly one
   no-password attempt to the target's loopback SSH service.
7. Verify the returned run ID, `completed` status, timestamps, test name,
   collected log count, Splunk HEC delivery status, and snapshot restoration
   status. If HEC is unavailable, the snapshot is intentionally retained.
8. The dashboard receives an accepted attack-run ID, polls its status while
   the single background worker runs, and refreshes the collected evidence
   after completion.

The endpoint is `POST /api/attack-runs/simulate` with this JSON body:

```json
{
  "system_id": 4,
  "scenario": "safe_shell_telemetry"
}
```

Use the system ID returned by `GET /api/systems/`; the example ID is not
guaranteed to match another database.

By default, the simulation request returns `202 Accepted` with the pending
attack-run record. Poll `GET /api/attack-runs/<id>/status` using the returned
ID until `execution_status` is `completed` or `failed`. Both routes require the
API key and loopback client. Legacy callers that need the former blocking
response can use `POST /api/attack-runs/simulate?wait=true`.

To run the one-attempt SSH authentication scenario instead, set
`scenario` to `single_ssh_auth_failure`. It runs from the target itself to
`127.0.0.1`, submits no password, and is not a brute-force simulation.

## Evidence and status meanings

- `pending` is persisted when the request is accepted; `running` is persisted
  when the background worker begins the guarded VM workflow.
- `completed` is set only when the target journal contains matching evidence
  and the corresponding `LogSample` is committed to PostgreSQL. For the SSH
  scenario, it means the expected authentication failure was observed; it does
  not mean authentication succeeded.
- `failed` records unsuccessful execution or missing journal evidence, with a
  completion timestamp. A failed record is not presented as a successful run.
- The Security Logs provenance column labels `test_only` fixtures as
  **Test-only**, events with controlled-simulation metadata as **Controlled lab
  simulation**, and records without enough provenance as **Unverified**.
  Controlled simulations are real events generated by this test workflow, not
  independent or naturally occurring lab telemetry.
- Splunk HEC delivery is reported separately as `acknowledged`,
  `not_configured`, or `failed`. An HEC acknowledgement means Splunk accepted
  the event; it does not prove that a detection rule fired.
- Collected events are forwarded to HEC when both HEC settings are configured.
  Logs remain in PostgreSQL even if HEC delivery fails.
- The generic attack-run API can create pending records but cannot mark them
  completed or change their execution status. Only verified simulation
  execution controls that field.

## Verified Splunk detection and response path

- Splunk REST and HEC now verify the local CA-signed certificate. The backend
  uses the trusted CA bundle; certificate verification is enabled.
- Ubuntu's restricted systemd journal forwarder previously sent native SSH
  service events to HEC. A controlled, single no-password attempt from
  `192.168.56.31` to `192.168.56.30` was indexed with host, source, sourcetype,
  timestamp, native-event provenance, and `test_only=false`. This proves the
  OS-journal forwarding path, not naturally occurring malicious activity.
- The scheduled Splunk rule **InfraSecure Lab SSH Invalid User Detection**
  detected that native event. The scheduler recorded a nonzero result count.
  The rule is intentionally limited to the `.31` lab source and deduplicates
  journal event IDs.
- Splunk's webhook action is restricted by its allow list to the loopback API
  callback. The callback rejects non-loopback callers, test-only events,
  mismatched provenance, and source addresses outside its fixed allowlist.
  Duplicate Splunk event IDs are persisted once.
- Response decisions now require a completed stored evaluation explicitly
  linked by `result.evaluation_id`. The callback verifies that evaluation
  belongs to the configured lab target and gates on its stored
  `confidence_score` using `AUTO_RESPONSE_CONFIDENCE_THRESHOLD` (default
  `0.8`). Missing or null scores and scores below threshold are suppressed.
  The LLM's self-reported confidence is not used.
- `AUTO_RESPONSE_EXECUTION_ENABLED` remains false by default. Eligible alerts
  are logged as dry-run decisions with the stored score, threshold, technique,
  target, and reason; dry-run does not change firewall state. The webhook
  configuration must include the stored evaluation ID for a score-based
  decision; without it, the event is logged as suppressed. This code change
  was tested with mocked evaluation records and did not verify the live
  Splunk webhook or firewall path.
- The generic `/api/auto-responses/` CRUD API is logging-only: it cannot set
  an executed status, execution timestamps, or `action_executed=true`.
  Execution state is written only by the fixed response executor after its
  target-side nftables check succeeds.
- The reversible response implementation can add a 60-second nftables block
  for SSH from `192.168.56.31` to `192.168.56.30` only. Automatic execution is
  disabled by default. An earlier specifically approved 60-second set entry
  was installed and expired; SSH reachability was confirmed after expiry and
  the now-empty custom table was removed. No connection was attempted during
  the active window, so this does not verify that traffic was actually dropped.
- A separate, explicitly approved manual validation was then run from the
  existing `target02` VM at `.31`: its baseline TCP connection to `.30:22`
  succeeded; the active-window connection timed out; nftables counted 3
  dropped packets (180 bytes); the set entry expired; and a post-expiry
  connection succeeded. The empty table created by the test was removed and
  `target02` was returned to its powered-off state. This is recorded as
  test-only, manually approved execution, not an alert-triggered response.
- The telemetry service's initial start replayed 143 existing journal entries
  before its no-backfill startup behavior was corrected. Those retained
  historical events are not evidence of a fresh simulation.

## Current limitations

- Credential guessing, repeated login attempts, account lockout, and
  destructive log clearing are not implemented.
- The in-app scenarios run through the host's Vagrant SSH management path. The
  SSH authentication event is generated on target loopback, not from Kali.
  None verifies Kali-to-target Ansible access.
- In-app simulations are limited to the legacy `.30` target and registered,
  verified InfraSecure-managed VMs. The `.31` authentication attempt used for
  independent journal/detection verification was issued manually through the
  existing Vagrant guest and is not represented as a completed in-app
  `AttackRun`.
- HEC acceptance is tracked separately from local execution and log collection.
  Search Splunk for the returned `attack_run_id` to verify indexing.
- The Ansible role now configures auditd execve and file-watch rules for cron,
  the target SSH key paths, and `/var/log`. The audit syslog plugin is assigned
  `LOG_LOCAL6`; the existing journal forwarder selects SSH service events and
  events on that dedicated facility. These configuration changes have unit
  tests but have not been deployed or verified on a live target. Universal
  Forwarder ingestion and Windows/Sysmon telemetry are not implemented.
- The webhook callback is verified in dry-run mode. A manually invoked,
  user-approved response action was verified at the network layer, but
  automatic execution from a Splunk alert remains disabled and unverified.
  Detection evaluation is a two-sample in-sample smoke test only. Per-run
  snapshot/restore is implemented and covered by mocked unit tests. User-run
  records 40-42 report post-restore verification and removed snapshots; run 39
  reports verified restoration with its snapshot retained because evidence
  was missing. These runs do not verify all failure paths. The separate manual
  recovery workflow remains specific to `target02`.

## FYP presentation explanation

Show the native journal event from `.31` to `.30`, the scheduler's nonzero
result, and the matching pending response record in the dashboard. Explain that
the login was intentionally rejected without sending a password and does not
demonstrate brute force or compromise. The firewall response remains disabled;
one manually approved, 60-second block was verified from `.31` and expired
without leaving a firewall table. The Splunk-triggered automatic execution
path remains disabled. Separately demonstrate an in-app shell
simulation and its `T1059.004` evidence; do not conflate that controlled
simulation with naturally occurring telemetry.
