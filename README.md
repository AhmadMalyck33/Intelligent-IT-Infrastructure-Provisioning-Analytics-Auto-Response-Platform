# InfraSecure

[![CI](https://github.com/AhmadMalyck33/Intelligent-IT-Infrastructure-Provisioning-Analytics-Auto-Response-Platform/actions/workflows/ci.yml/badge.svg)](https://github.com/AhmadMalyck33/Intelligent-IT-Infrastructure-Provisioning-Analytics-Auto-Response-Platform/actions/workflows/ci.yml)

**Intelligent IT Infrastructure Provisioning, Analytics & Auto-Response Platform**

InfraSecure is a local-first, Linux-first FYP project for managing Ubuntu lab
systems, collecting Linux security telemetry, analyzing events, and
demonstrating controlled response and recovery workflows. It uses a Flask API,
PostgreSQL, a browser dashboard, and local lab integrations such as
VirtualBox/Vagrant, Kali-hosted Ansible, host-based Splunk, and Ollama.

> **Project status:** InfraSecure is a working prototype, not a fully automated
> production security platform. The end-to-end workflow and every requirement
> in the project specification have not been verified. See the
> [requirements audit](documentation/consolidated-requirements-audit.md) for
> evidence and remaining gaps.

## What is implemented

- Flask API and PostgreSQL-backed records for systems, runs, logs, AI rules,
  evaluations, responses, recovery, and provisioning logs.
- Browser dashboard with seven sections: Overview, Infrastructure,
  MITRE ATT&CK, AI Detection Rules, Evaluation & Comparison,
  Auto-Response & Recovery, and Security Logs.
- Local Ollama inference and structured candidate-rule validation.
- Splunk REST-backed AI-rule evaluation over attack/benign time windows with
  attack-run-grouped train/test partitioning. The workflow has mocked REST
  tests but has not been live-verified against Splunk.
- Ten fixed, reversible Ubuntu scenarios mapped to the requested MITRE
  ATT&CK techniques. They have unit-test coverage. Dashboard records show
  user-run T1136.001, T1082, and T1548.003 scenarios completed with
  scenario-specific auditd evidence, Splunk HEC acknowledgement, and verified
  restoration on 2026-12-11. These runs were not evaluated against held-out
  Splunk data. The same day's T1059.004 run completed but had no journal marker,
  so HEC delivery was not attempted.
- Ansible configuration for auditd execve/file-watch rules. The latest
  user-run playbook and a read-only target check verified auditd and its rules
  on `192.168.56.30`. A subsequent playbook run reported that the corrected
  `audisp-syslog` plugin was changed and auditd restarted. A post-run check
  confirmed its config and active auditd service, but the earlier run rejected
  the empty plugin `args` setting and loaded no plugins. After that setting was
  removed, the latest playbook run reapplied the config and restarted auditd.
  A fresh read-only check confirmed `/sbin/audisp-syslog` is running and the
  journal reports one active plugin and successful syslog-plugin
  initialization. The corrected plugin arguments and updated journal
  forwarder are now deployed; a fresh audit event reached Splunk as
  `systemd:journal:auditd` on `fyp-linux-target` (two matching events,
  `_json`). The earlier SSH-only forwarder was updated independently of HEC
  credentials. Runs 40-42 also show scenario-specific audit evidence and HEC
  acknowledgements. Benign workload collection and formal held-out evaluation
  remain unverified.
- A configurable benign Linux admin workload collector for multiple Vagrant
  SSH sessions. It stores matching native SSH/audit journal events with
  benign labels and timestamps; unit tests pass, but no live collection or
  200-event dataset has been verified.
- Safe, approval-oriented response and recovery components.
- A versioned synthetic dataset package with per-file provenance metadata,
  deterministic grouped train/validation/test splits, and a manifest check on
  model metric reports. The package is separate from the historical synthetic
  data used for earlier results; it does not reproduce those metrics.
- A prepared, unrun Colab notebook for Llama 3.2 grouped cross-validation on
  real run-provenance windows, with baselines, leak checks, and a separate
  base-versus-fold-adapter comparison script. No eligible real export is
  currently available; no training was performed, and Ollama adapter loading
  is not implemented.
- Multi-machine Ubuntu Vagrant definitions and a Linux baseline Ansible role.
  A capacity-aware PowerShell provisioner preflights
  VirtualBox, host-only networking, disk, RAM, Vagrant configuration, and
  available lab addresses, then can create only the resource-safe subset of
  requested VMs. It can be started directly from PowerShell or from the
  Infrastructure dashboard, which opens the same provisioner in a Windows
  PowerShell window. For each new VM, it runs the role through WSL, verifies
  SSH policy and guest identity, creates a powered-off recovery baseline,
  records its UUID, and then registers the VM. Password SSH authentication is
  disabled while Vagrant key authentication remains enabled. Verified VMs are
  registered in the dashboard and dashboard-managed VMs can be destroyed
  individually with exact confirmation.

## Current limitations

- The capacity-aware provisioner's preflight and 100-request partial-capacity
  plan are verified. Provisioning records show target06 was eventually
  configured, verified, given a recovery baseline, and registered after
  several failed attempts; the earlier attempt did start Vagrant and set the
  test-account password before Ansible failed. This is recorded evidence, not
  a current live VirtualBox check. Five-machine deployment and automatic
  recovery/resume from a failed attempt remain unverified.
- All ten requested technique scenarios are implemented and unit-tested.
  Runs 40-42 provide user-run evidence for T1136.001, T1082, and T1548.003.
  Run 39 (T1059.004) completed without its required journal marker; the reason
  is not present in the saved record. The other six techniques lack current
  live-run evidence. The separate failed-SSH scenario remains `UNMAPPED` and
  is not brute force.
- **SYNTHETIC historical results:** The earlier reported 180-example
  train/validation set and 20-example holdout were generated synthetic
  cybersecurity prose, not lab telemetry. The exact source/split files used
  for those results were not recovered. The final offline SmolLM2 135M CPU
  LoRA run selected epoch 7 on validation detection macro-F1 and was
  independently reloaded for evaluation. On that same 20-row holdout, the
  adapter produced 85% valid outputs and 65% exact
  detection accuracy (invalid outputs count as wrong), with 86.7% positive
  detection precision/recall and 20% category accuracy. It classified all
  five benign rows as detected or invalid. A separate frozen SmolLM2
  classification head reached 100% detection and 75% category accuracy on
  that same small holdout; a Naive Bayes baseline reached 90% and 70%.
  These are exploratory results on unverified labels, not evidence of
  generalization or production readiness. All predictions require review;
  neither model is integrated into the existing Ollama `llama3.2:3b` workflow.
  The new 600-row synthetic package has its own manifest and is explicitly not
  the exact dataset used for these metrics. See the
  [training results](training/README.md#latest-local-experiment).
- The Splunk-backed evaluation workflow, confidence formula, and
  detection-latency measurement are implemented and have mocked-response test
  coverage. No valid held-out live evaluation is recorded: the two existing
  evaluation rows are pending or an in-sample smoke test without usable
  held-out metrics.
- Automatic response execution is disabled by default. A verified,
  alert-triggered response workflow has not been demonstrated.
- The controlled-simulation path implements and unit-tests per-run snapshots,
  restore, and guest/state checks. User-run records 40-42 report completed,
  post-restore-verified recovery and removed snapshots. Other failure paths
  still need live verification; fallback reprovisioning is not implemented.
- The benign workload collector requires the additive `attack_runs.test_name`
  migration and an auditd-enabled target. The current database is at migration
  head, but the collector has not been run on the lab VM, so the requested
  200-event collection remains outstanding.

Do not treat database records or HEC acknowledgements alone as proof that a
simulation, detection, response, or recovery succeeded. Review the
[controlled simulation evidence and safety notes](documentation/controlled-attack-simulations.md).

## Requirements

For the local backend and dashboard:

- Windows 11 / PowerShell on the development host
- Python 3.12
- PostgreSQL
- Ubuntu targets on the VirtualBox lab network
- Kali VM as the Ansible controller
- Splunk running on the host at the lab HEC address `192.168.56.1`

The Ubuntu targets use the `192.168.56.0/24` host-only network for lab
traffic. Vagrant's NAT interface is retained for VM management; this lab is
not air-gapped. The API remains bound to loopback (`127.0.0.1`).

Linux journald forwarding to Splunk was previously verified for SSH events.
An auditd probe was also observed in Splunk as `systemd:journal:auditd`.
Dashboard records from runs 40-42 show acknowledged HEC delivery of
scenario-specific audit evidence. HEC acknowledgement and forwarding do not
prove that a detection rule matched. Windows guests and Sysmon telemetry are
not part of the implemented lab.

## MITRE ATT&CK technique coverage

All rows have fixed scenario implementations and unit tests. Dashboard
evidence from user-run executions 40-42 verifies three scenarios on the
allowlisted lab target; the latest T1059.004 run is missing its journal marker.
These are execution/evidence results, not held-out detection evaluations.

| Technique | Name | Status |
|---|---|---|
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Implemented; run 39 completed, but journal marker was missing and HEC was not attempted |
| T1053.003 | Scheduled Task/Job: Cron | Implemented; lab verification pending |
| T1070.002 | Indicator Removal: Clear Linux or Mac System Logs | Implemented; lab verification pending |
| T1136.001 | Create Account: Local Account | Implemented; run 40: auditd evidence, HEC acknowledged, restoration verified |
| T1087.001 | Account Discovery: Local Account | Implemented; lab verification pending |
| T1082 | System Information Discovery | Implemented; run 41: auditd evidence, HEC acknowledged, restoration verified |
| T1016 | System Network Configuration Discovery | Implemented; lab verification pending |
| T1057 | Process Discovery | Implemented; lab verification pending |
| T1098.004 | Account Manipulation: SSH Authorized Keys | Implemented; lab verification pending |
| T1548.003 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Implemented; run 42: auditd evidence, HEC acknowledged, restoration verified |

The separate `single_ssh_auth_failure` scenario remains `UNMAPPED`: one failed
login does not establish brute force and is not mapped to T1110.

Keep the API and dashboard bound to loopback for local development. Do not
expose them publicly or use simulations against systems outside your
authorized lab.

## Set up a fresh local installation

Run these commands from the repository root in PowerShell.

1. Create a Python environment and install backend dependencies:

   ```powershell
   py -3.12 -m venv .\backend\.venv
   & .\backend\.venv\Scripts\python.exe -m pip install -r .\backend\requirements.txt
   ```

2. Create the private environment file only if it does not already exist:

   ```powershell
   if (-not (Test-Path .\backend\.env)) {
       Copy-Item .\backend\.env.example .\backend\.env
   }
   code .\backend\.env
   ```

   Set the local PostgreSQL connection values, a private `SECRET_KEY`, and a
   private `INFRASECURE_API_KEY`. Run this command twice, once for each key:

   ```powershell
   & .\backend\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

   Keep real credentials in `backend\.env`; it is ignored by Git. The
   dashboard prompts for the API key on its first protected request in each
   browser tab. Leave optional integration credentials unset unless you have
   configured those services. Python collection scripts read the key from
   `backend\.env`; set `INFRASECURE_API_KEY` in the launching PowerShell
   process before running the PowerShell provisioner.

3. For a **new, empty database only**, create the database named by `DB_NAME`
   in the environment file. For the example configuration:

   ```powershell
   createdb -U postgres infrastructure_platform
   ```

   Do not create, drop, reset, or overwrite an existing project database.

4. Apply migrations and verify the schema:

   ```powershell
   Set-Location .\backend
   & .\.venv\Scripts\python.exe -m flask --app run.py db upgrade
   & .\.venv\Scripts\python.exe -m flask --app run.py db current
   & .\.venv\Scripts\python.exe -m flask --app run.py db check
   ```

   See [database setup and migration guidance](documentation/database-setup.md)
   before upgrading an existing installation.

## Run the application

Start each server in its own PowerShell terminal.

**Terminal 1 — backend API:**

```powershell
Set-Location .\backend
& .\.venv\Scripts\python.exe .\run.py
```

The API listens on `http://127.0.0.1:5001`.

**Terminal 2 — dashboard static server:**

Start this terminal from the repository root:

```powershell
& .\backend\.venv\Scripts\python.exe -m http.server 5501 `
    --bind 127.0.0.1 --directory .\frontend
```

Open [http://127.0.0.1:5501/](http://127.0.0.1:5501/) in your browser. Port
5501 is used to avoid a known local port conflict on the original development
PC; port 5500 is also allowed by the backend CORS configuration if available.

Check backend and database connectivity from a third terminal:

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:5001/health
```

Expected response: `status: healthy` and `database: connected`. Press
**Ctrl+C** in each server terminal to stop that server.

## Run tests

From the repository root:

```powershell
$env:PYTHONPATH = "$PWD\backend"
& .\backend\.venv\Scripts\python.exe -m pytest .\tests -q
```

## CI checks and manual lab verification

GitHub Actions runs on a pinned Ubuntu 24.04 runner and Python 3.12.10. The
unit job uses the SQLite test fixture and mocked service calls; it compiles
Python sources, checks frontend JavaScript, parses workflow and Ansible YAML,
checks both Vagrantfiles with Ruby's syntax parser, runs Pyflakes and Bandit,
audits installed Python dependencies, and runs tests with a 75% minimum
coverage threshold. JUnit, coverage, dependency-install, and dependency-audit
reports are uploaded as artifacts. Backend and CI dependencies are
version-pinned; CI pins Python, pip, Node.js, the PostgreSQL service, and
action releases, then records the resolved install report and package freeze.

A separate PostgreSQL 16.6 job applies all migrations, checks model/migration
consistency, and verifies that the migration graph has one head using
disposable CI-only credentials. That job runs tests marked `integration` and
`postgres`; the SQLite unit-test job excludes all integration tests. Tests
marked `splunk` or `lab` are not run against live services in CI and require
manual verification in the authorized lab.

CI does not install or start Vagrant, VirtualBox, Splunk, Ollama, or lab VMs.
Test fixtures disable automatic response by default and block Vagrant and
VirtualBox subprocess commands. Live Splunk/Ollama integrations, VM
provisioning and recovery, Ansible changes, and end-to-end response behavior
still require explicit manual verification in the authorized lab. CI uses no
real credentials.

## Documentation

- [Consolidated requirements audit](documentation/consolidated-requirements-audit.md)
- [API security review](documentation/security-review.md)
- [Database setup and migrations](documentation/database-setup.md)
- [Controlled attack simulations](documentation/controlled-attack-simulations.md)
- [AI detection](documentation/ai-detection.md)
- [Evaluation workflow](documentation/evaluation-workflow.md)
- [System monitoring](documentation/system-monitoring.md)
- [Recovery](documentation/recovery.md)
- [Provisioning reliability](documentation/provisioning-reliability.md)
- [Multi-machine Vagrant lab](infrastructure/multi-machine/README.md)
