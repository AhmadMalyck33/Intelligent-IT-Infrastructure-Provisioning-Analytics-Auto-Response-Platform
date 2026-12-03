# InfraSecure

**Intelligent IT Infrastructure Provisioning, Analytics & Auto-Response Platform**

InfraSecure is a local-first FYP project for managing lab systems, collecting
security telemetry, analyzing events, and demonstrating controlled response and
recovery workflows. It uses a Flask API, PostgreSQL, a browser dashboard, and
optional local lab integrations such as VirtualBox/Vagrant, Ansible, Splunk,
and Ollama.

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
- A limited set of controlled Ubuntu lab simulations and Linux journal
  telemetry forwarding to Splunk.
- Safe, approval-oriented response and recovery components.
- Multi-machine Vagrant and Ansible configuration, with important
  orchestration and multi-VM verification still incomplete.

## Current limitations

- Five-machine automatic provisioning and a complete provision/configure/
  verify workflow are not verified.
- Only a small number of controlled scenarios are supported; broad
  MITRE-technique coverage is incomplete.
- LoRA fine-tuning, a verified training dataset, and base-versus-fine-tuned
  research results are not available.
- Evaluation has only limited smoke-test evidence; confidence scoring and
  detection-latency measurement are incomplete.
- Automatic response execution is disabled by default. A verified,
  alert-triggered response workflow has not been demonstrated.
- Recovery has been manually demonstrated with approval; automatic
  per-simulation snapshots and fallback reprovisioning are not implemented.

Do not treat database records or HEC acknowledgements alone as proof that a
simulation, detection, response, or recovery succeeded. Review the
[controlled simulation evidence and safety notes](documentation/controlled-attack-simulations.md).

## Requirements

For the local backend and dashboard:

- Windows 11 / PowerShell
- Python 3.12
- PostgreSQL

Optional integrations require their own local services and setup:

- VirtualBox, Vagrant, and an Ansible controller for lab infrastructure
- Splunk Enterprise for SIEM workflows
- Ollama with the configured model for local AI inference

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

   Set the local PostgreSQL connection values and a private `SECRET_KEY`.
   Keep real credentials in `backend\.env`; it is ignored by Git. Leave
   optional integration credentials unset unless you have configured those
   services.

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

## Documentation

- [Consolidated requirements audit](documentation/consolidated-requirements-audit.md)
- [Database setup and migrations](documentation/database-setup.md)
- [Controlled attack simulations](documentation/controlled-attack-simulations.md)
- [AI detection](documentation/ai-detection.md)
- [Evaluation workflow](documentation/evaluation-workflow.md)
- [System monitoring](documentation/system-monitoring.md)
- [Recovery](documentation/recovery.md)
- [Provisioning reliability](documentation/provisioning-reliability.md)
- [Multi-machine Vagrant lab](infrastructure/multi-machine/README.md)
