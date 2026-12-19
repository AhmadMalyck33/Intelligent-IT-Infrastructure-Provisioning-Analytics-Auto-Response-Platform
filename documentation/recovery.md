# VM recovery status

## Current implementation

`/api/recovery/` stores and lists recovery records. Generic API requests are
logging-only: they cannot mark a recovery as running/completed, set execution
timestamps, or claim `restoration_executed=true`. Those values must come from a
verified recovery executor.

## Per-simulation snapshot/restore

The controlled-simulation service implements automatic per-run snapshot and
restore: `AttackSimulationService._run_scenario` calls
`AttackRunSnapshotService.begin_for_attack` before scenario execution and
`restore_after_attack` afterward. The service checks the recovery lock and
registered VM identity/state, creates a run-specific snapshot, verifies the
guest, then restores the snapshot and verifies the marker and original power
state. It retains the snapshot if HEC does not acknowledge all events or if
scenario evidence is not independently verified, if HEC does not acknowledge
all events, or if snapshot cleanup fails; failed restoration is recorded and
the run fails. HEC acknowledgement is only a delivery signal and is never
treated as proof that the scenario action occurred. Recovery details retain
the execution ID and explain why a snapshot was kept.

Newly provisioned managed VMs receive the
`InfraSecure-Recovery-Baseline` only after the Ansible role succeeds and guest
identity/security checks pass. The provisioner halts the VM, creates and
verifies the snapshot UUID, restarts and re-verifies the VM, and stores the
snapshot name and UUID in `System.configuration_state`. It never replaces an
existing baseline snapshot.

Automatic snapshot names include the attack-run ID and the first eight
characters of its execution ID, preventing collisions with retained snapshots
after a database reset. Before snapshot creation, the service refuses to
proceed if the VM's VirtualBox machine folder has less than
`SNAPSHOT_MIN_FREE_GB` free (default: 10 GB). To review completed retained
snapshots older than 30 days, run from `backend`:

```powershell
python .\scripts\cleanup_retained_snapshots.py --older-than-days 30
```

This is a dry run. Adding `--apply` prompts for the exact VM name once per VM,
rechecks the snapshot list, and deletes only matching snapshot UUIDs. The
corresponding recovery record is retained and marked no longer retained.

These behaviors have unit-test coverage with mocked Vagrant/VirtualBox
commands, including setup and restoration failure cases. User-run records
40-42 report completed recovery, successful post-restore verification, and
removed snapshots for three scenarios. Run 39 reports verified restoration but
retains its snapshot because evidence was missing. These records verify the
per-simulation path for those runs, not every failure path or current VM
eligibility. The historical `target02` restore documented below remains a
separate manually approved workflow. Fallback reprovisioning is not
implemented.

## Crash-safe recovery reconciliation

A recovery record left in `running` after a process or host crash is not proof
that restoration completed. The database enforces at most one running recovery
per system with a partial unique index. Concurrent snapshot/recovery requests
that lose this race return the existing already-running error.

Run the reconciler from `backend` to mark old `running` records as
`interrupted` and inspect their VirtualBox VM state and any remaining
`InfraSecure-Attack-Run-*` snapshots:

```powershell
python .\scripts\reconcile_recoveries.py --max-age-minutes 60
```

The command records inspection results and timestamps in `recovery_details`.
It does not restore VMs, delete snapshots, or infer that recovery succeeded.
Inspection failures are recorded as partial inspection results while the stale
recovery is still marked `interrupted`. By default the application runs this
inspection at startup when `RECOVERY_RECONCILER_ON_STARTUP=true`; set
`RECOVERY_STALE_MAX_AGE_MINUTES` to tune the age threshold. A reconciled
recovery remains unverified and must be explicitly cleaned up before it can
count as restored.

Attack-run recovery also runs at startup by default through
`ATTACK_RUN_RECONCILER_ON_STARTUP`. A `pending` run is requeued only when its
stored scenario and execution ID identify a supported controlled simulation;
its database compare-and-set claim makes repeated startup submissions
idempotent. Non-resumable pending rows are failed explicitly. Stale `running`
runs are marked `failed` with `worker_interrupted` and
`execution_unverified`; they are not retried because their VM side effects are
uncertain. Runs associated with a still-running recovery are deferred. The
snapshot service also verifies the run is still active under a database row
lock before creating a recovery record, preventing a reconciled run from
starting snapshot work.

The `reconcile_recoveries.py` command performs the same stale recovery and
attack-run reconciliation on demand. It records inspection results only and
never restores the VM. The `abandon_stale_attack_runs.py` command remains a
dry-run-first path for specifically reviewed pre-execution records; applying
it records a terminal `abandoned` state and failure reason without restoring
or deleting VM resources.

The force-cleanup endpoint accepts interrupted or failed recovery records and
claims the system's unique running-recovery slot before touching the VM. A
successful snapshot restore, guest check, and original power-state check are
recorded as completed and verified; failures remain failed and unverified.

The existing recovery record 1 is a test-only API fixture. Its status says
`completed`, but its details say `test_only=true` and
`restoration_executed=false`; it is not evidence that a VM was restored. The
dashboard identifies it as **Test record — not restored**.

Recovery record 2 is the real, explicitly approved restore attempt. VirtualBox
restored the named snapshot, post-restore Vagrant SSH commands verified the
guest hostname, private IP, and removal of the pre-restore marker, and the VM
was returned to `poweroff`. The attempt was initially recorded as failed
because an additional host-side TCP connection to `192.168.56.31:22` timed
out. That host-only probe is not the Vagrant NAT/SSH management path used to
manage this VM.
The verifier now uses successful Vagrant SSH guest checks as the SSH
reachability evidence instead of requiring a separate host-only TCP probe.
After a verification-only boot confirmed the guest checks and powered-off
cleanup, record 2 was reconciled to `completed`; the original timeout is
preserved under `initial_verifier_failure`. No second snapshot restore was run.

## Verified VM and snapshot inventory

The initial inventory on 2026-12-03 found no snapshots on
`FYP-Linux-Target`, `InfraSecure-target02`, or `kali`. The user then designated
the existing, powered-off `target02` VM as the recovery test VM. Its Ubuntu
host-only address is `192.168.56.31`; it is registered in InfraSecure as
system 5 with status and connectivity **unknown** (not reported as running).

With approval to prepare the baseline, the offline snapshot
`InfraSecure-Recovery-Baseline` was created and verified on
`InfraSecure-target02`. Its VirtualBox snapshot UUID is
`c9373a4f-6141-4803-aa53-1ee18c2dc40a`. A user-approved restore has since
been executed and the VM is powered off.

## Guarded restore workflow

The guarded local endpoint is `POST /api/recovery/restore-approved`. It only
accepts a verified, InfraSecure-managed VirtualBox VM, its registered
`InfraSecure-Recovery-Baseline` UUID, and a confirmation phrase built from the
registered VirtualBox VM name:

```text
RESTORE InfraSecure-targetNN FROM InfraSecure-Recovery-Baseline
```

If any `InfraSecure-Attack-Run-*` snapshot remains on that VM, restore is
refused unless the caller explicitly includes `"restore_to_baseline": true`.
This does not permit restoring a per-run snapshot; only the registered
baseline can be restored. The endpoint verifies VM UUID, power state, Vagrant
status, and the nested snapshot list before execution. It then boots the
existing VM without provisioning, creates a harmless persistent marker, halts
it, restores the stored baseline UUID, boots it again, verifies guest
hostname/IP and Vagrant SSH access, verifies that the marker disappeared, and
halts the VM. The host-only TCP/22 probe is not required because Vagrant SSH
uses the VM's forwarded management path. A database record by itself is not
treated as proof.

Example request (replace the VM name, system ID, and phrase for the selected
managed system):

```json
{
  "system_id": 123,
  "snapshot_identifier": "InfraSecure-Recovery-Baseline",
  "approval_confirmation": "RESTORE InfraSecure-target03 FROM InfraSecure-Recovery-Baseline",
  "restore_to_baseline": true
}
```

The endpoint must not be invoked until the user separately approves restoring
the exact selected VM and baseline. The historical approved restore verified:

1. The VM was powered off and the named snapshot existed.
2. The exact confirmation phrase and a loopback API client were required.
3. Only that snapshot was restored. Marker removal, hostname, private IP,
   Vagrant SSH access, and powered-off cleanup were verified.

Recovery record 2 documents a historical **executed and guest-verified**
restore in the isolated lab, with the original host-only probe timeout retained
for audit context. That old target is not eligible for the generalized
endpoint unless it is registered as a verified managed VM with a matching
baseline UUID. A new historical restore attempt is not required.
