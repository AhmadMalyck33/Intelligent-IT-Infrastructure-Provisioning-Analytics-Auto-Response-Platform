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

These behaviors have unit-test coverage with mocked Vagrant/VirtualBox
commands, including setup and restoration failure cases. They have **not**
been verified live as an automatic per-simulation workflow in this code
revision. That is distinct from the explicitly approved manual `target02`
restore documented below, which has live guest-verification evidence.
Fallback reprovisioning is not implemented.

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
accepts system 5, the verified snapshot name, and this exact confirmation:

```text
RESTORE InfraSecure-target02 FROM InfraSecure-Recovery-Baseline
```

If invoked after explicit approval, the workflow boots the existing VM without
provisioning, creates a harmless persistent marker, halts it, restores the
named snapshot, boots it again, verifies the guest hostname/IP and Vagrant SSH
commands, verifies that the marker disappeared, and halts the VM. The
host-only TCP/22 probe is not required because Vagrant SSH uses the VM's
forwarded management path. It records each result; a database record by itself
is not treated as proof.

The endpoint must not be invoked until the user separately approves restoring
this exact VM and snapshot. The approved restore verified:

1. The VM was powered off and the named snapshot existed.
2. The exact confirmation phrase and a loopback API client were required.
3. Only that snapshot was restored. Marker removal, hostname, private IP,
   Vagrant SSH access, and powered-off cleanup were verified.

Recovery has been **executed and guest-verified** in the isolated lab.
Record 2 is `completed`, with the original host-only probe timeout retained
for audit context. A new restore attempt is not required.
