# Provisioning reliability status

## Implemented

- The multi-machine Vagrant configuration and Ansible playbook can describe
  multiple Ubuntu targets.
- The lab uses host-only addresses for target traffic and retains Vagrant's
  NAT interface for VM management. Splunk HEC is configured on the host at
  `192.168.56.1`.
- For new VMs, the Windows-host provisioner runs the Ansible baseline role
  through WSL using a temporary target inventory and the Vagrant-managed SSH
  key. A separately managed Kali inventory remains available for manual use.
- Linux journald forwarding is verified. Auditd telemetry is planned and
  unverified.
- `ProvisioningLog` stores an execution UUID, optional registered-system ID,
  machine, step, status, attempt number, safe message/error type, and timestamp.
- The additive Alembic revision `7e2a41c9b653` creates the log table, index,
  foreign key, and status/attempt constraints.
- `POST /api/provisioning-logs/` and `GET /api/provisioning-logs/` accept only
  loopback clients. The write endpoint validates fields and rejects obvious
  secret assignments. The results summary reports provisioning-log totals
  and status counts.
- `Invoke-InfraSecureProvision.ps1` checks VirtualBox, Vagrant, host-only
  networking, free project-drive disk, free physical memory, Vagrant
  configuration, and available lab addresses. It calculates a safe count
  using configurable per-VM resource budgets and reserves, then provisions
  only the safe subset of the requested count.
- Provisioning is opt-in with `-Provision`; it creates only unused
  `InfraSecure-targetNN` machines, applies the Ansible role through WSL,
  verifies VM identity, SSH hardening, and restricted test-account sudo,
  creates a powered-off `InfraSecure-Recovery-Baseline`, verifies its UUID,
  restarts the VM, and records the baseline UUID in `configuration_state`
  when registering the guest. The Ansible SSH connection pins the guest host
  key obtained through Vagrant SSH and uses a temporary private-key copy in
  WSL. Each step is recorded under one execution UUID.
- The Linux role disables password and keyboard-interactive SSH authentication
  and root login while preserving public-key authentication for `vagrant`.
  The `test` account is removed from the broad `sudo` group and receives only
  the documented SSH-service status command through a validated sudoers
  drop-in. The SSH-invalid-user scenario uses the `none` method and does not
  require any account to retain SSH password login.
- Registration retries include the real attempt number. If `vagrant up`
  fails, cleanup is attempted only when VirtualBox reports a UUID absent from
  the pre-start inventory; existing VM data is otherwise left untouched.
- The dashboard can destroy only VMs registered by this script. Before
  destruction, the API verifies the VirtualBox VM UUID against the registered
  `configuration_state["vm_uuid"]`, blocks while recovery or attack execution
  is running, and inventories retained `InfraSecure-Attack-Run-*` snapshots.
  The dry run reports the VM, UUID, evidence snapshots, and each preflight
  result without destroying anything; every check is written to
  `ProvisioningLog`. Retained evidence blocks destruction unless the request
  includes `force_discard_evidence=true` and the exact confirmation
  `DESTROY <machine> AND DISCARD RETAINED EVIDENCE`. Active recovery and attack
  runs cannot be overridden. Normal destruction requires `DESTROY <machine>`.
  VM inventory and historical records remain after destruction.

## Not yet verified

- WSL-based Ansible, guest SSH/sudo verification, and automatic baseline
  snapshot creation have not been exercised against a live VM. Ansible or
  verification failures prevent baseline creation; automatic rollback of
  all guest configuration changes is not implemented.
- The separate Kali/manual Ansible path is not orchestrated by the Windows
  provisioner. Its inventory and public-key setup do not by themselves prove
  that Ansible provisioning works from Kali.
- A previous `target03` was verified running in VirtualBox with guest SSH,
  hostname `infrasecure-target03`, and lab IP `192.168.56.32`. It was
  subsequently deleted through the dashboard at the user's request; deletion
  retains its system record and provisioning history. This verifies one local
  guest only, not 100-VM capacity or full Ansible/post-configuration health.

The current validation covers the backend API/model and migration path, not
all aspects of VM provisioning. The live development database has been upgraded
additively to revision `7e2a41c9b653`; its existing records were not reset.
The full migration chain, including an empty-schema downgrade/re-upgrade, was
also verified on a separate temporary PostgreSQL database, which was removed
after testing.
