# Provisioning reliability status

## Implemented

- The multi-machine Vagrant configuration and Ansible playbook can describe
  multiple Ubuntu targets.
- The lab uses host-only addresses for target traffic and retains Vagrant's
  NAT interface for VM management. Splunk HEC is configured on the host at
  `192.168.56.1`.
- The Ansible inventory points to the Kali controller's SSH key path.
  End-to-end provisioning from Kali has not been verified.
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
  `InfraSecure-targetNN` machines, verifies VirtualBox and guest SSH details,
  registers the guests in the dashboard, and records each step under one
  execution UUID. Registration errors include the API response in the failure
  log; an already-created VM is left running for manual reconciliation.
- The dashboard can destroy only VMs registered by this script and requires
  exact per-machine confirmation. VM inventory and historical records remain
  after destruction.

## Not yet implemented or verified

- Bounded retry, resume, Ansible guest configuration, and full post-Ansible
  health verification are not implemented in this script.
- The host-to-Kali orchestration path is not configured. The inventory and
  public-key setup do not by themselves prove that Ansible provisioning works.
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
