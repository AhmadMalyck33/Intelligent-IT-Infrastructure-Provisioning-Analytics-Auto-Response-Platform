# Provisioning reliability status

## Implemented

- The multi-machine Vagrant configuration and Ansible playbook can describe
  multiple Ubuntu targets.
- `ProvisioningLog` stores an execution UUID, optional registered-system ID,
  machine, step, status, attempt number, safe message/error type, and timestamp.
- The additive Alembic revision `7e2a41c9b653` creates the log table, index,
  foreign key, and status/attempt constraints.
- `POST /api/provisioning-logs/` and `GET /api/provisioning-logs/` accept only
  loopback clients. The write endpoint validates fields and rejects obvious
  secret assignments. The results summary reports provisioning-log totals
  and status counts.

## Not yet implemented or verified

- No end-to-end provisioning orchestrator currently submits these log records.
- Comprehensive host/resource preflight, bounded retries, resume behavior,
  and a complete provision/configure/verify flow are not implemented.
- Windows has Vagrant but no `ansible-playbook` command or usable WSL
  distribution. Ansible is expected to be in the separate Kali VM, but no
  host-to-controller orchestration path is configured.
- No VM was created or provisioned as part of this change. Multi-machine
  provisioning and connectivity must not be reported as verified.

The current validation covers the backend API/model and migration path, not
actual VM provisioning. The live development database has been upgraded
additively to revision `7e2a41c9b653`; its existing records were not reset.
The full migration chain, including an empty-schema downgrade/re-upgrade, was
also verified on a separate temporary PostgreSQL database, which was removed
after testing.
