# InfraSecure multi-machine lab

This is a separate Vagrant environment for adding Ubuntu targets without
changing the existing `infrastructure\Vagrantfile` or its `FYP-Linux-Target`
VM. Ubuntu targets use `192.168.56.0/24` on the host-only network; Vagrant's
default NAT interface is retained for VM management. The existing Ubuntu
target remains `192.168.56.30`; new targets are named `target02` onward and
use `192.168.56.31` onward. This network arrangement is not air-gapped.

Splunk runs on the host and the configured HEC endpoint uses
`192.168.56.1`. New targets are configured by Ansible running in WSL on the
Windows VirtualBox host. The provisioning script uses the target's
Vagrant-managed SSH key and a temporary, single-target inventory.

Both Vagrantfiles disable synced folders: guests do not receive a mount of the
project tree or any directory containing the backend `.env`. The multi-machine
Vagrant configuration transfers only the selected Ansible public key, then
installs it into the guest and removes the temporary copy. Ansible role files
are read from the controller and transferred individually by the role's
`copy`/`template` tasks; no guest-side step reads the repository path.
Existing guests must be reloaded with the updated Vagrant configuration before
they are treated as protected; changing the Vagrantfile alone does not detach a
folder already mounted in a running VM. Both Vagrantfiles and the PowerShell
provisioner read the pinned box name, version and SHA-256 checksum from
`infrastructure/box.json`. Update `provisioner.sha256` whenever the host-side
PowerShell provisioner is intentionally changed.

## Capacity-aware provisioning

Each additional VM is configured with 1 GB RAM and 1 virtual CPU. The
provisioning script checks free physical RAM, free disk on the project drive,
the existing InfraSecure VM count, and the `.31` through `.99` address range.
It retains 1 GB free RAM and 15 GB free disk by default, budgeting 1 GB RAM
and 15 GB disk per new VM. These are conservative planning budgets, not
guaranteed guest disk consumption.

The script provisions only the safe subset of the requested count and reports
how many were not started, including the RAM, disk, or address limit. It never
starts every defined target implicitly. With insufficient resources for even
one VM, it stops before `vagrant up`.

Run a preflight only:

```powershell
Set-Location '<REPO_ROOT>'
.\infrastructure\multi-machine\Invoke-InfraSecureProvision.ps1 `
  -RequestedTargetCount 1
```

Ask for up to 69 additional targets, and see the safe subset without
starting VMs:

```powershell
.\infrastructure\multi-machine\Invoke-InfraSecureProvision.ps1 `
  -RequestedTargetCount 69
```

Create the capacity-safe subset after reviewing the printed plan:

```powershell
.\infrastructure\multi-machine\Invoke-InfraSecureProvision.ps1 `
  -RequestedTargetCount 1 -Provision
```

The script checks VirtualBox, `VBoxManage`, the host-only network, Vagrant
configuration, target addresses, and resource capacity before starting any
VM. It starts only selected unused `InfraSecure-targetNN` machines. If the
backend is running, each preflight, create, verification, and dashboard
registration step is written to provisioning logs. Verified VMs are marked as
managed after successful dashboard registration. The backend URL is restricted
to `http://127.0.0.1:<port>` or `http://localhost:<port>`. A machine-wide mutex
prevents concurrent provisioner runs. If `vagrant up` fails, the script only
destroys that selected slot when VirtualBox reports a UUID absent from the
pre-start inventory; otherwise it leaves existing data untouched.
PowerShell applies bounded timeouts to Vagrant, VirtualBox, and WSL/Ansible
processes. A timed-out Vagrant create is treated as an uncertain partial
operation and automatic cleanup is skipped; for other Vagrant failures cleanup
is attempted only when the VM UUID proves this run created it. A later run
reconciles old `started` stage records as interrupted failures, rather than
displaying them as completed.

To register an existing VM without creating or starting one, use:

```powershell
.\infrastructure\multi-machine\Invoke-InfraSecureProvision.ps1 `
  -RequestedTargetCount 1 -RegisterExisting
```

Only VMs that pass VirtualBox, Vagrant, guest identity, network, SSH policy,
and test-account checks are registered. A verified recovery baseline is
created if one is missing. Dashboard registration retries up to three times
with backoff; the attempt number is included in each log record. Existing
system records must match the verified VM UUID and be unambiguous; a different
UUID or duplicate machine record is reported instead of being overwritten.

To resume a VM that this provisioner created but did not finish configuring,
name that existing VM explicitly:

```powershell
.\infrastructure\multi-machine\Invoke-InfraSecureProvision.ps1 `
  -CompleteExistingTarget target06
```

This mode never creates a VM and requires the selected VM to be unregistered.
It verifies the VirtualBox and Vagrant state agree, then resumes only an
allowlisted VM in the matching `poweroff` or `saved` state using
`vagrant up --no-provision`; it confirms the same UUID is running before
applying Ansible. Running VMs continue without a restart. The script then
verifies the guest, creates a missing recovery baseline or verifies and reuses
an existing one, and registers that same VM. Creating a missing baseline
includes a controlled halt and restart. Unsupported or mismatched states are
left untouched and reported for manual inspection.

## SSH access and the test account

The Ansible role installs `/etc/ssh/sshd_config.d/00-infrasecure-auth.conf`
with `PasswordAuthentication no`, `KbdInteractiveAuthentication no`,
`PermitRootLogin no`, and `PubkeyAuthentication yes`. It validates the
candidate drop-in, then runs `sshd -t` against the effective configuration
before reloading SSH. Vagrant and Ansible continue to use key authentication
for `vagrant`.

Every new guest has a separate `test` account, but it is not in the broad
`sudo` group. Its validated sudoers drop-in permits only
`/usr/bin/systemctl is-active ssh` as root. The provisioner verifies that this
command works and unrelated sudo commands are denied.

PowerShell asks for and confirms the `test` account password with hidden
input. The password is sent over Vagrant SSH, but is never printed, logged, or
saved in the repository or database. Passwords shorter than 12 characters
are rejected; use a unique passphrase. The password is for the local VM
console and `su` only; no account needs SSH password login for the
SSH-invalid-user scenario. That scenario requests the `none` SSH
authentication method for a generated username that does not exist.

Create a VM from **Windows PowerShell** at the project root:

```powershell
Set-Location '<REPO_ROOT>'
.\infrastructure\multi-machine\Invoke-InfraSecureProvision.ps1 `
  -RequestedTargetCount 1 -Provision
```

The script prints the machine name it created and prompts you to set the
password for its `test` account. Keep the password in your own viva notes or
password manager. To connect from **Windows PowerShell**, go to the
multi-machine folder and set the target count needed for that name (`2` for
`target03`, `3` for `target04`):

```powershell
Set-Location '<REPO_ROOT>\infrastructure\multi-machine'
$env:INFRASURE_ADDITIONAL_TARGETS = "2"
vagrant ssh target03
```

After `vagrant ssh`, the prompt is a **Linux shell inside the VM**
(`vagrant@infrasecure-target03:~$`). Run Linux commands there, not PowerShell
commands. The password has already been set by the local provisioning prompt.
Test it by switching to the `test` account:

```bash
su - test
whoami
```

`su` asks for the password you entered during provisioning, and `whoami`
should print `test`. Use username `test` and that password at the VirtualBox
text login too. SSH password authentication remains disabled. Type `exit` to
return to the `vagrant` shell; type it again to return to Windows PowerShell.

If the VirtualBox console login rejects the password, return to a Vagrant SSH
session and reset it from the `vagrant` account:

```bash
sudo passwd test
su - test
whoami
```

Enter and confirm a new password at the `passwd` prompts. The `su` check
should accept it and `whoami` should print `test` before trying the console
login again.

## Dashboard VM creation and deletion

On the Infrastructure page, **Create one VM** opens the existing provisioner
in a separate PowerShell window on the Windows host. It runs the same capacity
preflight as the command-line workflow, then prompts for the test-account
password in that window. After boot, Ansible configuration, guest/security
verification, and verified baseline snapshot creation, the provisioner
registers the VM and writes its steps to Provisioning Activity. Refresh the
dashboard to see the managed VM. The Flask backend must be running
in the interactive Windows user session that owns VirtualBox; this dashboard
action is unavailable when the backend runs in Linux/WSL or as a Windows
service.

Only VMs created and registered by this provisioner show a **Destroy VM**
button in Infrastructure. The dashboard asks for the exact text `DESTROY
targetNN`. This permanently removes that VM and its virtual disk; the system
inventory and historical records are retained and marked destroyed. Manually
registered systems and existing unmarked VMs cannot be destroyed from this
control. Dashboard creation requests are rate-limited. Do not run the dashboard
and PowerShell provisioning workflows simultaneously.

## Choose how many additional targets to define

In PowerShell, set the number of **additional** VMs. For five Ubuntu targets
total, including the existing target, use `4`:

Kali, if used as a separate lab VM, is not included in this count.

```powershell
$env:INFRASURE_ADDITIONAL_TARGETS = "4"
Set-Location '<REPO_ROOT>\infrastructure\multi-machine'
vagrant validate
```

`vagrant validate` checks the configuration and does not create a VM. To create
one selected machine later, use its name explicitly, for example:

```powershell
vagrant up target02
vagrant status target02
vagrant halt target02
```

Avoid bare `vagrant up` after defining multiple targets; it starts every
defined target. The machine count must be between 1 and 69. The variable is
specific to this PowerShell session.

## Ansible configuration and inventory

Install the prerequisites in the default WSL distribution:

```bash
sudo apt update
sudo apt install -y ansible openssh-client python3
```

During `-Provision`, the Windows-host script runs
`infrastructure/ansible/playbooks/prepare_ubuntu.yml` against only the new
target. It copies the Vagrant-managed private key into a mode-0600 temporary
WSL directory, pins the guest's SSH host key obtained over Vagrant SSH, uses a
temporary inventory and known-hosts file, then removes the temporary
directory. Ansible must complete and the guest's identity, SSH policy, and
restricted sudo must verify before the baseline snapshot is created.

The provisioner refuses to overwrite an existing
`InfraSecure-Recovery-Baseline` snapshot. It halts the verified VM, takes and
verifies the snapshot, records its UUID in the system's
`configuration_state`, then starts and verifies the VM again. If Ansible or
guest verification fails, no baseline is created.

Generate a separate inventory without changing the existing `lab.ini`:

```powershell
Set-Location '<REPO_ROOT>'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\infrastructure\ansible\scripts\Generate-MultiLabInventory.ps1 -AdditionalTargets 4
```

The per-process execution-policy option does not change the system's policy.
The generated `infrastructure\ansible\inventory\multi_lab.ini` includes the
existing target and the requested additional target addresses for manual
Ansible use.

For a separate Kali/manual controller, to allow its key to authenticate, set
`INFRASURE_ANSIBLE_PRIVATE_KEY_PATH` on Kali to the private-key path used by
the inventory, for example:

```bash
export INFRASURE_ANSIBLE_PRIVATE_KEY_PATH="<PATH_TO_PRIVATE_KEY>"
```

Also make its **public** key available on the Windows host, then set
`INFRASURE_ANSIBLE_PUBLIC_KEY_PATH` to that `.pub` file before the first
`vagrant up`. The Vagrant configuration adds that public key to the new guests;
the private key remains on the Ansible controller. The automatic WSL
provisioning path uses the Vagrant-managed key instead.

Windows guests and Sysmon telemetry are not implemented.
