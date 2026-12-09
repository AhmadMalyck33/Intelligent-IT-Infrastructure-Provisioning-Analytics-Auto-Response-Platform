# InfraSecure multi-machine lab

This is a separate Vagrant environment for adding Ubuntu targets without
changing the existing `infrastructure\Vagrantfile` or its `FYP-Linux-Target`
VM. Ubuntu targets use `192.168.56.0/24` on the host-only network; Vagrant's
default NAT interface is retained for VM management. The existing Ubuntu
target remains `192.168.56.30`; new targets are named `target02` onward and
use `192.168.56.31` onward. This network arrangement is not air-gapped.

Splunk runs on the host and the configured HEC endpoint uses
`192.168.56.1`. Kali is the Ansible controller. The inventory reads the
private-key path from the `INFRASURE_ANSIBLE_PRIVATE_KEY_PATH` environment
variable on that controller. End-to-end Ansible provisioning from Kali is
not verified.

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

Ask for up to 100 additional targets, and see the safe subset without
starting VMs:

```powershell
.\infrastructure\multi-machine\Invoke-InfraSecureProvision.ps1 `
  -RequestedTargetCount 100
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
managed after successful dashboard registration.
If registration fails after VM creation, the VM is left running and the
failure response is logged; register or reconcile it before using Dashboard
VM deletion.

## Test account and access

Every new guest is provisioned with a separate `test` account in the `sudo`
group. During provisioning, PowerShell asks for and confirms a password with
hidden input. The password is sent to the guest over Vagrant SSH, but is never
printed, logged, or saved in the repository or database. A short password such
as `test` is easy to guess; use a unique passphrase if possible.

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
text login too. Type `exit` to return to the `vagrant` shell; type it again to
return to Windows PowerShell.

If the VirtualBox login rejects the password, return to a Vagrant SSH session
and reset it from the `vagrant` account:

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
password in that window. After boot, guest-network, and account verification,
the provisioner registers the VM and writes its steps to Provisioning Activity.
Refresh the dashboard to see the managed VM. The Flask backend must be running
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

Kali, the Ansible controller, is separate from this count. If you mean five
VMs total including Kali, use `3` additional Ubuntu targets instead.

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

## Ansible inventory

Generate a separate inventory without changing the existing `lab.ini`:

```powershell
Set-Location '<REPO_ROOT>'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\infrastructure\ansible\scripts\Generate-MultiLabInventory.ps1 -AdditionalTargets 4
```

The per-process execution-policy option does not change the system's policy.
The generated `infrastructure\ansible\inventory\multi_lab.ini` includes the
existing target and the requested additional target addresses. Use it with the
existing `prepare_ubuntu.yml` playbook from the Ansible controller.

New Vagrant guests use Vagrant-managed SSH keys by default. To allow the
Ansible controller's key to authenticate, set
`INFRASURE_ANSIBLE_PRIVATE_KEY_PATH` on Kali to the private-key path used by
the inventory, for example:

```bash
export INFRASURE_ANSIBLE_PRIVATE_KEY_PATH="<PATH_TO_PRIVATE_KEY>"
```

Also make its **public** key available on the Windows host, then set
`INFRASURE_ANSIBLE_PUBLIC_KEY_PATH` to that `.pub` file before the first
`vagrant up`. The Vagrant configuration adds that public key to the new guests;
the private key remains on the Ansible controller. If the public-key path is
omitted, Vagrant access still works, but Ansible access from Kali is not
configured for the new guests.

The inventory's target addresses and Vagrant environment are unchanged; its
SSH key path is configured through the controller environment variable above.
The script creates Vagrant guests but does not yet configure them through
Ansible. Windows guests and Sysmon telemetry are not implemented.
