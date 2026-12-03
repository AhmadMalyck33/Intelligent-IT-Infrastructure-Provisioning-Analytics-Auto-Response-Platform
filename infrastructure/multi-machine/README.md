# InfraSecure multi-machine lab

This is a separate Vagrant environment for adding Ubuntu targets without changing
the existing `infrastructure\Vagrantfile` or its `FYP-Linux-Target` VM. The
existing Ubuntu target remains `192.168.56.30`; new targets are named `target02`
onward and use `192.168.56.31` onward.

## Capacity and safety

- Each additional VM is configured with 1 GB RAM and 1 virtual CPU.
- The host was observed with about 3 GB RAM available. Do not run all targets
  simultaneously; start and verify one additional target at a time, then halt it
  before starting another. Recheck available host memory before each start.
- The address range is limited to `.31` through `.99`, below the VirtualBox
  DHCP pool observed for this lab (`.101` through `.254`). Check that each
  address is unused on the host-only network before first boot.
- The configuration does not create or start VMs. That only happens when you
  explicitly run `vagrant up`.

## Choose how many additional targets to define

In PowerShell, set the number of **additional** VMs. For five Ubuntu targets
total, including the existing target, use `4`:

Kali is separate from this count. If you mean five VMs total including Kali,
use `3` additional Ubuntu targets instead.

```powershell
$env:INFRASURE_ADDITIONAL_TARGETS = "4"
Set-Location C:\FYP\IT-Infrastructure-Platform\infrastructure\multi-machine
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
Set-Location C:\FYP\IT-Infrastructure-Platform
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\infrastructure\ansible\scripts\Generate-MultiLabInventory.ps1 -AdditionalTargets 4
```

The per-process execution-policy option does not change the system's policy.
The generated `infrastructure\ansible\inventory\multi_lab.ini` includes the
existing target and the requested additional target addresses. Use it with the
existing `prepare_ubuntu.yml` playbook from the Ansible controller.

New Vagrant guests use Vagrant-managed SSH keys by default. To allow the
existing Kali Ansible key to authenticate, make its **public** key available
on the Windows host, then set
`INFRASURE_ANSIBLE_PUBLIC_KEY_PATH` to that `.pub` file before the first
`vagrant up`. The Vagrant configuration adds that public key to the new guests;
the private key remains on Kali. If the public-key path is omitted, Vagrant
access still works, but Ansible access from Kali is not configured for the new
guests.

The existing Ansible inventory and Vagrant environment are intentionally left
unchanged.
