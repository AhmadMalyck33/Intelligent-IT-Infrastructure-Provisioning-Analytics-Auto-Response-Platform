import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (
    ROOT
    / "infrastructure"
    / "multi-machine"
    / "Invoke-InfraSecureProvision.ps1"
)


def test_provisioning_preflight_script_has_required_hard_stops() -> None:
    text = SCRIPT.read_text(encoding="utf-8")

    assert "VBoxManage" in text
    assert "Get-Command vagrant" in text
    assert "Win32_LogicalDisk" in text
    assert "Win32_OperatingSystem" in text
    assert "192.168.56" in text
    assert "validate" in text
    assert "if ($failures.Count -gt 0)" in text
    assert "exit 2" in text
    assert "$RequestedTargetCount" in text
    assert "$addressCapacity" in text
    assert "$diskCapacity" in text
    assert "$memoryCapacity" in text
    assert "$plannedCount" in text
    assert "Register-ManagedSystem" in text
    assert '"list", "vms"' in text
    assert '"list", "systemproperties"' in text
    assert "$virtualBoxMachineFolder" in text
    assert "Test-Path -LiteralPath $expectedVmDirectory" in text
    assert "$directoryConflicts" in text
    assert "Existing VM data was left untouched" in text
    assert "ReserveFreeMemoryGb" in text
    assert "ReserveFreeDiskGb" in text
    assert "$BackendUrl/health" in text
    assert "INFRASECURE_API_KEY" in text
    assert '"X-API-Key"' in text
    assert '@("ssh", $MachineName, "-c", "hostname")' in text
    assert "guest_verified" in text
    assert "vm_uuid" in text
    assert "memory_mb" in text
    assert "dashboard-registration" in text
    assert "[ValidateRange(1, 69)]" in text
    assert "Global\\InfraSecureProvision" in text
    assert "Assert-InfraSecureBackendUrl" in text
    assert "$passwordText.Length -lt 12" in text
    assert "-RegisterExisting" in text
    assert "Invoke-AnsibleConfiguration" in text
    assert "WSL Ansible controller" in text
    assert "New-RecoveryBaselineSnapshot" in text
    assert "recovery_baseline_snapshot_uuid" in text
    assert "Test-InfraSecureVmCreatedThisRun" in text
    assert "Resolve-InfraSecureManagedSystem" in text
    assert "elseif (-not $RegisterExisting)" not in text
    assert '@("destroy", "-f", $machineName)' in text
    assert "-Attempt $attempt" in text
    assert "provisioning-logs/reconcile" in text
    assert '"vm-resume"' in text
    assert "activeProvisioningStages" in text
    assert "Invoke-InfraSecureNativeCommand" in text
    assert "-TimeoutSeconds 1800" in text
    assert "CleanupSkippedAfterTimeout" in text


def test_provisioning_preflight_is_explicitly_selected_and_logged() -> None:
    text = SCRIPT.read_text(encoding="utf-8")

    assert "[switch]$Provision" in text
    assert '@("up", $machineName)' in text
    assert '"vm-verification"' in text
    assert "/api/provisioning-logs/" in text
    assert "[guid]::NewGuid()" in text


def test_new_vm_test_password_is_prompted_and_not_embedded() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    vagrantfile = (
        ROOT / "infrastructure" / "multi-machine" / "Vagrantfile"
    ).read_text(encoding="utf-8")

    assert '-AsSecureString' in text
    assert 'test:$passwordText' in text
    assert 'test_user_password_set' in text
    helper_text = (
        ROOT
        / "infrastructure"
        / "multi-machine"
        / "ProvisioningHelpers.psm1"
    ).read_text(encoding="utf-8")
    assert '$startInfo.RedirectStandardError = $true' in helper_text
    assert '$startInfo.RedirectStandardOutput = $true' in helper_text
    assert '$process.StandardInput.NewLine = "`n"' in helper_text
    assert '& $Executable @Arguments' not in text
    assert 'useradd --create-home --user-group --shell /bin/bash test' in vagrantfile
    assert 'gpasswd --delete test sudo' in vagrantfile
    assert 'usermod --append --groups sudo test' not in vagrantfile
    assert 'PasswordAuthentication no' not in vagrantfile
    assert 'test:test' not in text
    assert 'test:test' not in vagrantfile


def test_vagrantfiles_and_provisioner_use_shared_pinned_box_metadata() -> None:
    box_config = json.loads(
        (ROOT / "infrastructure" / "box.json").read_text(encoding="utf-8")
    )
    checksum = box_config["checksum"]
    assert isinstance(box_config["name"], str) and box_config["name"]
    assert isinstance(box_config["version"], str) and box_config["version"]
    assert box_config["architecture"] == "amd64"
    assert box_config["checksum_type"] == "sha256"
    assert re.fullmatch(r"[0-9a-f]{64}", checksum)

    vagrantfiles = (
        ROOT / "infrastructure" / "Vagrantfile",
        ROOT / "infrastructure" / "multi-machine" / "Vagrantfile",
    )
    for path in vagrantfiles:
        text = path.read_text(encoding="utf-8")
        assert 'File.read' in text and "box.json" in text
        assert "box_download_checksum" in text
        assert "box_download_checksum_type" in text
        assert "box_architecture" in text

    assert "$boxConfig.name" in SCRIPT.read_text(encoding="utf-8")


def test_ansible_guest_verification_precedes_baseline_snapshot_and_registration():
    text = SCRIPT.read_text(encoding="utf-8")
    ansible_step = text.index(
        'Add-ProvisioningLog $machineName "ansible-configuration" "started"'
    )
    guest_verification = text.index(
        'Add-ProvisioningLog $machineName "vm-verification" "started"',
        ansible_step,
    )
    snapshot_step = text.index(
        'Add-ProvisioningLog $machineName "recovery-baseline" "started"',
        guest_verification,
    )
    registration = text.index(
        "$systemId = Register-ManagedSystem",
        snapshot_step,
    )

    assert ansible_step < guest_verification < snapshot_step < registration
    assert '@("halt", $MachineName)' in text
    assert '"take"' in text
    assert '@("up", $MachineName, "--no-provision")' in text
    assert 'recovery_baseline_snapshot_uuid' in text
    assert 'install -m 0600 -- "$source_key"' in text
    assert 'trap \'rm -rf -- "$work_dir"\' EXIT' in text
    assert 'StrictHostKeyChecking=yes' in text
    assert 'StrictHostKeyChecking=accept-new' not in text
    assert "Test-InfraSecureVmResumableState" in text
    register_existing = text.index(
        "if ($RegisterExisting) {",
        text.index('Add-ProvisioningLog $logHost "preflight" "succeeded"'),
    )
    baseline_creation = text.index(
        'Add-ProvisioningLog $machineName "recovery-baseline" "started"',
        register_existing,
    )
    existing_registration = text.index(
        "$systemId = Register-ManagedSystem",
        register_existing,
    )
    assert baseline_creation < existing_registration
