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
    assert " list vms " in text
    assert "list systemproperties" in text
    assert "$virtualBoxMachineFolder" in text
    assert "Test-Path -LiteralPath $expectedVmDirectory" in text
    assert "$directoryConflicts" in text
    assert "Existing VM data was left untouched" in text
    assert "ReserveFreeMemoryGb" in text
    assert "ReserveFreeDiskGb" in text
    assert "$BackendUrl/health" in text
    assert "INFRASECURE_API_KEY" in text
    assert '"X-API-Key"' in text
    assert '("ssh", $machineName, "-c", "hostname")' in text
    assert "guest_verified" in text
    assert "vm_uuid" in text
    assert "memory_mb" in text
    assert "dashboard-registration" in text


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
    assert '$process.StandardInput.NewLine = "`n"' in text
    assert '$processInfo.RedirectStandardError = $true' in text
    assert '$processInfo.RedirectStandardOutput = $true' in text
    assert '& $Executable @Arguments' not in text
    assert 'useradd --create-home --user-group --shell /bin/bash test' in vagrantfile
    assert 'test:test' not in text
    assert 'test:test' not in vagrantfile
