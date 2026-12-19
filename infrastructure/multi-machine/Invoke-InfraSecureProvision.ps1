[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(1, 69)]
    [int]$RequestedTargetCount = 1,

    [ValidateRange(1, 100)]
    [int]$MemoryPerVmGb = 1,

    [ValidateRange(1, 1024)]
    [int]$DiskBudgetPerVmGb = 15,

    [ValidateRange(1, 512)]
    [int]$ReserveFreeMemoryGb = 1,

    [ValidateRange(1, 2048)]
    [int]$ReserveFreeDiskGb = 15,

    [switch]$Provision,

    [switch]$RegisterExisting,

    [ValidatePattern('\Atarget(?:0[2-9]|[1-6][0-9]|70)\z')]
    [string]$CompleteExistingTarget,

    [string]$BackendUrl = "http://127.0.0.1:5001"
)

$ErrorActionPreference = "Stop"
$scriptRoot = $PSScriptRoot
Import-Module -Name (Join-Path $scriptRoot "ProvisioningHelpers.psm1") -Force
$BackendUrl = Assert-InfraSecureBackendUrl -BackendUrl $BackendUrl
$completeExistingTargetRequested = -not [string]::IsNullOrWhiteSpace(
    $CompleteExistingTarget
)
if (
    ($Provision -and ($RegisterExisting -or $completeExistingTargetRequested)) -or
    ($RegisterExisting -and $completeExistingTargetRequested)
) {
    throw "Choose only one of -Provision, -RegisterExisting, or -CompleteExistingTarget."
}
if ($completeExistingTargetRequested -and $RequestedTargetCount -ne 1) {
    throw "-CompleteExistingTarget operates on exactly one named VM."
}
$existingVmWorkflow = $RegisterExisting -or $completeExistingTargetRequested

$boxConfigPath = Join-Path (Split-Path $scriptRoot -Parent) "box.json"
try {
    $boxConfig = Get-Content -LiteralPath $boxConfigPath -Raw |
        ConvertFrom-Json
} catch {
    throw "Could not read the shared infrastructure box configuration."
}
if (
    [string]::IsNullOrWhiteSpace([string]$boxConfig.name) -or
    [string]::IsNullOrWhiteSpace([string]$boxConfig.version) -or
    $boxConfig.architecture -ne "amd64" -or
    $boxConfig.checksum_type -ne "sha256" -or
    [string]$boxConfig.checksum -notmatch "\A[0-9a-fA-F]{64}\z"
) {
    throw "infrastructure/box.json must contain a box name, version and SHA-256 checksum."
}

$apiKey = $env:INFRASECURE_API_KEY
if ([string]::IsNullOrWhiteSpace($apiKey)) {
    throw "Set INFRASECURE_API_KEY before running the provisioner."
}
$apiHeaders = @{ "X-API-Key" = $apiKey }
$executionId = [guid]::NewGuid().ToString()
$checks = [System.Collections.Generic.List[object]]::new()
$failures = [System.Collections.Generic.List[string]]::new()
$pendingLogFailures = [System.Collections.Generic.List[string]]::new()
$activeProvisioningStages = @{}
$maximumTargets = 69
$memoryPerVmMb = $MemoryPerVmGb * 1024
$virtualBoxMachineFolder = $null
$directoryConflicts = @()

function Get-RequestErrorMessage {
    param([System.Management.Automation.ErrorRecord]$ErrorRecord)

    $detail = $ErrorRecord.ErrorDetails.Message
    if ([string]::IsNullOrWhiteSpace($detail)) {
        $detail = $ErrorRecord.Exception.Message
    }

    $response = $ErrorRecord.Exception.Response
    if (
        [string]::IsNullOrWhiteSpace($ErrorRecord.ErrorDetails.Message) -and
        $null -ne $response
    ) {
        $stream = $response.GetResponseStream()
        if ($null -ne $stream) {
            $reader = [System.IO.StreamReader]::new($stream)
            try {
                $responseBody = $reader.ReadToEnd()
                if (-not [string]::IsNullOrWhiteSpace($responseBody)) {
                    $detail = "$detail; API response: $responseBody"
                }
            } finally {
                $reader.Dispose()
            }
        }
    }

    return $detail
}

function ConvertTo-PlainText {
    param([System.Security.SecureString]$SecureString)

    $pointer = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR(
        $SecureString
    )
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR(
            $pointer
        )
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}

function Add-ProvisioningLog {
    param(
        [string]$MachineName,
        [string]$Step,
        [string]$Status,
        [string]$Message,
        [string]$ErrorType,
        [int]$SystemId = 0,
        [int]$Attempt = 1
    )

    $bodyObject = [ordered]@{
        execution_id = $executionId
        machine_name = $MachineName
        step_name = $Step
        status = $Status
        attempt = $Attempt
        message = $Message
    }
    if (-not [string]::IsNullOrWhiteSpace($ErrorType)) {
        $bodyObject["error_type"] = $ErrorType
    }
    if ($SystemId -gt 0) {
        $bodyObject["system_id"] = $SystemId
    }

    $stageKey = "$MachineName|$Step|$Attempt"
    if ($Status -eq "started") {
        $activeProvisioningStages[$stageKey] = [PSCustomObject]@{
            MachineName = $MachineName
            Step = $Step
            Attempt = $Attempt
        }
    } else {
        [void]$activeProvisioningStages.Remove($stageKey)
    }

    $webClient = $null
    try {
        $webClient = [System.Net.WebClient]::new()
        $webClient.Headers["Content-Type"] = "application/json"
        $webClient.Headers["X-API-Key"] = $apiKey
        $webClient.Encoding = [System.Text.Encoding]::UTF8
        $body = $bodyObject | ConvertTo-Json -Compress
        [void]$webClient.UploadString(
            "$BackendUrl/api/provisioning-logs/",
            "POST",
            $body
        )
    } catch {
        [void]$pendingLogFailures.Add(
            "Could not persist step '$Step' for ${MachineName}: $(Get-RequestErrorMessage $_)"
        )
    } finally {
        if ($null -ne $webClient) {
            $webClient.Dispose()
        }
    }
}

function Record-Check {
    param(
        [string]$Name,
        [bool]$Passed,
        [string]$Detail
    )

    [void]$checks.Add([PSCustomObject]@{
        name = $Name
        passed = $Passed
        detail = $Detail
    })
    if (-not $Passed) {
        [void]$failures.Add("$Name - $Detail")
    }
}

function Invoke-Vagrant {
    param(
        [string]$Executable,
        [string[]]$Arguments,
        [int]$AdditionalTargets,
        [string]$StandardInput
    )

    $oldAdditionalTargets = $env:INFRASURE_ADDITIONAL_TARGETS
    $env:INFRASURE_ADDITIONAL_TARGETS = [string]$AdditionalTargets
    try {
        $operation = $Arguments[0]
        $timeoutSeconds = switch ($operation) {
            "up" { 900; break }
            "destroy" { 600; break }
            "halt" { 180; break }
            "ssh" { 120; break }
            default { 60 }
        }
        $nativeArguments = @{
            Executable = $Executable
            Arguments = $Arguments
            WorkingDirectory = $scriptRoot
            TimeoutSeconds = $timeoutSeconds
        }
        if ($PSBoundParameters.ContainsKey("StandardInput")) {
            $nativeArguments["StandardInput"] = $StandardInput
        }
        return Invoke-InfraSecureNativeCommand @nativeArguments
    } finally {
        if ($null -eq $oldAdditionalTargets) {
            Remove-Item Env:INFRASURE_ADDITIONAL_TARGETS -ErrorAction SilentlyContinue
        } else {
            $env:INFRASURE_ADDITIONAL_TARGETS = $oldAdditionalTargets
        }
    }
}

function ConvertTo-WslPath {
    param(
        [string]$WslExecutable,
        [string]$WindowsPath
    )

    $result = Invoke-InfraSecureNativeCommand `
        -Executable $WslExecutable `
        -Arguments @("--exec", "wslpath", "-a", $WindowsPath) `
        -TimeoutSeconds 30 `
        -WorkingDirectory $scriptRoot
    if ($result.ExitCode -ne 0) {
        throw "WSL could not resolve a required local path."
    }
    return $result.Output
}

function Invoke-AnsibleConfiguration {
    param(
        [string]$WslExecutable,
        [string]$VagrantExecutable,
        [string]$MachineName,
        [int]$MachineNumber
    )

    $ansibleDirectory = Join-Path `
        (Split-Path $scriptRoot -Parent) `
        "ansible"
    $privateKeyPath = Join-Path `
        $scriptRoot `
        ".vagrant\machines\$MachineName\virtualbox\private_key"
    if (-not (Test-Path -LiteralPath $privateKeyPath -PathType Leaf)) {
        throw "The Vagrant-managed SSH key for $MachineName was not found."
    }
    $hostKeyResult = Invoke-Vagrant $VagrantExecutable `
        @(
            "ssh",
            $MachineName,
            "-c",
            "cat /etc/ssh/ssh_host_ed25519_key.pub"
        ) ($MachineNumber - 1)
    if (
        $hostKeyResult.ExitCode -ne 0 -or
        $hostKeyResult.Output -notmatch
            '\A(ssh-ed25519)\s+([A-Za-z0-9+/]+={0,2})(?:\s.*)?\z'
    ) {
        throw "The SSH host key for $MachineName could not be verified."
    }
    $hostPublicKey = "$($Matches[1]) $($Matches[2])"

    $wslAnsibleDirectory = ConvertTo-WslPath `
        $WslExecutable $ansibleDirectory
    $wslPrivateKeyPath = ConvertTo-WslPath `
        $WslExecutable $privateKeyPath
    $guestIpAddress = "192.168.56.$(29 + $MachineNumber)"
    $hostPublicKeyLiteral = "'" + $hostPublicKey.Replace("'", "'\''") + "'"

    $wslScript = @'
set -euo pipefail
ansible_dir=__ANSIBLE_DIRECTORY__
source_key=__PRIVATE_KEY__
machine_name=__MACHINE_NAME__
guest_ip=__GUEST_IP__
host_public_key=__HOST_PUBLIC_KEY__
work_dir="$(mktemp -d)"
trap 'rm -rf -- "$work_dir"' EXIT
umask 077
install -m 0600 -- "$source_key" "$work_dir/vagrant_key"
printf '%s %s\n' "$guest_ip" "$host_public_key" > "$work_dir/known_hosts"
cat > "$work_dir/inventory.ini" <<EOF
[linux_targets]
$machine_name ansible_host=$guest_ip ansible_user=vagrant ansible_python_interpreter=/usr/bin/python3 ansible_ssh_private_key_file=$work_dir/vagrant_key ansible_ssh_common_args='-o StrictHostKeyChecking=yes -o UserKnownHostsFile=$work_dir/known_hosts'
EOF
cd "$ansible_dir"
ANSIBLE_CONFIG="$ansible_dir/ansible.cfg" ansible-playbook --inventory "$work_dir/inventory.ini" "$ansible_dir/playbooks/prepare_ubuntu.yml" --limit "$machine_name"
'@
    $wslScript = $wslScript.Replace(
        "__ANSIBLE_DIRECTORY__",
        "'" + $wslAnsibleDirectory.Replace("'", "'\''") + "'"
    ).Replace(
        "__PRIVATE_KEY__",
        "'" + $wslPrivateKeyPath.Replace("'", "'\''") + "'"
    ).Replace(
        "__MACHINE_NAME__",
        $MachineName
    ).Replace(
        "__GUEST_IP__",
        $guestIpAddress
    ).Replace(
        "__HOST_PUBLIC_KEY__",
        $hostPublicKeyLiteral
    )
    $wslScript = $wslScript.Replace("`r`n", "`n")
    $encodedScript = [Convert]::ToBase64String(
        [System.Text.Encoding]::UTF8.GetBytes($wslScript)
    )
    $ansibleResult = Invoke-InfraSecureNativeCommand `
        -Executable $WslExecutable `
        -Arguments @(
            "--exec",
            "bash",
            "-lc",
            "printf '%s' '$encodedScript' | base64 --decode | bash"
        ) `
        -TimeoutSeconds 1800 `
        -WorkingDirectory $scriptRoot
    if ($ansibleResult.ExitCode -ne 0) {
        $diagnostic = (
            $ansibleResult.Output -split "\r?\n" |
                Select-Object -Last 25
        ) -join "`n"
        throw (
            "Ansible configuration failed for $MachineName " +
            "(exit code $($ansibleResult.ExitCode)).`n$diagnostic"
        )
    }
}

function Get-VBoxMachineUuidMap {
    param([string]$Executable)

    $result = Invoke-InfraSecureNativeCommand `
        -Executable $Executable `
        -Arguments @("list", "vms") `
        -TimeoutSeconds 30 `
        -WorkingDirectory $scriptRoot
    if ($result.ExitCode -ne 0) {
        throw "VBoxManage could not list VMs to verify cleanup ownership."
    }

    $machineUuids = @{}
    foreach ($line in ($result.Output -split "\r?\n")) {
        if (
            [string]$line -match
                '^"([^"]+)"\s+\{([0-9a-fA-F-]{36})\}\s*$'
        ) {
            $machineUuids[$Matches[1]] = $Matches[2].ToLowerInvariant()
        }
    }
    return $machineUuids
}

function Register-ManagedSystem {
    param(
        [string]$MachineName,
        [int]$MachineNumber,
        [object]$VMDetails
    )

    $ipAddress = "192.168.56.$(29 + $MachineNumber)"
    $systemBody = @{
        name = "InfraSecure-$MachineName"
        hostname = "infrasecure-$MachineName"
        ip_address = $ipAddress
        os_type = "Ubuntu 24.04"
        environment = "lab"
        status = $VMDetails.system_status
        configuration_state = @{
            managed_by = "infrasecure-provisioner"
            vagrant_machine = $MachineName
            virtual_machine_state = $VMDetails.virtual_machine_state
            provider = "virtualbox"
            vm_uuid = $VMDetails.uuid
            vm_state = $VMDetails.vbox_state
            memory_mb = $VMDetails.memory_mb
            cpu_count = $VMDetails.cpu_count
            disk_budget_gb = $DiskBudgetPerVmGb
            vagrant_box = [string]$boxConfig.name
            vagrant_box_version = [string]$boxConfig.version
            vagrant_box_architecture = [string]$boxConfig.architecture
            vagrant_box_checksum = [string]$boxConfig.checksum
            guest_hostname = $VMDetails.guest_hostname
            guest_ip_address = $VMDetails.guest_ip_address
            guest_verified = $VMDetails.guest_verified
            ansible_configured = $VMDetails.ansible_configured
            test_user = $VMDetails.test_user
            test_user_sudo = $VMDetails.test_user_sudo
            test_user_sudo_scope = $VMDetails.test_user_sudo_scope
            test_user_verified = $VMDetails.test_user_verified
            test_user_password_set = $VMDetails.test_user_password_set
            last_verified_at = if ($VMDetails.guest_verified) {
                [DateTime]::UtcNow.ToString("o")
            } else {
                $null
            }
        }
    }

    if (
        -not [string]::IsNullOrWhiteSpace(
            [string]$VMDetails.recovery_baseline_snapshot_uuid
        )
    ) {
        $systemBody.configuration_state[
            "recovery_baseline_snapshot_name"
        ] = "InfraSecure-Recovery-Baseline"
        $systemBody.configuration_state[
            "recovery_baseline_snapshot_uuid"
        ] = $VMDetails.recovery_baseline_snapshot_uuid
    } else {
        throw "The baseline recovery snapshot must be verified before registration."
    }

    if ($RegisterExisting) {
        $systemBody.configuration_state["last_registration_execution_id"] =
            $executionId
    } else {
        $systemBody.configuration_state["last_provisioning_execution_id"] =
            $executionId
    }

    $lastError = $null
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        Add-ProvisioningLog $MachineName "dashboard-registration" "started" `
            "Registering verified VM (attempt $attempt of 3)" "" `
            -Attempt $attempt
        try {
            $existing = Invoke-RestMethod `
                -Uri "$BackendUrl/api/systems/" `
                -Headers $apiHeaders `
                -TimeoutSec 10
            $managedSystem = Resolve-InfraSecureManagedSystem `
                -Systems @($existing.systems) `
                -MachineName $MachineName `
                -SystemName $systemBody.name `
                -VmUuid $VMDetails.uuid
            if ($managedSystem -and $managedSystem.configuration_state) {
                foreach (
                    $property in $managedSystem.configuration_state.PSObject.Properties
                ) {
                    if (
                        -not $systemBody.configuration_state.ContainsKey(
                            $property.Name
                        )
                    ) {
                        $systemBody.configuration_state[$property.Name] =
                            $property.Value
                    }
                }
            }

            $body = $systemBody | ConvertTo-Json -Depth 6 -Compress
            if ($managedSystem) {
                $responseData = Invoke-RestMethod `
                    -Uri "$BackendUrl/api/systems/$($managedSystem.id)" `
                    -Method Put `
                    -Headers $apiHeaders `
                    -ContentType "application/json" `
                    -Body $body `
                    -TimeoutSec 10
            } else {
                $responseData = Invoke-RestMethod `
                    -Uri "$BackendUrl/api/systems/" `
                    -Method Post `
                    -Headers $apiHeaders `
                    -ContentType "application/json" `
                    -Body $body `
                    -TimeoutSec 10
            }
            $systemId = [int]$responseData.system.id
            if ($systemId -le 0) {
                throw "Dashboard API response did not include a valid system ID"
            }
            Add-ProvisioningLog $MachineName "dashboard-registration" `
                "succeeded" "Verified VM was registered" "" $systemId `
                -Attempt $attempt
            return $systemId
        } catch {
            $lastError = Get-RequestErrorMessage $_
            $logMessage = "Registration attempt $attempt failed: $lastError"
            if ($logMessage.Length -gt 500) {
                $logMessage = $logMessage.Substring(0, 497) + "..."
            }
            Add-ProvisioningLog $MachineName "dashboard-registration" `
                "failed" $logMessage "RegistrationFailed" `
                -Attempt $attempt
            if ($attempt -lt 3) {
                Start-Sleep -Seconds $attempt
            }
        }
    }
    throw "Dashboard registration for $MachineName failed after 3 attempts: $lastError"
}

function Get-VerifiedExistingVmDetails {
    param(
        [string]$MachineName,
        [int]$MachineNumber,
        [string]$VagrantExecutable,
        [string]$VBoxExecutable
    )

    $vmName = "InfraSecure-$MachineName"
    $vmInfoResult = Invoke-InfraSecureNativeCommand `
        -Executable $VBoxExecutable `
        -Arguments @("showvminfo", $vmName, "--machinereadable") `
        -TimeoutSeconds 30 `
        -WorkingDirectory $scriptRoot
    if ($vmInfoResult.ExitCode -ne 0) {
        throw "VirtualBox could not inspect $vmName."
    }
    $vmInfoText = $vmInfoResult.Output
    $stateMatch = [regex]::Match($vmInfoText, '(?m)^VMState="([^"]+)"')
    $uuidMatch = [regex]::Match($vmInfoText, '(?m)^UUID="([^"]+)"')
    $memoryMatch = [regex]::Match($vmInfoText, '(?m)^memory=(\d+)')
    $cpuMatch = [regex]::Match($vmInfoText, '(?m)^cpus=(\d+)')
    $vmState = if ($stateMatch.Success) {
        $stateMatch.Groups[1].Value
    } else {
        "unknown"
    }
    if ($vmState -ne "running") {
        throw "$vmName is not already running; no VM was started."
    }
    if (-not $uuidMatch.Success) {
        throw "VirtualBox did not report a UUID for $vmName."
    }

    $machineConfigCount = $MachineNumber - 1
    $status = Invoke-Vagrant $VagrantExecutable `
        @("status", $MachineName, "--machine-readable") `
        $machineConfigCount
    $statusRecords = @(
        ($status.Output -split "\r?\n") |
            ConvertFrom-Csv -Header timestamp,target,type,data
    )
    $stateRecord = $statusRecords |
        Where-Object {
            $_.target -eq $MachineName -and $_.type -eq "state"
        } |
        Select-Object -First 1
    $vagrantState = if ($null -ne $stateRecord) {
        $stateRecord.data.Trim('"').ToLowerInvariant()
    } else {
        ""
    }
    if (
        $status.ExitCode -ne 0 -or
        $vagrantState -ne "running"
    ) {
        throw "Vagrant did not confirm that $MachineName is running."
    }

    $guestHostnameResult = Invoke-Vagrant $VagrantExecutable `
        @("ssh", $MachineName, "-c", "hostname") $machineConfigCount
    $guestAddressResult = Invoke-Vagrant $VagrantExecutable `
        @("ssh", $MachineName, "-c", "ip -4 -o addr show") $machineConfigCount
    $testAccountResult = Invoke-Vagrant $VagrantExecutable `
        @(
            "ssh",
            $MachineName,
            "-c",
            "id -u test && id -nG test && sudo -iu test id -un"
        ) $machineConfigCount
    $passwordStateResult = Invoke-Vagrant $VagrantExecutable `
        @("ssh", $MachineName, "-c", "sudo passwd -S test") `
        $machineConfigCount
    $guestSecurityCommand = @'
set -eu
effective="$(sudo /usr/sbin/sshd -T)"
printf '%s\n' "$effective" | grep -Fxq 'passwordauthentication no'
printf '%s\n' "$effective" | grep -Fxq 'kbdinteractiveauthentication no'
printf '%s\n' "$effective" | grep -Fxq 'permitrootlogin no'
printf '%s\n' "$effective" | grep -Fxq 'pubkeyauthentication yes'
if id -nG test | tr ' ' '\n' | grep -qx sudo; then exit 1; fi
sudo -iu test sudo -n /usr/bin/systemctl is-active ssh | grep -Fxq active
if sudo -iu test sudo -n /usr/bin/id >/dev/null 2>&1; then exit 1; fi
sudo /usr/sbin/visudo -c -f /etc/sudoers.d/90-infrasecure-test
'@
    $guestSecurityCommand = $guestSecurityCommand.Replace("`r`n", "`n")
    $guestSecurityResult = Invoke-Vagrant $VagrantExecutable `
        @("ssh", $MachineName, "-c", $guestSecurityCommand) `
        $machineConfigCount

    $guestHostname = $null
    if ($guestHostnameResult.ExitCode -eq 0) {
        $guestHostname = ($guestHostnameResult.Output -split "\r?\n" |
            Where-Object { $_ -match "^infrasecure-target\d{2}$" } |
            Select-Object -First 1)
    }
    $expectedIp = "192.168.56.$(29 + $MachineNumber)"
    $guestIpAddress = $null
    if (
        $guestAddressResult.ExitCode -eq 0 -and
        $guestAddressResult.Output -match (
            "(?<![\d.])$([regex]::Escape($expectedIp))/\d+"
        )
    ) {
        $guestIpAddress = $expectedIp
    }
    $testAccountOutput = $testAccountResult.Output -split "\r?\n"
    $testUserName = if ($testAccountOutput.Count -gt 0) {
        $testAccountOutput[-1].Trim()
    } else {
        ""
    }
    $testAccountVerified = (
        $testAccountResult.ExitCode -eq 0 -and
        $testAccountResult.Output -notmatch "(?m)^.*\bsudo\b.*$" -and
        $testUserName -eq "test"
    )
    $guestSecurityVerified = $guestSecurityResult.ExitCode -eq 0
    $testPasswordSet = (
        $passwordStateResult.ExitCode -eq 0 -and
        $passwordStateResult.Output -match "(?m)^test\s+P\s"
    )
    $vmMemoryMb = if ($memoryMatch.Success) {
        [int]$memoryMatch.Groups[1].Value
    } else {
        0
    }
    $vmCpuCount = if ($cpuMatch.Success) {
        [int]$cpuMatch.Groups[1].Value
    } else {
        0
    }
    $verificationFailures = @()
    if ($guestHostname -ne "infrasecure-$MachineName") {
        $verificationFailures += "guest hostname"
    }
    if ($guestIpAddress -ne $expectedIp) {
        $verificationFailures += "guest IP address"
    }
    if (-not $testAccountVerified) {
        $verificationFailures += "test account"
    }
    if (-not $guestSecurityVerified) {
        $verificationFailures += "SSH and restricted sudo policy"
    }
    if (-not $testPasswordSet) {
        $verificationFailures += "test-account password status"
    }
    if ($vmMemoryMb -le 0 -or $vmCpuCount -le 0) {
        $verificationFailures += "VirtualBox resource metadata"
    }
    $guestVerified = $verificationFailures.Count -eq 0
    if (-not $guestVerified) {
        throw "The existing VM failed verification: $($verificationFailures -join ', ')."
    }

    $snapshotResult = Invoke-InfraSecureNativeCommand `
        -Executable $VBoxExecutable `
        -Arguments @("snapshot", $vmName, "list", "--machinereadable") `
        -TimeoutSeconds 60 `
        -WorkingDirectory $scriptRoot
    if (
        $snapshotResult.ExitCode -ne 0 -and
        -not (Test-InfraSecureNoSnapshotsResponse `
            -ExitCode $snapshotResult.ExitCode `
            -Output $snapshotResult.Output)
    ) {
        throw "VirtualBox could not inspect recovery snapshots for $vmName."
    }
    $baselineSnapshots = @(
        Get-InfraSecureSnapshotEntries `
            -MachineReadableOutput $snapshotResult.Output |
            Where-Object { $_.name -eq "InfraSecure-Recovery-Baseline" }
    )
    if (
        $baselineSnapshots.Count -gt 1 -or
        (
            $baselineSnapshots.Count -eq 1 -and
            $baselineSnapshots[0].uuid -notmatch '\A[0-9a-fA-F-]{36}\z'
        )
    ) {
        throw "VirtualBox returned an ambiguous recovery baseline for $vmName."
    }

    return [PSCustomObject]@{
        uuid = $uuidMatch.Groups[1].Value
        virtual_machine_state = "running"
        vbox_state = $vmState
        system_status = "active"
        memory_mb = $vmMemoryMb
        cpu_count = $vmCpuCount
        guest_hostname = $guestHostname
        guest_ip_address = $guestIpAddress
        guest_verified = $true
        ansible_configured = $true
        test_user = "test"
        test_user_sudo = $true
        test_user_sudo_scope = "systemctl_is_active_ssh"
        test_user_verified = $true
        test_user_password_set = $true
        recovery_baseline_snapshot_name = if ($baselineSnapshots.Count -eq 1) {
            "InfraSecure-Recovery-Baseline"
        } else {
            $null
        }
        recovery_baseline_snapshot_uuid = if ($baselineSnapshots.Count -eq 1) {
            $baselineSnapshots[0].uuid
        } else {
            $null
        }
    }
}

function New-RecoveryBaselineSnapshot {
    param(
        [string]$MachineName,
        [int]$MachineNumber,
        [string]$VagrantExecutable,
        [string]$VBoxExecutable,
        [object]$VMDetails
    )

    $vmName = "InfraSecure-$MachineName"
    $machineConfigCount = $MachineNumber - 1
    $snapshotName = "InfraSecure-Recovery-Baseline"
    $snapshotResult = Invoke-InfraSecureNativeCommand `
        -Executable $VBoxExecutable `
        -Arguments @("snapshot", $vmName, "list", "--machinereadable") `
        -TimeoutSeconds 60 `
        -WorkingDirectory $scriptRoot
    if (
        $snapshotResult.ExitCode -ne 0 -and
        -not (Test-InfraSecureNoSnapshotsResponse `
            -ExitCode $snapshotResult.ExitCode `
            -Output $snapshotResult.Output)
    ) {
        throw "VirtualBox could not list snapshots for $vmName."
    }
    $existingSnapshots = @(
        Get-InfraSecureSnapshotEntries `
            -MachineReadableOutput $snapshotResult.Output
    )
    if (@($existingSnapshots | Where-Object name -eq $snapshotName).Count -gt 0) {
        throw "$vmName already has a $snapshotName snapshot; refusing to replace it."
    }

    $halted = $false
    $haltAttempted = $false
    try {
        $haltAttempted = $true
        $haltResult = Invoke-Vagrant $VagrantExecutable `
            @("halt", $MachineName) $machineConfigCount
        if ($haltResult.ExitCode -ne 0) {
            throw "Vagrant could not halt $MachineName for its baseline snapshot."
        }
        $halted = $true

        $vmInfoResult = Invoke-InfraSecureNativeCommand `
            -Executable $VBoxExecutable `
            -Arguments @("showvminfo", $vmName, "--machinereadable") `
            -TimeoutSeconds 30 `
            -WorkingDirectory $scriptRoot
        if ($vmInfoResult.ExitCode -ne 0) {
            throw "VirtualBox could not verify the powered-off state of $vmName."
        }
        $vmInfoText = $vmInfoResult.Output
        $stateMatch = [regex]::Match(
            $vmInfoText,
            '(?m)^VMState="([^"]+)"'
        )
        $uuidMatch = [regex]::Match(
            $vmInfoText,
            '(?m)^UUID="([^"]+)"'
        )
        if (
            -not $stateMatch.Success -or
            $stateMatch.Groups[1].Value -ne "poweroff" -or
            -not $uuidMatch.Success -or
            $uuidMatch.Groups[1].Value -ne $VMDetails.uuid
        ) {
            throw "VirtualBox did not confirm the expected powered-off VM identity."
        }

        $previousErrorActionPreference = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $snapshotTakeResult = Invoke-InfraSecureNativeCommand `
                -Executable $VBoxExecutable `
                -Arguments @(
                    "snapshot",
                    $vmName,
                    "take",
                    $snapshotName,
                    "--description",
                    "InfraSecure verified recovery baseline"
                ) `
                -TimeoutSeconds 600 `
                -WorkingDirectory $scriptRoot
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($snapshotTakeResult.ExitCode -ne 0) {
            throw "VirtualBox could not create the recovery baseline for $vmName."
        }

        $snapshotResult = Invoke-InfraSecureNativeCommand `
            -Executable $VBoxExecutable `
            -Arguments @("snapshot", $vmName, "list", "--machinereadable") `
            -TimeoutSeconds 60 `
            -WorkingDirectory $scriptRoot
        if (
            $snapshotResult.ExitCode -ne 0 -and
            -not (Test-InfraSecureNoSnapshotsResponse `
                -ExitCode $snapshotResult.ExitCode `
                -Output $snapshotResult.Output)
        ) {
            throw "VirtualBox could not verify the new recovery baseline."
        }
        $snapshots = @(
            Get-InfraSecureSnapshotEntries `
                -MachineReadableOutput $snapshotResult.Output
        )
        $baselineSnapshots = @(
            $snapshots | Where-Object { $_.name -eq $snapshotName }
        )
        if (
            $baselineSnapshots.Count -ne 1 -or
            $baselineSnapshots[0].uuid -notmatch
                '\A[0-9a-fA-F-]{36}\z'
        ) {
            throw "VirtualBox did not report one valid UUID for the new recovery baseline."
        }

        $upResult = Invoke-Vagrant $VagrantExecutable `
            @("up", $MachineName, "--no-provision") $machineConfigCount
        if ($upResult.ExitCode -ne 0) {
            throw "Vagrant could not start $MachineName after its baseline snapshot."
        }
        $halted = $false

        $verifiedDetails = Get-VerifiedExistingVmDetails `
            $MachineName `
            $MachineNumber `
            $VagrantExecutable `
            $VBoxExecutable
        if ($verifiedDetails.uuid -ne $VMDetails.uuid) {
            throw "The VM UUID changed while creating its recovery baseline."
        }
        if (
            $verifiedDetails.recovery_baseline_snapshot_uuid -ne
            $baselineSnapshots[0].uuid
        ) {
            throw "The registered recovery baseline UUID changed during verification."
        }

        return [PSCustomObject]@{
            snapshot_name = $snapshotName
            snapshot_uuid = $baselineSnapshots[0].uuid
        }
    } catch {
        if (
            ($halted -or $haltAttempted) -and
            $_.Exception.Message -match "timed out"
        ) {
            Write-Warning (
                "$MachineName may be powered off or have an uncertain state " +
                "after a timed-out control command; automatic restart was " +
                "skipped. Verify it before using -CompleteExistingTarget."
            )
        } elseif ($halted) {
            try {
                $resume = Invoke-Vagrant $VagrantExecutable `
                    @("up", $MachineName, "--no-provision") `
                    $machineConfigCount
                if ($resume.ExitCode -ne 0) {
                    Write-Warning (
                        "$MachineName remains powered off after baseline " +
                        "snapshot failure; manually verify its state."
                    )
                }
            } catch {
                Write-Warning (
                    "$MachineName could not be restarted after baseline " +
                    "snapshot failure; manually verify its state."
                )
            }
        }
        throw
    }
}

$provisioningMutex = [System.Threading.Mutex]::new(
    $false,
    "Global\InfraSecureProvision"
)
$ownsProvisioningMutex = $false
try {
    try {
        $ownsProvisioningMutex = $provisioningMutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsProvisioningMutex = $true
        Write-Warning "An earlier provisioner exited unexpectedly; continuing with the recovered machine-wide lock."
    }
    if (-not $ownsProvisioningMutex) {
        throw "Another InfraSecure provisioning run already holds Global\InfraSecureProvision."
    }
} catch {
    $provisioningMutex.Dispose()
    throw
}

try {
$reconcileBody = @{ execution_id = $executionId } | ConvertTo-Json -Compress
try {
    Invoke-RestMethod `
        -Uri "$BackendUrl/api/provisioning-logs/reconcile" `
        -Method Post `
        -Headers $apiHeaders `
        -ContentType "application/json" `
        -Body $reconcileBody `
        -TimeoutSec 5 | Out-Null
} catch {
    [void]$pendingLogFailures.Add(
        "Could not reconcile stages left started by an earlier provisioner run."
    )
}

$logHost = "provisioning-batch"
Write-Output "InfraSecure capacity-aware provisioning"
Write-Output "Execution ID: $executionId"
if ($completeExistingTargetRequested) {
    Write-Output "Completing configuration for existing VM: $CompleteExistingTarget"
} elseif ($RegisterExisting) {
    Write-Output "Requested existing VMs to register: $RequestedTargetCount"
} else {
    Write-Output "Requested additional VMs: $RequestedTargetCount"
}
Add-ProvisioningLog $logHost "preflight" "started" "Capacity preflight started"

$registeredSystems = @()
$backendReady = $false
try {
    $health = Invoke-RestMethod -Uri "$BackendUrl/health" -TimeoutSec 5
    $systemsResponse = Invoke-RestMethod `
        -Uri "$BackendUrl/api/systems/" `
        -Headers $apiHeaders `
        -TimeoutSec 5
    $registeredSystems = @($systemsResponse.systems)
    $backendReady = (
        $health.status -eq "healthy" -and
        $health.database -eq "connected"
    )
    $backendDetail = "Backend API and database are healthy"
} catch {
    $backendDetail = "Backend API/database unavailable: $($_.Exception.Message)"
}
Record-Check "Dashboard database" $backendReady $backendDetail

$vagrantCommand = Get-Command vagrant -ErrorAction SilentlyContinue
$vboxCommand = Get-Command VBoxManage -ErrorAction SilentlyContinue
$wslCommand = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($null -eq $vboxCommand) {
    $commonVBoxPaths = @(
        "${env:ProgramFiles}\Oracle\VirtualBox\VBoxManage.exe",
        "${env:ProgramFiles(x86)}\Oracle\VirtualBox\VBoxManage.exe",
        "${env:LOCALAPPDATA}\Programs\Oracle\VirtualBox\VBoxManage.exe"
    )
    foreach ($candidate in $commonVBoxPaths) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            $vboxCommand = [PSCustomObject]@{ Source = $candidate }
            break
        }
    }
}

Record-Check "VirtualBox provider" ($null -ne $vboxCommand) `
    ($(if ($vboxCommand) { "VBoxManage found at $($vboxCommand.Source)" } else { "VBoxManage was not found in PATH or standard install locations" }))
Record-Check "Vagrant provider" ($null -ne $vagrantCommand) `
    ($(if ($vagrantCommand) { "Vagrant found at $($vagrantCommand.Source)" } else { "Vagrant was not found in PATH" }))
if ($Provision -or $completeExistingTargetRequested) {
    $ansibleReady = $false
    $ansibleDetail = "WSL or the required Ansible tools were not found"
    if ($wslCommand) {
        $ansibleProbe = Invoke-InfraSecureNativeCommand `
            -Executable $wslCommand.Source `
            -Arguments @(
                "--exec",
                "bash",
                "-lc",
                "command -v ansible-playbook >/dev/null && command -v ssh >/dev/null && command -v python3 >/dev/null"
            ) `
            -TimeoutSeconds 30 `
            -WorkingDirectory $scriptRoot
        $ansibleReady = $ansibleProbe.ExitCode -eq 0
        if ($ansibleReady) {
            $ansibleDetail = "WSL has ansible-playbook, OpenSSH, and Python 3"
        } elseif ($ansibleProbe.Output) {
            $ansibleDetail = (
                "WSL Ansible preflight failed: " +
                $ansibleProbe.Output
            )
        }
    }
    Record-Check "WSL Ansible controller" $ansibleReady $ansibleDetail
} else {
    Record-Check "WSL Ansible controller" $true `
        "Required only for -Provision or -CompleteExistingTarget"
}

$vboxMachines = @()
$hostOnlyReady = $false
if ($vboxCommand) {
    try {
        $versionResult = Invoke-InfraSecureNativeCommand `
            -Executable $vboxCommand.Source `
            -Arguments @("--version") `
            -TimeoutSeconds 30 `
            -WorkingDirectory $scriptRoot
        $version = $versionResult.Output
        Record-Check "VirtualBox executable" `
            ($versionResult.ExitCode -eq 0 -and $version.Length -gt 0) `
            ($(if ($version) { "VirtualBox $version" } else { "VBoxManage returned no version" }))

        $systemPropertiesResult = Invoke-InfraSecureNativeCommand `
            -Executable $vboxCommand.Source `
            -Arguments @("list", "systemproperties") `
            -TimeoutSeconds 30 `
            -WorkingDirectory $scriptRoot
        $systemProperties = $systemPropertiesResult.Output
        if (
            $systemPropertiesResult.ExitCode -eq 0 -and
            $systemProperties -match
                "(?m)^\s*Default machine folder:\s*(.+?)\s*$"
        ) {
            $virtualBoxMachineFolder = $Matches[1].Trim()
        }
        Record-Check "VirtualBox machine folder" `
            (-not [string]::IsNullOrWhiteSpace($virtualBoxMachineFolder)) `
            ($(if ($virtualBoxMachineFolder) {
                "VirtualBox stores VM data under $virtualBoxMachineFolder"
            } else {
                "Could not determine VirtualBox's default machine folder"
            }))

        $hostOnlyResult = Invoke-InfraSecureNativeCommand `
            -Executable $vboxCommand.Source `
            -Arguments @("list", "hostonlyifs") `
            -TimeoutSeconds 30 `
            -WorkingDirectory $scriptRoot
        $hostOnlyReady = (
            $hostOnlyResult.ExitCode -eq 0 -and
            $hostOnlyResult.Output -match "(?:IP address|IPAddress):\s*192\.168\.56\."
        )
        Record-Check "Host-only network" $hostOnlyReady `
            ($(if ($hostOnlyReady) { "A 192.168.56.x host-only interface is configured" } else { "No 192.168.56.x host-only interface was found" }))

        $listedMachinesResult = Invoke-InfraSecureNativeCommand `
            -Executable $vboxCommand.Source `
            -Arguments @("list", "vms") `
            -TimeoutSeconds 30 `
            -WorkingDirectory $scriptRoot
        if ($listedMachinesResult.ExitCode -ne 0) {
            throw "VBoxManage could not list registered VMs."
        }
        $vboxMachines = @(
            ($listedMachinesResult.Output -split "\r?\n") | ForEach-Object {
                if ($_ -match '^"InfraSecure-(target(?:0[2-9]|[1-6][0-9]|70))"\s') {
                    $Matches[1]
                }
            }
        )
    } catch {
        Record-Check "VirtualBox executable" $false `
            "VBoxManage query failed: $($_.Exception.Message)"
    }
}

$scriptDrive = [System.IO.Path]::GetPathRoot($scriptRoot).TrimEnd("\")
$freeDiskGb = 0
$freeMemoryGb = 0
if ($RegisterExisting) {
    Record-Check "Free disk space" $true `
        "Not required when registering existing VMs"
    Record-Check "Free memory" $true `
        "Not required when registering existing VMs"
    $safeCapacity = $vboxMachines.Count
} elseif ($completeExistingTargetRequested) {
    Record-Check "Free disk space" $true `
        "Not required when completing an existing VM"
    Record-Check "Free memory" $true `
        "No additional VM will be created"
    $safeCapacity = 1
} else {
    $drive = Get-CimInstance -ClassName Win32_LogicalDisk |
        Where-Object { $_.DeviceID -eq $scriptDrive } |
        Select-Object -First 1
    if ($null -ne $drive) {
        $freeDiskGb = [math]::Round($drive.FreeSpace / 1GB, 2)
        Record-Check "Free disk space" ($freeDiskGb -ge $ReserveFreeDiskGb) `
            ("Drive $($drive.DeviceID) has $freeDiskGb GB free; reserve is $ReserveFreeDiskGb GB")
    } else {
        Record-Check "Free disk space" $false `
            "Could not determine free disk space on the project drive $scriptDrive"
    }

    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem
    $freeMemoryGb = [math]::Round(
        $operatingSystem.FreePhysicalMemory / 1MB,
        2
    )
    Record-Check "Free memory" ($freeMemoryGb -ge $ReserveFreeMemoryGb) `
        ("$freeMemoryGb GB physical memory is free; reserve is $ReserveFreeMemoryGb GB")

    $diskCapacity = [math]::Max(
        0,
        [math]::Floor(
            ($freeDiskGb - $ReserveFreeDiskGb) / $DiskBudgetPerVmGb
        )
    )
    $memoryCapacity = [math]::Max(
        0,
        [math]::Floor(
            ($freeMemoryGb - $ReserveFreeMemoryGb) / $MemoryPerVmGb
        )
    )
    $addressCapacity = $maximumTargets - $vboxMachines.Count
    $safeCapacity = [int][math]::Min(
        $addressCapacity,
        [math]::Min($diskCapacity, $memoryCapacity)
    )
}
$plannedCount = [int][math]::Min($RequestedTargetCount, $safeCapacity)
$unfulfilledCount = $RequestedTargetCount - $plannedCount

if ($existingVmWorkflow) {
    if ($completeExistingTargetRequested) {
        Write-Output "Targeted existing VM recovery; no VM will be created"
    } else {
        Write-Output "Existing project VMs discovered: $($vboxMachines.Count)"
        Write-Output "Planned for registration: $plannedCount; not available: $unfulfilledCount"
    }
} else {
    Write-Output "Free disk: $freeDiskGb GB; disk budget per VM: $DiskBudgetPerVmGb GB"
    Write-Output "Free RAM: $freeMemoryGb GB; RAM per VM: $MemoryPerVmGb GB"
    Write-Output "Project VMs already present: $($vboxMachines.Count)"
    Write-Output "Safe additional capacity: $safeCapacity VM(s)"
    Write-Output "Planned this run: $plannedCount VM(s); not planned: $unfulfilledCount"

    if ($unfulfilledCount -gt 0 -and $memoryCapacity -lt $RequestedTargetCount) {
        Write-Output "RAM limit: $memoryCapacity VM(s) fit while retaining $ReserveFreeMemoryGb GB free."
    }
    if ($unfulfilledCount -gt 0 -and $diskCapacity -lt $RequestedTargetCount) {
        Write-Output "Disk limit: $diskCapacity VM(s) fit while retaining $ReserveFreeDiskGb GB free."
    }
    if ($unfulfilledCount -gt 0 -and $addressCapacity -lt $RequestedTargetCount) {
        Write-Output "Address limit: only $addressCapacity additional lab addresses are available."
    }
}

$existingDirectoryNames = @()
if (-not $existingVmWorkflow) {
    for ($number = 2; $number -le 70; $number++) {
        $name = "target{0:D2}" -f $number
        if (-not [string]::IsNullOrWhiteSpace($virtualBoxMachineFolder)) {
            $expectedVmDirectory = Join-Path `
                $virtualBoxMachineFolder "InfraSecure-$name"
            if (Test-Path -LiteralPath $expectedVmDirectory) {
                $existingDirectoryNames += $name
            }
        }
    }
}
$selectionTargetCount = if ($existingVmWorkflow) {
    $maximumTargets
} else {
    [math]::Max(1, $plannedCount)
}
$slotSelection = Select-InfraSecureTargetSlots `
    -TargetCount $selectionTargetCount `
    -ExistingVmNames $vboxMachines `
    -RegisteredSystems $registeredSystems `
    -ExistingDirectoryNames $existingDirectoryNames `
    -RegisterExisting:$existingVmWorkflow
$candidateSlots = @($slotSelection.Candidates)
if ($completeExistingTargetRequested) {
    $candidateSlots = @(
        $candidateSlots | Where-Object {
            $_.MachineName -eq $CompleteExistingTarget
        }
    )
}
$candidateNames = @($candidateSlots | ForEach-Object MachineName)
$candidateNumbers = @($candidateSlots | ForEach-Object MachineNumber)
$directoryConflicts = @($slotSelection.DirectoryConflicts)
$registrationConflicts = @($slotSelection.RegistrationConflicts)

if ($existingVmWorkflow) {
    $plannedCount = [int][math]::Min(
        $RequestedTargetCount,
        $candidateNames.Count
    )
    $unfulfilledCount = $RequestedTargetCount - $plannedCount
    Record-Check "Capacity plan" ($plannedCount -gt 0) `
        ($(if ($plannedCount -gt 0) {
            if ($completeExistingTargetRequested) {
                "$CompleteExistingTarget is available for targeted recovery"
            } else {
                "$plannedCount verified slot(s) are available for registration"
            }
        } else {
            if ($completeExistingTargetRequested) {
                "$CompleteExistingTarget is not an available unregistered VM"
            } else {
                "No conflict-free existing VM is available for registration"
            }
        }))
} else {
    Record-Check "Capacity plan" ($plannedCount -gt 0) `
        ($(if ($plannedCount -gt 0) {
            "$plannedCount VM(s) can be provisioned safely"
        } else {
            "No VM fits within current disk, RAM, and address limits"
        }))
}

if ($directoryConflicts.Count -gt 0) {
    Write-Warning (
        "Skipping unregistered target slot(s) with existing VirtualBox " +
        "data directories: $($directoryConflicts -join ', '). " +
        "Existing VM data was left untouched."
    )
}
if ($registrationConflicts.Count -gt 0) {
    Write-Warning (
        "Skipping existing VM slot(s) whose IP address is already assigned " +
        "to another system record: $($registrationConflicts -join ', ')."
    )
}

if (-not $RegisterExisting -and $candidateNames.Count -lt $plannedCount) {
    $plannedCount = $candidateNames.Count
    $unfulfilledCount = $RequestedTargetCount - $plannedCount
    Record-Check "Available VM slots" ($plannedCount -gt 0) `
        "Only $plannedCount unused project VM names/addresses remain"
}

if (
    -not $existingVmWorkflow -and
    $candidateNames.Count -gt 0 -and
    $vagrantCommand
) {
    $configTargetCount = $candidateNumbers[-1] - 1
    $validation = Invoke-Vagrant $vagrantCommand.Source @("validate") $configTargetCount
    Record-Check "Vagrant configuration" ($validation.ExitCode -eq 0) `
        ($(if ($validation.ExitCode -eq 0) { "Vagrant configuration validation passed" } else { $validation.Output }))
} elseif ($existingVmWorkflow -and $vagrantCommand) {
    Record-Check "Vagrant configuration" $true `
        "Existing VMs will be checked with machine-readable status and SSH"
} elseif (-not $vagrantCommand) {
    Record-Check "Vagrant configuration" $false "Vagrant is unavailable"
}

$checks | Format-Table -AutoSize

if ($failures.Count -gt 0) {
    Add-ProvisioningLog $logHost "preflight" "failed" `
        ("Preflight stopped: " + ($failures -join "; ")) "PreflightFailed"
    if ($pendingLogFailures.Count -gt 0) {
        Write-Warning ("Some provisioning logs could not be saved:`n- " + ($pendingLogFailures -join "`n- "))
    }
    Write-Error ("Provisioning stopped for these reasons:`n- " + ($failures -join "`n- "))
    exit 2
}

Add-ProvisioningLog $logHost "preflight" "succeeded" `
    ("Preflight passed; planned $plannedCount of $RequestedTargetCount requested VM(s)")

if (-not $Provision -and -not $existingVmWorkflow) {
    Write-Output "Preflight passed. No VM was started. Use -Provision to execute the capacity-safe plan."
    exit 0
}
if ($plannedCount -eq 0) {
    if ($completeExistingTargetRequested) {
        Write-Error "$CompleteExistingTarget is not available for targeted recovery."
    } elseif ($RegisterExisting) {
        Write-Error "No existing VM is available to register."
    } else {
        Write-Error "No VM can be provisioned safely with the current host capacity."
    }
    exit 2
}
if (-not $PSCmdlet.ShouldProcess(
    ($candidateNames -join ", "),
    $(if ($completeExistingTargetRequested) {
        "Configure, verify, baseline, and register $CompleteExistingTarget"
    } elseif ($RegisterExisting) {
        "Verify and register up to $RequestedTargetCount existing VM(s)"
    } else {
        "Create $plannedCount capacity-approved VirtualBox VM(s)"
    })
)) {
    exit 0
}

if ($RegisterExisting) {
    $registeredCount = 0
    foreach ($slot in $candidateSlots) {
        if ($registeredCount -ge $RequestedTargetCount) {
            break
        }
        $machineName = $slot.MachineName
        $machineNumber = $slot.MachineNumber
        Add-ProvisioningLog $machineName "vm-verification" "started" `
            "Verifying an already-running VM; no VM will be created"
        try {
            $vmDetails = Get-VerifiedExistingVmDetails `
                $machineName `
                $machineNumber `
                $vagrantCommand.Source `
                $vboxCommand.Source
        } catch {
            $verificationMessage = Get-RequestErrorMessage $_
            Add-ProvisioningLog $machineName "vm-verification" "failed" `
                $verificationMessage "ExistingVmVerificationFailed"
            Write-Warning "$machineName was not registered: $verificationMessage"
            continue
        }

        Add-ProvisioningLog $machineName "vm-verification" "succeeded" `
            "VirtualBox, Vagrant, guest identity, network and test account were verified"
        if (
            [string]::IsNullOrWhiteSpace(
                [string]$vmDetails.recovery_baseline_snapshot_uuid
            )
        ) {
            Add-ProvisioningLog $machineName "recovery-baseline" "started" `
                "Creating a verified recovery baseline before registration"
            try {
                $baseline = New-RecoveryBaselineSnapshot `
                    $machineName `
                    $machineNumber `
                    $vagrantCommand.Source `
                    $vboxCommand.Source `
                    $vmDetails
                $vmDetails.recovery_baseline_snapshot_name = $baseline.snapshot_name
                $vmDetails.recovery_baseline_snapshot_uuid = $baseline.snapshot_uuid
                Add-ProvisioningLog $machineName "recovery-baseline" "succeeded" `
                    "Created and verified $($baseline.snapshot_name) (UUID $($baseline.snapshot_uuid))"
            } catch {
                Add-ProvisioningLog $machineName "recovery-baseline" "failed" `
                    "The recovery baseline could not be created and verified" `
                    "RecoveryBaselineFailed"
                Write-Warning (
                    "$machineName was verified but was not registered because " +
                    "its recovery baseline failed: $(Get-RequestErrorMessage $_)"
                )
                continue
            }
        }
        try {
            $systemId = Register-ManagedSystem `
                $machineName $machineNumber $vmDetails
        } catch {
            Write-Warning (
                "$machineName was verified but not registered: " +
                (Get-RequestErrorMessage $_)
            )
            continue
        }
        Write-Output (
            "$machineName was verified and registered at " +
            "$($vmDetails.guest_ip_address); no VM was created. " +
            "Dashboard system ID: $systemId."
        )
        $registeredCount++
    }

    if ($registeredCount -lt $RequestedTargetCount) {
        Write-Error (
            "Registered $registeredCount of $RequestedTargetCount requested " +
            "existing VMs. No VM was created."
        )
        exit 3
    }
    if ($pendingLogFailures.Count -gt 0) {
        Write-Warning (
            "Some provisioning logs could not be saved:`n- " +
            ($pendingLogFailures -join "`n- ")
        )
    }
    exit 0
}

if ($completeExistingTargetRequested) {
    $slot = $candidateSlots[0]
    $machineName = $slot.MachineName
    $machineNumber = $slot.MachineNumber
    $machineConfigCount = $machineNumber - 1

    if (@(
        $registeredSystems | Where-Object {
            $_.configuration_state.vagrant_machine -eq $machineName
        }
    ).Count -gt 0) {
        throw "$machineName already has a dashboard record; refusing targeted recovery."
    }

    Add-ProvisioningLog $machineName "vm-resume-verification" "started" `
        "Verifying the existing VirtualBox and Vagrant identity before resume"
    $vmInfoResult = Invoke-InfraSecureNativeCommand `
        -Executable $vboxCommand.Source `
        -Arguments @(
            "showvminfo",
            "InfraSecure-$machineName",
            "--machinereadable"
        ) `
        -TimeoutSeconds 30 `
        -WorkingDirectory $scriptRoot
    $vmInfoText = $vmInfoResult.Output
    $vmStateMatch = [regex]::Match(
        $vmInfoText,
        '(?m)^VMState="([^"]+)"'
    )
    $vmUuidMatch = [regex]::Match(
        $vmInfoText,
        '(?m)^UUID="([^"]+)"'
    )
    if (
        $vmInfoResult.ExitCode -ne 0 -or
        -not $vmStateMatch.Success -or
        $vmStateMatch.Groups[1].Value.ToLowerInvariant() -notin @(
            "running",
            "poweroff",
            "saved"
        ) -or
        -not $vmUuidMatch.Success
    ) {
        throw "$machineName has an unsupported or unverified VirtualBox state; no configuration was applied."
    }
    $initialVmUuid = $vmUuidMatch.Groups[1].Value
    $initialVmState = $vmStateMatch.Groups[1].Value.ToLowerInvariant()
    $vagrantStatus = Invoke-Vagrant $vagrantCommand.Source `
        @("status", $machineName, "--machine-readable") $machineConfigCount
    $statusRecords = @(
        ($vagrantStatus.Output -split "\r?\n") |
            ConvertFrom-Csv -Header timestamp,target,type,data
    )
    $stateRecord = $statusRecords |
        Where-Object {
            $_.target -eq $machineName -and $_.type -eq "state"
        } |
        Select-Object -First 1
    $vagrantState = if ($null -ne $stateRecord) {
        $stateRecord.data.Trim('"').ToLowerInvariant()
    } else {
        ""
    }
    if (
        $vagrantStatus.ExitCode -ne 0 -or
        -not (Test-InfraSecureVmResumableState `
            -VirtualBoxState $initialVmState `
            -VagrantState $vagrantState)
    ) {
        throw "Vagrant and VirtualBox do not agree on the resumable state of $machineName; no configuration was applied."
    }
    if ($initialVmState -ne "running") {
        Add-ProvisioningLog $machineName "vm-resume" "started" `
            "Resuming the verified existing VM without running Vagrant provisioners"
        $resumeResult = Invoke-Vagrant $vagrantCommand.Source `
            @("up", $machineName, "--no-provision") $machineConfigCount
        if ($resumeResult.ExitCode -ne 0) {
            Add-ProvisioningLog $machineName "vm-resume" "failed" `
                "Vagrant could not resume the verified VM" "VMResumeFailed"
            throw "Vagrant could not resume ${machineName}: $($resumeResult.Output)"
        }
        $resumedInfo = Invoke-InfraSecureNativeCommand `
            -Executable $vboxCommand.Source `
            -Arguments @(
                "showvminfo",
                "InfraSecure-$machineName",
                "--machinereadable"
            ) `
            -TimeoutSeconds 30 `
            -WorkingDirectory $scriptRoot
        $resumedStateMatch = [regex]::Match(
            $resumedInfo.Output,
            '(?m)^VMState="([^"]+)"'
        )
        $resumedUuidMatch = [regex]::Match(
            $resumedInfo.Output,
            '(?m)^UUID="([^"]+)"'
        )
        $resumedVagrantStatus = Invoke-Vagrant $vagrantCommand.Source `
            @("status", $machineName, "--machine-readable") `
            $machineConfigCount
        $resumedStatusRecords = @(
            ($resumedVagrantStatus.Output -split "\r?\n") |
                ConvertFrom-Csv -Header timestamp,target,type,data
        )
        $resumedStateRecord = $resumedStatusRecords |
            Where-Object {
                $_.target -eq $machineName -and $_.type -eq "state"
            } |
            Select-Object -First 1
        if (
            $resumedInfo.ExitCode -ne 0 -or
            -not $resumedStateMatch.Success -or
            $resumedStateMatch.Groups[1].Value -ne "running" -or
            -not $resumedUuidMatch.Success -or
            $resumedUuidMatch.Groups[1].Value -ine $initialVmUuid -or
            $resumedVagrantStatus.ExitCode -ne 0 -or
            $null -eq $resumedStateRecord -or
            $resumedStateRecord.data.Trim('"').ToLowerInvariant() -ne "running"
        ) {
            Add-ProvisioningLog $machineName "vm-resume" "failed" `
                "VirtualBox did not confirm the same VM running after resume" `
                "VMResumeVerificationFailed"
            throw "The resumed VM identity or running state could not be verified."
        }
        Add-ProvisioningLog $machineName "vm-resume" "succeeded" `
            "The same VirtualBox VM UUID is running after resume"
    }
    $snapshotResult = Invoke-InfraSecureNativeCommand `
        -Executable $vboxCommand.Source `
        -Arguments @(
            "snapshot",
            "InfraSecure-$machineName",
            "list",
            "--machinereadable"
        ) `
        -TimeoutSeconds 60 `
        -WorkingDirectory $scriptRoot
    if (
        $snapshotResult.ExitCode -ne 0 -and
        -not (Test-InfraSecureNoSnapshotsResponse `
            -ExitCode $snapshotResult.ExitCode `
            -Output $snapshotResult.Output)
    ) {
        throw "VirtualBox could not inspect recovery snapshots for $machineName."
    }
    $existingBaselines = @(
        Get-InfraSecureSnapshotEntries `
            -MachineReadableOutput $snapshotResult.Output |
            Where-Object { $_.name -eq "InfraSecure-Recovery-Baseline" }
    )
    if (
        $existingBaselines.Count -gt 1 -or
        (
            $existingBaselines.Count -eq 1 -and
            $existingBaselines[0].uuid -notmatch '\A[0-9a-fA-F-]{36}\z'
        )
    ) {
        throw "$machineName has an ambiguous recovery baseline; refusing targeted recovery."
    }

    Add-ProvisioningLog $machineName "vm-resume-verification" "succeeded" `
        "Vagrant and VirtualBox agree on the verified machine and recovery state"
    Add-ProvisioningLog $machineName "ansible-configuration" "started" `
        "Applying the Linux baseline role to the selected existing VM"
    try {
        Invoke-AnsibleConfiguration `
            $wslCommand.Source `
            $vagrantCommand.Source `
            $machineName `
            $machineNumber
    } catch {
        $ansibleFailure = $_.Exception.Message
        Add-ProvisioningLog $machineName "ansible-configuration" "failed" `
            "The Linux baseline role did not complete successfully" `
            "AnsibleConfigurationFailed"
        throw "$ansibleFailure`nNo baseline snapshot was created."
    }
    Add-ProvisioningLog $machineName "ansible-configuration" "succeeded" `
        "The Linux baseline role completed successfully"

    Add-ProvisioningLog $machineName "vm-verification" "started" `
        "Verifying VirtualBox identity, guest network, SSH policy, and restricted sudo"
    try {
        $vmDetails = Get-VerifiedExistingVmDetails `
            $machineName `
            $machineNumber `
            $vagrantCommand.Source `
            $vboxCommand.Source
    } catch {
        $verificationFailure = $_.Exception.Message
        Add-ProvisioningLog $machineName "vm-verification" "failed" `
            "Post-Ansible guest verification failed" "VMVerificationFailed"
        throw (
            "Post-Ansible guest verification failed for ${machineName}: " +
            "$verificationFailure No baseline snapshot was created."
        )
    }
    if ($vmDetails.uuid -ne $initialVmUuid) {
        throw "The VM identity changed during configuration; no recovery baseline was created."
    }
    Add-ProvisioningLog $machineName "vm-verification" "succeeded" `
        "VirtualBox, Vagrant, guest identity, network and test account were verified"

    Add-ProvisioningLog $machineName "recovery-baseline" "started" `
        "Creating or verifying the recovery baseline after Ansible and guest verification"
    if (
        -not [string]::IsNullOrWhiteSpace(
            [string]$vmDetails.recovery_baseline_snapshot_uuid
        )
    ) {
        $baseline = [PSCustomObject]@{
            snapshot_name = $vmDetails.recovery_baseline_snapshot_name
            snapshot_uuid = $vmDetails.recovery_baseline_snapshot_uuid
        }
    } else {
        try {
            $baseline = New-RecoveryBaselineSnapshot `
                $machineName `
                $machineNumber `
                $vagrantCommand.Source `
                $vboxCommand.Source `
                $vmDetails
        } catch {
            Add-ProvisioningLog $machineName "recovery-baseline" "failed" `
                "The recovery baseline could not be created and verified" `
                "RecoveryBaselineFailed"
            throw
        }
    }
    $vmDetails.recovery_baseline_snapshot_uuid = $baseline.snapshot_uuid
    $vmDetails.recovery_baseline_snapshot_name = $baseline.snapshot_name
    Add-ProvisioningLog $machineName "recovery-baseline" "succeeded" `
        "Verified $($baseline.snapshot_name) (UUID $($baseline.snapshot_uuid))"

    try {
        $systemId = Register-ManagedSystem `
            $machineName $machineNumber $vmDetails
    } catch {
        throw "$machineName is configured and verified but dashboard registration failed: $(Get-RequestErrorMessage $_)"
    }
    Add-ProvisioningLog $machineName "vm-verification" "succeeded" `
        "Ansible configuration, guest identity, SSH policy, restricted sudo, and recovery baseline were verified" `
        "" $systemId

    Write-Output (
        "$machineName was configured and verified at $($vmDetails.guest_ip_address); " +
        "VM UUID $($vmDetails.uuid), recovery baseline UUID " +
        "$($baseline.snapshot_uuid). Dashboard system ID: $systemId."
    )
    exit 0
}

$createdCount = 0
for ($index = 0; $index -lt $candidateNames.Count; $index++) {
    $machineName = $candidateNames[$index]
    $machineNumber = $candidateNumbers[$index]
    $machineConfigCount = $machineNumber - 1

    $currentDrive = Get-CimInstance -ClassName Win32_LogicalDisk |
        Where-Object { $_.DeviceID -eq $scriptDrive } |
        Select-Object -First 1
    $currentDiskGb = if ($currentDrive) {
        [math]::Round($currentDrive.FreeSpace / 1GB, 2)
    } else {
        0
    }
    $currentOperatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem
    $currentMemoryGb = [math]::Round(
        $currentOperatingSystem.FreePhysicalMemory / 1MB,
        2
    )
    if (
        $currentDiskGb -lt ($ReserveFreeDiskGb + $DiskBudgetPerVmGb) -or
        $currentMemoryGb -lt ($ReserveFreeMemoryGb + $MemoryPerVmGb)
    ) {
        $reason = (
            "Capacity changed before start: disk=$currentDiskGb GB, " +
            "RAM=$currentMemoryGb GB; need reserve plus one VM budget"
        )
        Add-ProvisioningLog $machineName "capacity-recheck" "failed" `
            $reason "CapacityChanged"
        Write-Warning "$machineName was not started. $reason"
        break
    }

    $securePassword = Read-Host `
        -Prompt "Choose a password for the test account on $machineName (input hidden)" `
        -AsSecureString
    $confirmation = Read-Host `
        -Prompt "Confirm the test account password for $machineName" `
        -AsSecureString
    $passwordText = ConvertTo-PlainText $securePassword
    $confirmationText = ConvertTo-PlainText $confirmation
    $confirmation.Dispose()
    $confirmationTextMatches = $passwordText -ceq $confirmationText
    $confirmationText = $null
    if (
        [string]::IsNullOrWhiteSpace($passwordText) -or
        $passwordText -match "[:\r\n]" -or
        $passwordText -match "[^\x20-\x7E]" -or
        -not $confirmationTextMatches
    ) {
        $securePassword.Dispose()
        $passwordText = $null
        throw "Password must be non-empty printable ASCII without ':' or line breaks, and both entries must match."
    }
    if ($passwordText.Length -lt 12) {
        $securePassword.Dispose()
        $passwordText = $null
        Add-ProvisioningLog $machineName "test-account-password" "failed" `
            "The local test password did not meet the 12-character minimum" `
            "TestPasswordTooShort"
        throw "The test password must be at least 12 characters."
    }

    Add-ProvisioningLog $machineName "vm-ownership-check" "started" `
        "Recording existing VirtualBox UUIDs before Vagrant start"
    try {
        $uuidMapBefore = Get-VBoxMachineUuidMap $vboxCommand.Source
    } catch {
        $securePassword.Dispose()
        $passwordText = $null
        Add-ProvisioningLog $machineName "vm-ownership-check" "failed" `
            "Could not capture pre-start VirtualBox UUIDs; Vagrant was not run" `
            "OwnershipPrecheckFailed"
        throw
    }
    $previouslyObservedUuids = @($uuidMapBefore.Values)
    Add-ProvisioningLog $machineName "vm-ownership-check" "succeeded" `
        "Pre-start VirtualBox UUID inventory was recorded"

    Add-ProvisioningLog $machineName "vagrant-up" "started" `
        "Starting this capacity-approved VM"

    $vagrantTimedOut = $false
    try {
        $result = Invoke-Vagrant $vagrantCommand.Source `
            @("up", $machineName) $machineConfigCount
    } catch {
        $vagrantFailure = Get-RequestErrorMessage $_
        $vagrantTimedOut = $_.Exception.Message -match "timed out"
        $result = [PSCustomObject]@{
            ExitCode = 1
            Output = $vagrantFailure
        }
    }
    if ($result.ExitCode -ne 0) {
        $securePassword.Dispose()
        $passwordText = $null
        Add-ProvisioningLog $machineName "vagrant-up" "failed" `
            "Vagrant did not start the selected VM" "ProvisioningFailed"
        if ($vagrantTimedOut) {
            Add-ProvisioningLog $machineName "cleanup" "skipped" `
                "Vagrant timed out and the partial VM state is uncertain; automatic cleanup was skipped" `
                "CleanupSkippedAfterTimeout"
            Write-Error (
                "$machineName may have been partially created. Automatic " +
                "cleanup was skipped after the Vagrant timeout; verify the " +
                "VM before retrying with -CompleteExistingTarget."
            )
            exit 3
        }
        $cleanupStarted = $false
        try {
            $uuidMapAfter = Get-VBoxMachineUuidMap $vboxCommand.Source
            $createdVmUuid = $uuidMapAfter["InfraSecure-$machineName"]
            if (
                Test-InfraSecureVmCreatedThisRun `
                    -CurrentUuid $createdVmUuid `
                    -PreviouslyObservedUuids $previouslyObservedUuids
            ) {
                Add-ProvisioningLog $machineName "cleanup" "started" `
                    "Destroying only this slot; VM UUID was absent before this run"
                $cleanupStarted = $true
                $cleanup = Invoke-Vagrant $vagrantCommand.Source `
                    @("destroy", "-f", $machineName) $machineConfigCount
                if ($cleanup.ExitCode -eq 0) {
                    Add-ProvisioningLog $machineName "cleanup" "succeeded" `
                        "The VM created during this run was destroyed"
                } else {
                    $cleanupMessage = (
                        "Vagrant destroy failed for this slot: " +
                        $cleanup.Output
                    )
                    if ($cleanupMessage.Length -gt 500) {
                        $cleanupMessage = $cleanupMessage.Substring(0, 497) + "..."
                    }
                    Add-ProvisioningLog $machineName "cleanup" "failed" `
                        $cleanupMessage "CleanupFailed"
                }
            } else {
                Add-ProvisioningLog $machineName "cleanup" "skipped" `
                    "Cleanup ownership could not be proven by a new VM UUID; existing VM data was left untouched" `
                    "CleanupNotSafe"
            }
        } catch {
            if ($cleanupStarted) {
                $cleanupMessage = (
                    "Cleanup command failed: " +
                    (Get-RequestErrorMessage $_)
                )
                if ($cleanupMessage.Length -gt 500) {
                    $cleanupMessage = $cleanupMessage.Substring(0, 497) + "..."
                }
                Add-ProvisioningLog $machineName "cleanup" "failed" `
                    $cleanupMessage "CleanupFailed"
            } else {
                Add-ProvisioningLog $machineName "cleanup" "skipped" `
                    "Could not verify a new VM UUID; existing VM data was left untouched" `
                    "CleanupOwnershipUnknown"
            }
        }
        Write-Error "Could not create $machineName. Vagrant reported: $($result.Output)"
        exit 3
    }

    Add-ProvisioningLog $machineName "vagrant-up" "succeeded" `
        "Vagrant started the selected VM"

    Add-ProvisioningLog $machineName "test-account-password" "started" `
        "Applying the locally entered test-account password; the secret is not logged"
    $passwordInput = "test:$passwordText"
    $passwordText = $null
    $passwordResult = Invoke-Vagrant $vagrantCommand.Source `
        @("ssh", $machineName, "-c", "sudo chpasswd") `
        $machineConfigCount $passwordInput
    $passwordInput = $null
    $securePassword.Dispose()
    $testPasswordSet = $passwordResult.ExitCode -eq 0
    if ($testPasswordSet) {
        $passwordStateResult = Invoke-Vagrant $vagrantCommand.Source `
            @("ssh", $machineName, "-c", "sudo passwd -S test") `
            $machineConfigCount
        $testPasswordSet = (
            $passwordStateResult.ExitCode -eq 0 -and
            $passwordStateResult.Output -match "(?m)^test\s+P\s"
        )
    }
    if ($testPasswordSet) {
        Add-ProvisioningLog $machineName "test-account-password" "succeeded" `
            "A local password was applied and the account has an active password status"
    } else {
        Add-ProvisioningLog $machineName "test-account-password" "failed" `
            "Could not verify the locally entered test-account password" `
            "TestPasswordSetupFailed"
        throw "The test-account password could not be verified on $machineName."
    }

    Add-ProvisioningLog $machineName "ansible-configuration" "started" `
        "Applying the Linux baseline role through the local WSL Ansible controller"
    try {
        Invoke-AnsibleConfiguration `
            $wslCommand.Source `
            $vagrantCommand.Source `
            $machineName `
            $machineNumber
    } catch {
        $ansibleFailure = $_.Exception.Message
        Add-ProvisioningLog $machineName "ansible-configuration" "failed" `
            "The Linux baseline role did not complete successfully" `
            "AnsibleConfigurationFailed"
        throw "$ansibleFailure`nNo baseline snapshot was created."
    }
    Add-ProvisioningLog $machineName "ansible-configuration" "succeeded" `
        "The Linux baseline role completed successfully"

    Add-ProvisioningLog $machineName "vm-verification" "started" `
        "Verifying VirtualBox identity, guest network, SSH policy, and restricted sudo"
    try {
        $vmDetails = Get-VerifiedExistingVmDetails `
            $machineName `
            $machineNumber `
            $vagrantCommand.Source `
            $vboxCommand.Source
    } catch {
        $verificationFailure = $_.Exception.Message
        Add-ProvisioningLog $machineName "vm-verification" "failed" `
            "Post-Ansible guest verification failed" "VMVerificationFailed"
        throw (
            "Post-Ansible guest verification failed for ${machineName}: " +
            "$verificationFailure No baseline snapshot was created."
        )
    }

    Add-ProvisioningLog $machineName "recovery-baseline" "started" `
        "Creating a powered-off recovery baseline after Ansible and guest verification"
    try {
        $baseline = New-RecoveryBaselineSnapshot `
            $machineName `
            $machineNumber `
            $vagrantCommand.Source `
            $vboxCommand.Source `
            $vmDetails
    } catch {
        Add-ProvisioningLog $machineName "recovery-baseline" "failed" `
            "The recovery baseline could not be created and verified" `
            "RecoveryBaselineFailed"
        throw
    }
    $vmDetails.recovery_baseline_snapshot_uuid = $baseline.snapshot_uuid
    $vmDetails.recovery_baseline_snapshot_name = $baseline.snapshot_name
    Add-ProvisioningLog $machineName "recovery-baseline" "succeeded" `
        "Created and verified $($baseline.snapshot_name) (UUID $($baseline.snapshot_uuid))"

    $verificationStatus = "succeeded"
    $verificationMessage = (
        "Ansible configuration, guest identity, SSH policy, restricted sudo, " +
        "and recovery baseline were verified"
    )
    $verificationError = ""

    try {
        $systemId = Register-ManagedSystem `
            $machineName $machineNumber $vmDetails
    } catch {
        Add-ProvisioningLog $machineName "vm-verification" `
            $verificationStatus $verificationMessage $verificationError
        $registrationMessage = (
            "VM exists but dashboard registration failed: " +
            (Get-RequestErrorMessage $_)
        )
        if ($registrationMessage.Length -gt 500) {
            $registrationMessage = $registrationMessage.Substring(0, 497) + "..."
        }
        Write-Warning (
            "$machineName remains running. Do not try to create it again; " +
            "register its existing VM details before using Dashboard VM deletion."
        )
        throw "$machineName was created but could not be fully registered in the database. $registrationMessage"
    }
    Add-ProvisioningLog $machineName "vm-verification" `
        $verificationStatus $verificationMessage $verificationError $systemId

    $createdCount++
    Write-Output (
        "$machineName was configured and verified at $($vmDetails.guest_ip_address); " +
        "VM UUID $($vmDetails.uuid), recovery baseline UUID " +
        "$($baseline.snapshot_uuid). Dashboard system ID: $systemId."
    )
    Write-Output "Test account 'test' is ready. Its password is for local console/su use, not SSH password authentication."
}

if ($RequestedTargetCount -gt $createdCount) {
    Write-Warning (
        "Provisioned $createdCount of $RequestedTargetCount requested VM(s). " +
        "$($RequestedTargetCount - $createdCount) were not started because of host resources, address limits, or verification failure."
    )
}
if ($pendingLogFailures.Count -gt 0) {
    Write-Warning ("Some provisioning logs could not be saved:`n- " + ($pendingLogFailures -join "`n- "))
}
} finally {
    if ($ownsProvisioningMutex) {
        $provisioningMutex.ReleaseMutex()
    }
    $provisioningMutex.Dispose()
}
