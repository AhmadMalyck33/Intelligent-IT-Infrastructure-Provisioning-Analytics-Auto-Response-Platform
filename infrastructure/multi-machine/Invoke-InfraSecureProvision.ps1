[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(1, 500)]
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

    [string]$BackendUrl = "http://127.0.0.1:5001"
)

$ErrorActionPreference = "Stop"
$apiKey = $env:INFRASECURE_API_KEY
if ([string]::IsNullOrWhiteSpace($apiKey)) {
    throw "Set INFRASECURE_API_KEY before running the provisioner."
}
$apiHeaders = @{ "X-API-Key" = $apiKey }
$executionId = [guid]::NewGuid().ToString()
$scriptRoot = $PSScriptRoot
$checks = [System.Collections.Generic.List[object]]::new()
$failures = [System.Collections.Generic.List[string]]::new()
$pendingLogFailures = [System.Collections.Generic.List[string]]::new()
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
        [int]$SystemId = 0
    )

    $bodyObject = [ordered]@{
        execution_id = $executionId
        machine_name = $MachineName
        step_name = $Step
        status = $Status
        attempt = 1
        message = $Message
    }
    if (-not [string]::IsNullOrWhiteSpace($ErrorType)) {
        $bodyObject["error_type"] = $ErrorType
    }
    if ($SystemId -gt 0) {
        $bodyObject["system_id"] = $SystemId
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
    Push-Location $scriptRoot
    try {
        $processInfo = New-Object System.Diagnostics.ProcessStartInfo
        $processInfo.FileName = $Executable
        $processInfo.Arguments = (
            $Arguments | ForEach-Object {
                '"' + $_.Replace('"', '\"') + '"'
            }
        ) -join " "
        $processInfo.WorkingDirectory = $scriptRoot
        $processInfo.UseShellExecute = $false
        $processInfo.CreateNoWindow = $true
        $processInfo.RedirectStandardInput = $true
        $processInfo.RedirectStandardOutput = $true
        $processInfo.RedirectStandardError = $true

        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $processInfo
        try {
            $null = $process.Start()
            $outputTask = $process.StandardOutput.ReadToEndAsync()
            $errorTask = $process.StandardError.ReadToEndAsync()
            if ($PSBoundParameters.ContainsKey("StandardInput")) {
            # chpasswd expects Unix line endings; PowerShell's native pipeline emits CRLF.
                $process.StandardInput.NewLine = "`n"
                $process.StandardInput.WriteLine($StandardInput)
            }
            $process.StandardInput.Close()
            $process.WaitForExit()
            $output = $outputTask.Result + $errorTask.Result
            $exitCode = $process.ExitCode
        } finally {
            $process.Dispose()
        }
        return [PSCustomObject]@{
            ExitCode = $exitCode
            Output = ($output | Out-String).Trim()
        }
    } finally {
        Pop-Location
        if ($null -eq $oldAdditionalTargets) {
            Remove-Item Env:INFRASURE_ADDITIONAL_TARGETS -ErrorAction SilentlyContinue
        } else {
            $env:INFRASURE_ADDITIONAL_TARGETS = $oldAdditionalTargets
        }
    }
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
            vagrant_box = "bento/ubuntu-24.04"
            vagrant_box_version = "202510.26.0"
            guest_hostname = $VMDetails.guest_hostname
            guest_ip_address = $VMDetails.guest_ip_address
            guest_verified = $VMDetails.guest_verified
            test_user = $VMDetails.test_user
            test_user_sudo = $VMDetails.test_user_sudo
            test_user_verified = $VMDetails.test_user_verified
            test_user_password_set = $VMDetails.test_user_password_set
            last_provisioning_execution_id = $executionId
            last_verified_at = if ($VMDetails.guest_verified) {
                [DateTime]::UtcNow.ToString("o")
            } else {
                $null
            }
        }
    }

    try {
        $existing = Invoke-RestMethod `
            -Uri "$BackendUrl/api/systems/" `
            -Headers $apiHeaders `
            -TimeoutSec 10
        $managedSystem = @(
            $existing.systems | Where-Object {
                $_.configuration_state.vagrant_machine -eq $MachineName
            }
        ) | Select-Object -First 1

        if (
            $managedSystem -and
            $managedSystem.configuration_state.managed_by -ne
                "infrasecure-provisioner"
        ) {
            throw "A system record already uses $MachineName but is not InfraSecure-managed"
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
        return $systemId
    } catch {
        throw "Dashboard registration for $MachineName failed: $(Get-RequestErrorMessage $_)"
    }
}

$logHost = "provisioning-batch"
Write-Output "InfraSecure capacity-aware provisioning"
Write-Output "Execution ID: $executionId"
Write-Output "Requested additional VMs: $RequestedTargetCount"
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

$vboxMachines = @()
$hostOnlyReady = $false
if ($vboxCommand) {
    try {
        $version = (& $vboxCommand.Source --version 2>&1 | Out-String).Trim()
        Record-Check "VirtualBox executable" ($version.Length -gt 0) `
            ($(if ($version) { "VirtualBox $version" } else { "VBoxManage returned no version" }))

        $systemProperties = (
            & $vboxCommand.Source list systemproperties 2>&1 | Out-String
        )
        if (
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

        $hostOnly = (& $vboxCommand.Source list hostonlyifs 2>&1 | Out-String)
        $hostOnlyReady = $hostOnly -match "(?:IP address|IPAddress):\s*192\.168\.56\."
        Record-Check "Host-only network" $hostOnlyReady `
            ($(if ($hostOnlyReady) { "A 192.168.56.x host-only interface is configured" } else { "No 192.168.56.x host-only interface was found" }))

        $listedMachines = & $vboxCommand.Source list vms 2>&1
        $vboxMachines = @(
            $listedMachines | ForEach-Object {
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
$drive = Get-CimInstance -ClassName Win32_LogicalDisk |
    Where-Object { $_.DeviceID -eq $scriptDrive } |
    Select-Object -First 1
$freeDiskGb = 0
if ($null -ne $drive) {
    $freeDiskGb = [math]::Round($drive.FreeSpace / 1GB, 2)
    Record-Check "Free disk space" ($freeDiskGb -ge $ReserveFreeDiskGb) `
        ("Drive $($drive.DeviceID) has $freeDiskGb GB free; reserve is $ReserveFreeDiskGb GB")
} else {
    Record-Check "Free disk space" $false `
        "Could not determine free disk space on the project drive $scriptDrive"
}

$operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem
$freeMemoryGb = [math]::Round($operatingSystem.FreePhysicalMemory / 1MB, 2)
Record-Check "Free memory" ($freeMemoryGb -ge $ReserveFreeMemoryGb) `
    ("$freeMemoryGb GB physical memory is free; reserve is $ReserveFreeMemoryGb GB")

$diskCapacity = [math]::Max(
    0,
    [math]::Floor(($freeDiskGb - $ReserveFreeDiskGb) / $DiskBudgetPerVmGb)
)
$memoryCapacity = [math]::Max(
    0,
    [math]::Floor(($freeMemoryGb - $ReserveFreeMemoryGb) / $MemoryPerVmGb)
)
$addressCapacity = $maximumTargets - $vboxMachines.Count
$safeCapacity = [int][math]::Min(
    $addressCapacity,
    [math]::Min($diskCapacity, $memoryCapacity)
)
$plannedCount = [int][math]::Min($RequestedTargetCount, $safeCapacity)
$unfulfilledCount = $RequestedTargetCount - $plannedCount

Write-Output "Free disk: $freeDiskGb GB; disk budget per VM: $DiskBudgetPerVmGb GB"
Write-Output "Free RAM: $freeMemoryGb GB; RAM per VM: $MemoryPerVmGb GB"
Write-Output "Project VMs already present: $($vboxMachines.Count)"
Write-Output "Safe additional capacity: $safeCapacity VM(s)"
Write-Output "Planned this run: $plannedCount VM(s); not planned: $unfulfilledCount"

if ($RequestedTargetCount -gt $maximumTargets) {
    Write-Output "Address limit: at most $maximumTargets additional VMs use .31 through .99."
}
if ($unfulfilledCount -gt 0 -and $memoryCapacity -lt $RequestedTargetCount) {
    Write-Output "RAM limit: $memoryCapacity VM(s) fit while retaining $ReserveFreeMemoryGb GB free."
}
if ($unfulfilledCount -gt 0 -and $diskCapacity -lt $RequestedTargetCount) {
    Write-Output "Disk limit: $diskCapacity VM(s) fit while retaining $ReserveFreeDiskGb GB free."
}
if ($unfulfilledCount -gt 0 -and $addressCapacity -lt $RequestedTargetCount) {
    Write-Output "Address limit: only $addressCapacity additional lab addresses are available."
}

Record-Check "Capacity plan" ($plannedCount -gt 0) `
    ($(if ($plannedCount -gt 0) { "$plannedCount VM(s) can be provisioned safely" } else { "No VM fits within current disk, RAM, and address limits" }))

$candidateNames = @()
$candidateNumbers = @()
for ($number = 2; $number -le 70 -and $candidateNames.Count -lt $plannedCount; $number++) {
    $name = "target{0:D2}" -f $number
    $ipAddress = "192.168.56.$(29 + $number)"
    $systemAtAddress = @(
        $registeredSystems | Where-Object {
            $_.ip_address -eq $ipAddress -and
            $_.configuration_state.vagrant_machine -ne $name
        }
    ).Count -gt 0
    $vmDirectoryExists = $false
    if (-not [string]::IsNullOrWhiteSpace($virtualBoxMachineFolder)) {
        $expectedVmDirectory = Join-Path `
            $virtualBoxMachineFolder "InfraSecure-$name"
        $vmDirectoryExists = Test-Path -LiteralPath $expectedVmDirectory
    }
    if (
        $vboxMachines -notcontains $name -and
        -not $systemAtAddress -and
        $vmDirectoryExists
    ) {
        $directoryConflicts += $name
        continue
    }
    if (
        $vboxMachines -notcontains $name -and
        -not $systemAtAddress
    ) {
        $candidateNames += $name
        $candidateNumbers += $number
    }
}

if ($directoryConflicts.Count -gt 0) {
    Write-Warning (
        "Skipping unregistered target slot(s) with existing VirtualBox " +
        "data directories: $($directoryConflicts -join ', '). " +
        "Existing VM data was left untouched."
    )
}

if ($candidateNames.Count -lt $plannedCount) {
    $plannedCount = $candidateNames.Count
    $unfulfilledCount = $RequestedTargetCount - $plannedCount
    Record-Check "Available VM slots" ($plannedCount -gt 0) `
        "Only $plannedCount unused project VM names/addresses remain"
}

if ($candidateNames.Count -gt 0 -and $vagrantCommand) {
    $configTargetCount = $candidateNumbers[-1] - 1
    $validation = Invoke-Vagrant $vagrantCommand.Source @("validate") $configTargetCount
    Record-Check "Vagrant configuration" ($validation.ExitCode -eq 0) `
        ($(if ($validation.ExitCode -eq 0) { "Vagrant configuration validation passed" } else { $validation.Output }))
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

if (-not $Provision) {
    Write-Output "Preflight passed. No VM was started. Use -Provision to execute the capacity-safe plan."
    exit 0
}
if ($plannedCount -eq 0) {
    Write-Error "No VM can be provisioned safely with the current host capacity."
    exit 2
}
if (-not $PSCmdlet.ShouldProcess(
    ($candidateNames -join ", "),
    "Create $plannedCount capacity-approved VirtualBox VM(s)"
)) {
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
        Write-Error "Password must be non-empty printable ASCII without ':' or line breaks, and both entries must match."
    }
    if ($passwordText.Length -lt 8) {
        Write-Warning "A short or common password is easy to guess. Prefer a unique passphrase for this lab VM."
    }

    Add-ProvisioningLog $machineName "vagrant-up" "started" `
        "Starting this capacity-approved VM"

    $result = Invoke-Vagrant $vagrantCommand.Source `
        @("up", $machineName) $machineConfigCount
    if ($result.ExitCode -ne 0) {
        $securePassword.Dispose()
        $passwordText = $null
        Add-ProvisioningLog $machineName "vagrant-up" "failed" `
            "Vagrant did not start the selected VM" "ProvisioningFailed"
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
    }

    Add-ProvisioningLog $machineName "vm-verification" "started" `
        "Verifying VirtualBox state and guest boot"

    $vmInfoOutput = & $vboxCommand.Source showvminfo `
        "InfraSecure-$machineName" --machinereadable 2>&1
    $vmInfoText = $vmInfoOutput | Out-String
    $stateMatch = [regex]::Match($vmInfoText, '(?m)^VMState="([^"]+)"')
    $uuidMatch = [regex]::Match($vmInfoText, '(?m)^UUID="([^"]+)"')
    $memoryMatch = [regex]::Match($vmInfoText, '(?m)^memory=(\d+)')
    $cpuMatch = [regex]::Match($vmInfoText, '(?m)^cpus=(\d+)')
    $vmState = if ($stateMatch.Success) { $stateMatch.Groups[1].Value } else { "unknown" }
    $vmUuid = if ($uuidMatch.Success) { $uuidMatch.Groups[1].Value } else { $null }
    $vmMemoryMb = if ($memoryMatch.Success) { [int]$memoryMatch.Groups[1].Value } else { 0 }
    $vmCpuCount = if ($cpuMatch.Success) { [int]$cpuMatch.Groups[1].Value } else { 0 }

    $expectedIp = "192.168.56.$(29 + $machineNumber)"
    $guestHostname = $null
    $guestIpAddress = $null
    $testAccountVerified = $false
    $guestVerified = $false
    if ($vmState -eq "running") {
        $guestHostnameResult = Invoke-Vagrant $vagrantCommand.Source `
            @("ssh", $machineName, "-c", "hostname") $machineConfigCount
        $guestAddressResult = Invoke-Vagrant $vagrantCommand.Source `
            @("ssh", $machineName, "-c", "ip -4 -o addr show") $machineConfigCount
        $testAccountResult = Invoke-Vagrant $vagrantCommand.Source `
            @("ssh", $machineName, "-c", "id -u test && id -nG test && sudo -iu test id -un") `
            $machineConfigCount
        $testAccountOutput = $testAccountResult.Output -split "\r?\n"
        $testUserName = if ($testAccountOutput.Count -gt 0) {
            $testAccountOutput[-1].Trim()
        } else {
            ""
        }
        $testAccountVerified = (
            $testAccountResult.ExitCode -eq 0 -and
            $testAccountResult.Output -match "(^|\s)sudo(\s|$)" -and
            $testUserName -eq "test"
        )
        if ($guestHostnameResult.ExitCode -eq 0) {
            $guestHostname = ($guestHostnameResult.Output -split "\r?\n" |
                Where-Object { $_ -match "infrasecure-target\d{2}" } |
                Select-Object -First 1)
        }
        if ($guestAddressResult.ExitCode -eq 0) {
            $ipMatch = [regex]::Match(
                $guestAddressResult.Output,
                "(?<![\d.])$([regex]::Escape($expectedIp))/\d+"
            )
            if ($ipMatch.Success) {
                $guestIpAddress = $expectedIp
            }
        }
        $guestVerified = (
            $guestHostname -eq "infrasecure-$machineName" -and
            $guestIpAddress -eq $expectedIp -and
            $testAccountVerified -and
            $testPasswordSet -and
            $vmUuid -and
            $vmMemoryMb -gt 0 -and
            $vmCpuCount -gt 0
        )
    }

    $vmStateForDatabase = if ($guestVerified) {
        "running"
    } else {
        "boot_verification_failed"
    }
    $vmDetails = [PSCustomObject]@{
        uuid = $vmUuid
        virtual_machine_state = $vmStateForDatabase
        vbox_state = $vmState
        system_status = if ($guestVerified) { "active" } else { "error" }
        memory_mb = $vmMemoryMb
        cpu_count = $vmCpuCount
        guest_hostname = $guestHostname
        guest_ip_address = $guestIpAddress
        guest_verified = [bool]$guestVerified
        test_user = if ($testAccountVerified) { "test" } else { $null }
        test_user_sudo = [bool]$testAccountVerified
        test_user_verified = [bool]$testAccountVerified
        test_user_password_set = [bool]$testPasswordSet
    }

    $verificationStatus = if ($guestVerified) { "succeeded" } else { "failed" }
    $verificationMessage = if ($guestVerified) {
        "VirtualBox, guest hostname/IP, and password-enabled sudo test account were verified"
    } else {
        "Guest boot, VM metadata, hostname/IP, or test-account setup could not be verified"
    }
    $verificationError = if ($guestVerified) { "" } else { "VMVerificationFailed" }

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
        Add-ProvisioningLog $machineName "dashboard-registration" "failed" `
            $registrationMessage "RegistrationFailed"
        Write-Warning (
            "$machineName remains running. Do not try to create it again; " +
            "register its existing VM details before using Dashboard VM deletion."
        )
        throw "$machineName was created but could not be fully registered in the database. $registrationMessage"
    }
    Add-ProvisioningLog $machineName "vm-verification" `
        $verificationStatus $verificationMessage $verificationError $systemId
    Add-ProvisioningLog $machineName "dashboard-registration" "succeeded" `
        "Managed VM details were saved in the dashboard" "" $systemId

    if (-not $guestVerified) {
        Write-Error "$machineName is recorded, but boot/SSH/IP verification failed. Review its Dashboard logs before retrying."
    }
    $createdCount++
    Write-Output (
        "$machineName booted and verified at $guestIpAddress; VM UUID $vmUuid, " +
        "$vmMemoryMb MB RAM, $vmCpuCount vCPU. Dashboard system ID: $systemId."
    )
    if ($testAccountVerified -and $testPasswordSet) {
        Write-Output "Test account 'test' is ready. Its password was entered locally and was not saved."
    }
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
