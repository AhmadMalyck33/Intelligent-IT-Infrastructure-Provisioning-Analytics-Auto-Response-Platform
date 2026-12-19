function Assert-InfraSecureBackendUrl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$BackendUrl
    )

    $match = [regex]::Match(
        $BackendUrl,
        "\Ahttp://(127\.0\.0\.1|localhost):([0-9]{1,5})/?\z",
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )
    if (-not $match.Success) {
        throw (
            "BackendUrl must be http://127.0.0.1:<port> or " +
            "http://localhost:<port>."
        )
    }

    $port = [int]$match.Groups[2].Value
    if ($port -lt 1 -or $port -gt 65535) {
        throw "BackendUrl port must be between 1 and 65535."
    }

    $hostName = $match.Groups[1].Value.ToLowerInvariant()
    return "http://{0}:{1}" -f $hostName, $port
}

function Select-InfraSecureTargetSlots {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateRange(1, 69)]
        [int]$TargetCount,

        [string[]]$ExistingVmNames = @(),

        [object[]]$RegisteredSystems = @(),

        [string[]]$ExistingDirectoryNames = @(),

        [switch]$RegisterExisting
    )

    $candidates = [System.Collections.Generic.List[object]]::new()
    $directoryConflicts = [System.Collections.Generic.List[string]]::new()
    $registrationConflicts = [System.Collections.Generic.List[string]]::new()

    for ($number = 2; $number -le 70; $number++) {
        $name = "target{0:D2}" -f $number
        $ipAddress = "192.168.56.$(29 + $number)"
        $vmExists = $ExistingVmNames -contains $name

        if ($RegisterExisting) {
            if ($vmExists) {
                $systemAtAddress = @(
                    $RegisteredSystems | Where-Object {
                        $_.ip_address -eq $ipAddress -and
                        $_.configuration_state.vagrant_machine -ne $name
                    }
                ).Count -gt 0
                if ($systemAtAddress) {
                    [void]$registrationConflicts.Add($name)
                } else {
                    [void]$candidates.Add([PSCustomObject]@{
                        MachineName = $name
                        MachineNumber = $number
                        IpAddress = $ipAddress
                    })
                }
            }
        } elseif (-not $vmExists) {
            $systemAtAddress = @(
                $RegisteredSystems | Where-Object {
                    $_.ip_address -eq $ipAddress -and
                    $_.configuration_state.vagrant_machine -ne $name
                }
            ).Count -gt 0

            if (
                -not $systemAtAddress -and
                $ExistingDirectoryNames -contains $name
            ) {
                [void]$directoryConflicts.Add($name)
            } elseif (-not $systemAtAddress) {
                [void]$candidates.Add([PSCustomObject]@{
                    MachineName = $name
                    MachineNumber = $number
                    IpAddress = $ipAddress
                })
            }
        }

        if (-not $RegisterExisting -and $candidates.Count -ge $TargetCount) {
            break
        }
    }

    return [PSCustomObject]@{
        Candidates = @($candidates.ToArray())
        DirectoryConflicts = @($directoryConflicts.ToArray())
        RegistrationConflicts = @($registrationConflicts.ToArray())
    }
}

function Test-InfraSecureVmCreatedThisRun {
    [CmdletBinding()]
    param(
        [string]$CurrentUuid,
        [string[]]$PreviouslyObservedUuids = @()
    )

    if ([string]::IsNullOrWhiteSpace($CurrentUuid)) {
        return $false
    }
    return $PreviouslyObservedUuids -notcontains $CurrentUuid
}

function Test-InfraSecureVmResumableState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$VirtualBoxState,

        [Parameter(Mandatory)]
        [string]$VagrantState
    )

    $virtualBoxState = $VirtualBoxState.ToLowerInvariant()
    $vagrantState = $VagrantState.ToLowerInvariant()
    return (
        $virtualBoxState -in @("running", "poweroff", "saved") -and
        $virtualBoxState -eq $vagrantState
    )
}

function ConvertTo-InfraSecureWindowsArgument {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$Argument
    )

    $escaped = [regex]::Replace($Argument, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function Invoke-InfraSecureNativeCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Executable,

        [Parameter(Mandatory)]
        [string[]]$Arguments,

        [Parameter(Mandatory)]
        [ValidateRange(1, 86400)]
        [int]$TimeoutSeconds,

        [string]$WorkingDirectory = (Get-Location).Path,

        [AllowEmptyString()]
        [string]$StandardInput
    )

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $Executable
    $startInfo.Arguments = (
        $Arguments | ForEach-Object {
            ConvertTo-InfraSecureWindowsArgument -Argument $_
        }
    ) -join " "
    $startInfo.WorkingDirectory = $WorkingDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) {
            throw "Could not start the requested local process."
        }
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()
        if ($PSBoundParameters.ContainsKey("StandardInput")) {
            $process.StandardInput.NewLine = "`n"
            $process.StandardInput.WriteLine($StandardInput)
        }
        $process.StandardInput.Close()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try {
                $process.Kill()
                if (-not $process.WaitForExit(5000)) {
                    throw "The process did not exit after termination was requested."
                }
            } catch {
                throw (
                    "The local process timed out after $TimeoutSeconds seconds " +
                    "and could not be terminated: $($_.Exception.Message)"
                )
            }
            throw "The local process timed out after $TimeoutSeconds seconds."
        }
        $output = $outputTask.Result + $errorTask.Result
        return [PSCustomObject]@{
            ExitCode = $process.ExitCode
            Output = ([string]$output).Trim()
        }
    } finally {
        $process.Dispose()
    }
}

function Resolve-InfraSecureManagedSystem {
    [CmdletBinding()]
    param(
        [object[]]$Systems = @(),

        [Parameter(Mandatory)]
        [string]$MachineName,

        [Parameter(Mandatory)]
        [string]$SystemName,

        [Parameter(Mandatory)]
        [string]$VmUuid
    )

    $matchingSystems = @(
        $Systems | Where-Object {
            $_.configuration_state.vagrant_machine -eq $MachineName
        }
    )
    if ($matchingSystems.Count -gt 1) {
        throw "Multiple dashboard records already claim $MachineName"
    }

    $managedSystem = $matchingSystems | Select-Object -First 1
    if (
        $managedSystem -and
        $managedSystem.configuration_state.managed_by -ne
            "infrasecure-provisioner"
    ) {
        throw "A system record already uses $MachineName but is not InfraSecure-managed"
    }
    if (
        $managedSystem -and
        $managedSystem.configuration_state.vm_uuid -and
        $managedSystem.configuration_state.vm_uuid -ine $VmUuid
    ) {
        throw "The registered VM UUID for $MachineName does not match the verified VM; refusing to replace its identity."
    }
    $nameConflict = @(
        $Systems | Where-Object {
            $_.name -eq $SystemName -and
            $_.id -ne $managedSystem.id
        }
    )
    if ($nameConflict.Count -gt 0) {
        throw "A different dashboard system already uses the managed name for $MachineName"
    }

    return $managedSystem
}

function Get-InfraSecureSnapshotEntries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$MachineReadableOutput
    )

    $entries = @{}
    foreach ($line in $MachineReadableOutput -split "\r?\n") {
        if (
            $line -match
            '^Snapshot(Name|UUID)(?:-(\d+(?:-\d+)*))?="([^"]*)"$'
        ) {
            $field = if ($Matches[1] -eq "Name") { "name" } else { "uuid" }
            $index = if ($Matches[2]) { $Matches[2] } else { "" }
            if (-not $entries.ContainsKey($index)) {
                $entries[$index] = @{}
            }
            $entries[$index][$field] = $Matches[3]
        }
    }

    $snapshots = [System.Collections.Generic.List[object]]::new()
    foreach ($index in $entries.Keys) {
        $entry = $entries[$index]
        if ($entry.ContainsKey("name")) {
            [void]$snapshots.Add([PSCustomObject]@{
                name = $entry["name"]
                uuid = $entry["uuid"]
                index = $index
            })
        }
    }
    return @($snapshots.ToArray())
}

function Test-InfraSecureNoSnapshotsResponse {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$ExitCode,

        [AllowEmptyString()]
        [string]$Output
    )

    return (
        $ExitCode -ne 0 -and
        [string]::Equals(
            $Output.Trim(),
            "This machine does not have any snapshots",
            [System.StringComparison]::OrdinalIgnoreCase
        )
    )
}

Export-ModuleMember -Function @(
    "Assert-InfraSecureBackendUrl",
    "Select-InfraSecureTargetSlots",
    "Test-InfraSecureVmCreatedThisRun",
    "Test-InfraSecureVmResumableState",
    "Invoke-InfraSecureNativeCommand",
    "Resolve-InfraSecureManagedSystem",
    "Get-InfraSecureSnapshotEntries",
    "Test-InfraSecureNoSnapshotsResponse"
)
