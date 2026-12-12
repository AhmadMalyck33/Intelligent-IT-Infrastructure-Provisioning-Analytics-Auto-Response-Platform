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
    "Get-InfraSecureSnapshotEntries",
    "Test-InfraSecureNoSnapshotsResponse"
)
