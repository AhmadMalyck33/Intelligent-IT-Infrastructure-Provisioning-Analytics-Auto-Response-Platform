$helpersPath = Join-Path `
    $PSScriptRoot `
    "..\..\infrastructure\multi-machine\ProvisioningHelpers.psm1"
Import-Module -Name $helpersPath -Force

Describe "InfraSecure provisioner validation and slot selection" {
    It "accepts the two supported loopback backend hosts with explicit ports" {
        $ipUrl = Assert-InfraSecureBackendUrl `
            -BackendUrl "http://127.0.0.1:5001"
        $hostUrl = Assert-InfraSecureBackendUrl `
            -BackendUrl "http://localhost:5000/"

        if ($ipUrl -ne "http://127.0.0.1:5001") {
            throw "Unexpected normalized IP loopback URL: $ipUrl"
        }
        if ($hostUrl -ne "http://localhost:5000") {
            throw "Unexpected normalized localhost URL: $hostUrl"
        }
    }

    It "rejects invalid backend URLs before they can be used" {
        $invalidUrls = @(
            "https://127.0.0.1:5001",
            "http://192.168.56.1:5001",
            "http://127.0.0.1",
            "http://localhost:0",
            "http://localhost:65536",
            "http://localhost:5001/api"
        )

        foreach ($url in $invalidUrls) {
            $threw = $false
            try {
                Assert-InfraSecureBackendUrl -BackendUrl $url
            } catch {
                $threw = $true
            }
            if (-not $threw) {
                throw "Expected invalid BackendUrl to be rejected: $url"
            }
        }
    }

    It "selects only unused slots and reports orphaned VM directories" {
        $systems = @(
            [PSCustomObject]@{
                ip_address = "192.168.56.32"
                configuration_state = @{
                    vagrant_machine = "unrelated-machine"
                }
            }
        )
        $selection = Select-InfraSecureTargetSlots `
            -TargetCount 3 `
            -ExistingVmNames @("target02") `
            -RegisteredSystems $systems `
            -ExistingDirectoryNames @("target04")

        $names = @($selection.Candidates | ForEach-Object MachineName)
        if (($names -join ",") -ne "target05,target06,target07") {
            throw "Unexpected available slots: $($names -join ',')"
        }
        if (($selection.DirectoryConflicts -join ",") -ne "target04") {
            throw "Expected target04 to be reported as a directory conflict."
        }
    }

    It "selects only existing VM slots in registration mode" {
        $selection = Select-InfraSecureTargetSlots `
            -TargetCount 69 `
            -ExistingVmNames @("target03", "target05", "not-a-target") `
            -RegisterExisting
        $names = @($selection.Candidates | ForEach-Object MachineName)

        if (($names -join ",") -ne "target03,target05") {
            throw "Unexpected existing VM slots: $($names -join ',')"
        }
    }

    It "does not select an existing VM with an IP assigned to another system" {
        $selection = Select-InfraSecureTargetSlots `
            -TargetCount 69 `
            -ExistingVmNames @("target03") `
            -RegisteredSystems @(
                [PSCustomObject]@{
                    ip_address = "192.168.56.32"
                    configuration_state = @{
                        vagrant_machine = "different-machine"
                    }
                }
            ) `
            -RegisterExisting

        if ($selection.Candidates.Count -ne 0) {
            throw "A conflicting VM registration slot was selected."
        }
        if (($selection.RegistrationConflicts -join ",") -ne "target03") {
            throw "The conflicting slot was not reported."
        }
    }

    It "only approves cleanup when the VM UUID is new to this run" {
        if (
            -not (Test-InfraSecureVmCreatedThisRun `
                -CurrentUuid "new-uuid" `
                -PreviouslyObservedUuids @("old-uuid"))
        ) {
            throw "A new VM UUID should be eligible for cleanup."
        }
        if (
            Test-InfraSecureVmCreatedThisRun `
                -CurrentUuid "old-uuid" `
                -PreviouslyObservedUuids @("old-uuid")
        ) {
            throw "A UUID observed before this run must not be cleaned up."
        }
    }

    It "parses UUIDs for nested machine-readable snapshots" {
        $snapshots = Get-InfraSecureSnapshotEntries -MachineReadableOutput @'
SnapshotName="InfraSecure-Recovery-Baseline"
SnapshotUUID="c9373a4f-6141-4803-aa53-1ee18c2dc40a"
SnapshotName-1="Parent"
SnapshotUUID-1="b5a2a3f4-d06f-47cd-9630-dd38df8bda32"
SnapshotName-1-1="Nested"
SnapshotUUID-1-1="4f5b27ab-2ec4-4fdc-b41b-7f42812fbc23"
'@
        $nested = $snapshots | Where-Object name -eq "Nested"

        if ($snapshots.Count -ne 3) {
            throw "Expected the parser to return all nested snapshot entries."
        }
        if (
            $nested.uuid -ne
            "4f5b27ab-2ec4-4fdc-b41b-7f42812fbc23"
        ) {
            throw "The nested snapshot UUID was not parsed correctly."
        }
    }

    It "treats only VirtualBox's exact no-snapshots error as an empty result" {
        if (
            -not (Test-InfraSecureNoSnapshotsResponse `
                -ExitCode 1 `
                -Output "This machine does not have any snapshots")
        ) {
            throw "The exact no-snapshots response should be accepted."
        }
        if (
            Test-InfraSecureNoSnapshotsResponse `
                -ExitCode 1 `
                -Output "Could not inspect snapshot storage"
        ) {
            throw "An unrelated snapshot error must remain a failure."
        }
        if (
            Test-InfraSecureNoSnapshotsResponse `
                -ExitCode 0 `
                -Output "This machine does not have any snapshots"
        ) {
            throw "A successful command must not be reclassified as an error."
        }
    }
}
