[CmdletBinding()]
param(
    [ValidateRange(0, 69)]
    [int]$AdditionalTargets = 4,

    [string]$OutputPath,

    [switch]$Force
)

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $PSScriptRoot "..\inventory\multi_lab.ini"
}

$OutputPath = [System.IO.Path]::GetFullPath($OutputPath)
$outputDirectory = Split-Path -Parent $OutputPath

if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
    throw "Inventory output directory does not exist: $outputDirectory"
}

if ((Test-Path -LiteralPath $OutputPath) -and -not $Force) {
    throw "Inventory already exists; use -Force only when you intend to replace it: $OutputPath"
}

$inventoryLines = New-Object "System.Collections.Generic.List[string]"
[void]$inventoryLines.Add("[linux_targets]")
[void]$inventoryLines.Add("ubuntu_target01 ansible_host=192.168.56.30 ansible_user=vagrant ansible_ssh_private_key_file=/home/kali/.ssh/fyp_ansible ansible_python_interpreter=/usr/bin/python3")

for ($index = 0; $index -lt $AdditionalTargets; $index++) {
    $machineNumber = $index + 2
    $machineName = "ubuntu_target{0:D2}" -f $machineNumber
    $ipAddress = "192.168.56.{0}" -f (31 + $index)
    [void]$inventoryLines.Add("$machineName ansible_host=$ipAddress ansible_user=vagrant ansible_ssh_private_key_file=/home/kali/.ssh/fyp_ansible ansible_python_interpreter=/usr/bin/python3")
}

[System.IO.File]::WriteAllLines($OutputPath, $inventoryLines.ToArray(), [System.Text.Encoding]::ASCII)
Write-Output "Generated Ansible inventory: $OutputPath"
