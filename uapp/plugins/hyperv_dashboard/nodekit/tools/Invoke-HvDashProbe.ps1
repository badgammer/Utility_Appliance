#requires -Version 5.1
<#
.SYNOPSIS  Lab probe: runs one collector against one node through the JEA endpoint and saves the JSON.
.EXAMPLE   .\Invoke-HvDashProbe.ps1 -Node RI-HV01 -Collector Get-HvDashVmState
.EXAMPLE   .\Invoke-HvDashProbe.ps1 -Node RI-HV01 -Collector Get-HvDashVhdScan -CsvPath 'C:\ClusterStorage\VMStorage03'
Prints round-trip time so you can compare it against the 5s/30s/5m/60m tier budgets.
Note: the JEA session runs in NoLanguage mode, so the remote script block must be a plain
command line. It is built as text on this side instead of using param()/& inside the block.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Node,
    [Parameter(Mandatory)]
    [ValidateSet('Get-HvDashHostState','Get-HvDashVmState','Get-HvDashClusterState',
                 'Get-HvDashStorageHealth','Get-HvDashVmInventory','Get-HvDashHostInfo',
                 'Get-HvDashVhdScan')]
    [string]$Collector,
    [string[]]$CsvPath,
    [string]$OutDir = (Join-Path (Get-Location) 'probe-out')
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$cmd = $Collector
if ($Collector -eq 'Get-HvDashVhdScan') {
    if (-not $CsvPath) { throw '-CsvPath is required for Get-HvDashVhdScan' }
    $quoted = ($CsvPath | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" }) -join ','
    $cmd = "$Collector -CsvPath $quoted"
}
$sb = [scriptblock]::Create($cmd)

$sw = [Diagnostics.Stopwatch]::StartNew()
$session = New-PSSession -ComputerName $Node -ConfigurationName HvDashCollector
try {
    $result = Invoke-Command -Session $session -ScriptBlock $sb
} finally {
    Remove-PSSession $session
}
$sw.Stop()

$result = $result | Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
$file = Join-Path $OutDir ("{0}_{1}_{2:yyyyMMdd-HHmmss}.json" -f $Node, $Collector, (Get-Date))
$result | ConvertTo-Json -Depth 8 | Set-Content -Path $file -Encoding UTF8
"{0}: round-trip {1} ms, node-side {2} ms -> {3}" -f $Collector, $sw.ElapsedMilliseconds, $result.duration_ms, $file
