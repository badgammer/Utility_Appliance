#requires -Version 5.1
<#
.SYNOPSIS  Lab probe: runs one collector against one node through the JEA endpoint and saves the JSON.
.EXAMPLE   .\Invoke-HvDashProbe.ps1 -Node RI-HV01 -Collector Get-HvDashVmState
.EXAMPLE   .\Invoke-HvDashProbe.ps1 -Node RI-HV01 -Collector Get-HvDashVhdScan -CsvPath 'C:\ClusterStorage\VMStorage03'
.EXAMPLE   .\Invoke-HvDashProbe.ps1 -Node HV01 -Collector Get-HvDashVhdScan -Folder 'D:\VMs'    # a host that is not in a cluster
Prints round-trip time so you can compare it against the 5s/30s/5m/60m tier budgets.
From a machine that is not in the host's domain (a workgroup host), pass -Credential, and either -UseSSL with a certificate this machine trusts
or add the host to this machine's TrustedHosts: that is a Windows-client rule; the Linux appliance does not need it.
Note: the JEA session runs in NoLanguage mode, so the remote script block must be a plain
command line. It is built as text on this side instead of using param()/& inside the block.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Node,
    [Parameter(Mandatory)]
    [ValidateSet('Get-HvDashHostState','Get-HvDashVmState','Get-HvDashClusterState',
                 'Get-HvDashStorageHealth','Get-HvDashVmInventory','Get-HvDashHostInfo',
                 'Get-HvDashLocalVolumes','Get-HvDashVhdScan')]
    [string]$Collector,
    [string[]]$CsvPath,
    [string[]]$Folder,
    [pscredential]$Credential,   # for a host in a workgroup (the local connect account)
    [switch]$UseSSL,             # use HTTPS (port 5986); the certificate must be trusted by this machine
    [string]$OutDir = (Join-Path (Get-Location) 'probe-out')
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$cmd = $Collector
if ($Collector -eq 'Get-HvDashVhdScan') {
    if (-not $CsvPath -and -not $Folder) { throw 'Get-HvDashVhdScan needs -CsvPath (a cluster volume) or -Folder (a host that is not in a cluster)' }
    if ($CsvPath -and $Folder) { throw 'Give -CsvPath or -Folder, not both' }
    $param  = if ($Folder) { '-Folder' } else { '-CsvPath' }
    $values = if ($Folder) { $Folder } else { $CsvPath }
    $quoted = ($values | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" }) -join ','
    $cmd = "$Collector $param $quoted"
}
$sb = [scriptblock]::Create($cmd)

$sw = [Diagnostics.Stopwatch]::StartNew()
$sessionArgs = @{ ComputerName = $Node; ConfigurationName = 'HvDashCollector' }
if ($Credential) { $sessionArgs.Credential = $Credential }
if ($UseSSL)     { $sessionArgs.UseSSL = $true }
$session = New-PSSession @sessionArgs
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
