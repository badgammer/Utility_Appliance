#requires -Version 5.1 -RunAsAdministrator
<#
.SYNOPSIS  Installs the HvDash.Node module and registers the HvDashCollector JEA endpoint on THIS node.
.PARAMETER ConnectGroup   Group allowed to CONNECT, as DOMAIN\Group. It must contain the ordinary AD user account
                          the appliance signs in with (the appliance is Linux, so it cannot be a gMSA). That group
                          gets no rights of its own on the node: it may only open this one endpoint.
.PARAMETER RunAsGmsa      gMSA the endpoint RUNS as, as DOMAIN\Name, e.g. 'CORP\svc-hvdash-run'.
                          A trailing '$' is stripped automatically. Needs the node-side rights listed in docs\SETUP.md.
.PARAMETER TranscriptDir  Where JEA writes per-session transcripts.
Run on each node, one at a time. Registering the endpoint restarts WinRM briefly.
Use -WhatIf first.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$ConnectGroup,
    [Parameter(Mandatory)][string]$RunAsGmsa,
    [string]$TranscriptDir = 'C:\ProgramData\HvDash\JeaTranscripts'
)
$ErrorActionPreference = 'Stop'
$RunAsGmsa = $RunAsGmsa.TrimEnd('$')   # New-PSSessionConfigurationFile expects DOMAIN\Name without the $

$src  = Join-Path $PSScriptRoot 'HvDash.Node'
$ver  = (Import-PowerShellDataFile (Join-Path $src 'HvDash.Node.psd1')).ModuleVersion
$dest = Join-Path $env:ProgramFiles "WindowsPowerShell\Modules\HvDash.Node\$ver"

if ($PSCmdlet.ShouldProcess($dest, 'Copy module')) {
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    Copy-Item -Path (Join-Path $src '*') -Destination $dest -Recurse -Force
}
if ($PSCmdlet.ShouldProcess($TranscriptDir, 'Create transcript directory')) {
    New-Item -ItemType Directory -Path $TranscriptDir -Force | Out-Null
}

$pssc = Join-Path $env:TEMP 'HvDashCollector.pssc'
New-PSSessionConfigurationFile -Path $pssc `
    -SessionType RestrictedRemoteServer `
    -GroupManagedServiceAccount $RunAsGmsa `
    -TranscriptDirectory $TranscriptDir `
    -RoleDefinitions @{ $ConnectGroup = @{ RoleCapabilities = 'HvDashCollector' } } `
    -Author 'HvDash' -Description 'HvDash read-only collector endpoint'

Test-PSSessionConfigurationFile -Path $pssc -Verbose | Out-Null

if ($PSCmdlet.ShouldProcess('HvDashCollector', 'Register PSSession configuration')) {
    if (Get-PSSessionConfiguration -Name HvDashCollector -ErrorAction SilentlyContinue) {
        Unregister-PSSessionConfiguration -Name HvDashCollector -Force
    }
    Register-PSSessionConfiguration -Name HvDashCollector -Path $pssc -Force | Out-Null
    Write-Host "Registered. From the appliance: Invoke-Command -ComputerName $env:COMPUTERNAME -ConfigurationName HvDashCollector -ScriptBlock { Get-Command }"
}
