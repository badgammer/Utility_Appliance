#requires -Version 5.1 -RunAsAdministrator
<#
.SYNOPSIS  Installs the HvDash.Node module and registers the HvDashCollector JEA endpoint on THIS host.

.DESCRIPTION
  Two ways to run it. Run it on each host, one at a time. Registering the endpoint restarts WinRM briefly. Use -WhatIf first.

  DOMAIN HOST (the host can reach a domain controller; you have a connect group and a group-managed service account):
      .\Install-HvDashNode.ps1 -ConnectGroup 'CORP\HvDash-Collectors' -RunAsGmsa 'CORP\svc-hvdash-run'

  WORKGROUP HOST (no domain: a Hyper-V host on its own):
      .\Install-HvDashNode.ps1 -Local -ConfigureHttps -IPAddress 10.0.0.5 -AllowFrom 10.0.0.9
  This creates a local group (HvDash-Collectors) and a local user (hvdash-conn; it asks for its password), registers the endpoint so
  that only that group may open it, and runs the endpoint as a temporary virtual account that belongs ONLY to the groups listed in
  -VirtualAccountGroups (default: Hyper-V Administrators). With -ConfigureHttps it also makes a certificate and an HTTPS listener,
  and prints the certificate to paste into the appliance so it can be checked.

.PARAMETER ConnectGroup   (domain) Group allowed to CONNECT, as DOMAIN\Group. It must contain the ordinary account the appliance
                          signs in with (the appliance is Linux, so it cannot be a gMSA). The group gets no rights of its own on
                          the host: it may only open this one endpoint.
.PARAMETER RunAsGmsa      (domain) gMSA the endpoint RUNS as, as DOMAIN\Name, e.g. 'CORP\svc-hvdash-run'. A trailing '$' is
                          stripped automatically. Needs the host-side rights listed in SETUP.md.
.PARAMETER Local          (workgroup) Use local accounts and a virtual account instead of a domain group and a gMSA.
.PARAMETER ConnectUser    (workgroup) The local account the appliance signs in with. Created if it does not exist. Default hvdash-conn.
.PARAMETER ConnectPassword (workgroup) Its password, as a SecureString. Asked for if the account has to be created and this is not given.
.PARAMETER VirtualAccountGroups (workgroup) The only groups the endpoint's temporary account belongs to. Default 'Hyper-V Administrators'.
                          (A virtual account with NO groups would be a full local administrator, which is more than a read-only
                          collector needs; naming groups removes that.)
.PARAMETER Elevate        (workgroup) Also add 'Administrators' to the virtual account. Use it ONLY if the storage collectors come
                          back empty with the default (see SETUP.md); the endpoint still exposes nothing but the read-only functions.
.PARAMETER ConfigureHttps (workgroup) Create a self-signed certificate, an HTTPS WinRM listener on 5986 and a firewall rule, and write
                          the public certificate to C:\ProgramData\HvDash for the appliance. Skipped if an HTTPS listener already exists.
.PARAMETER DnsName        (workgroup, with -ConfigureHttps) Names the appliance will use for this host. The first is the certificate's
                          name. Default: this computer's name.
.PARAMETER IPAddress      (workgroup, with -ConfigureHttps) Add this address to the certificate, if the appliance connects by IP address.
.PARAMETER AllowFrom      (workgroup, with -ConfigureHttps) Limit the firewall rule to this remote address or range (the appliance).
.PARAMETER EnablePSRemoting (workgroup) Run Enable-PSRemoting first (needed on a host where WinRM has never been set up).
.PARAMETER TranscriptDir  Where JEA writes per-session transcripts.
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Domain')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Domain')][string]$ConnectGroup,
    [Parameter(Mandatory, ParameterSetName = 'Domain')][string]$RunAsGmsa,

    [Parameter(Mandatory, ParameterSetName = 'Local')][switch]$Local,
    [Parameter(ParameterSetName = 'Local')][string]$ConnectUser = 'hvdash-conn',
    [Parameter(ParameterSetName = 'Local')][securestring]$ConnectPassword,
    [Parameter(ParameterSetName = 'Local')][string[]]$VirtualAccountGroups = @('Hyper-V Administrators'),
    [Parameter(ParameterSetName = 'Local')][switch]$Elevate,
    [Parameter(ParameterSetName = 'Local')][switch]$ConfigureHttps,
    [Parameter(ParameterSetName = 'Local')][string[]]$DnsName,
    [Parameter(ParameterSetName = 'Local')][string]$IPAddress,
    [Parameter(ParameterSetName = 'Local')][string]$AllowFrom,
    [Parameter(ParameterSetName = 'Local')][switch]$EnablePSRemoting,

    [string]$TranscriptDir = 'C:\ProgramData\HvDash\JeaTranscripts'
)
$ErrorActionPreference = 'Stop'
$isLocal   = $PSCmdlet.ParameterSetName -eq 'Local'
$groupName = 'HvDash-Collectors'

$src  = Join-Path $PSScriptRoot 'HvDash.Node'
$ver  = (Import-PowerShellDataFile (Join-Path $src 'HvDash.Node.psd1')).ModuleVersion
$dest = Join-Path $env:ProgramFiles "WindowsPowerShell\Modules\HvDash.Node\$ver"

if ($isLocal) {
    $connectPrincipal = "$env:COMPUTERNAME\$groupName"
    if ($IPAddress) { $null = [System.Net.IPAddress]::Parse($IPAddress) }          # a typo here would make a certificate nobody can use
    if ($EnablePSRemoting) {
        if ($PSCmdlet.ShouldProcess('WinRM', 'Enable-PSRemoting')) { Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null }
    } elseif ((Get-Service WinRM).Status -ne 'Running') {
        throw "The WinRM service is not running on this host. Run 'Enable-PSRemoting -Force' (add -SkipNetworkProfileCheck if the network is Public), or run this script again with -EnablePSRemoting."
    }
} else {
    $connectPrincipal = $ConnectGroup
    $RunAsGmsa = $RunAsGmsa.TrimEnd('$')   # New-PSSessionConfigurationFile expects DOMAIN\Name without the $
}

if ($PSCmdlet.ShouldProcess($dest, 'Copy module')) {
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    Copy-Item -Path (Join-Path $src '*') -Destination $dest -Recurse -Force
}
if ($PSCmdlet.ShouldProcess($TranscriptDir, 'Create transcript directory')) {
    New-Item -ItemType Directory -Path $TranscriptDir -Force | Out-Null
}

# ---- workgroup: the local group and the local account (neither has any rights of its own)
if ($isLocal) {
    if (-not (Get-LocalGroup -Name $groupName -ErrorAction SilentlyContinue)) {
        if ($PSCmdlet.ShouldProcess($groupName, 'Create local group')) {
            New-LocalGroup -Name $groupName -Description 'May open the HvDashCollector endpoint and nothing else' | Out-Null
        }
    }
    if (-not (Get-LocalUser -Name $ConnectUser -ErrorAction SilentlyContinue)) {
        if (-not $ConnectPassword -and -not $WhatIfPreference) {
            $ConnectPassword = Read-Host -AsSecureString "Password for the new local account '$ConnectUser' (you will type it into the appliance)"
        }
        if ($PSCmdlet.ShouldProcess($ConnectUser, 'Create local user')) {
            New-LocalUser -Name $ConnectUser -Password $ConnectPassword -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires `
                -Description 'HvDash collector: no rights, may only open the HvDashCollector endpoint' | Out-Null
        }
    } else {
        Write-Host "Local user '$ConnectUser' already exists; its password is left as it is."
    }
    $member = @(Get-LocalGroupMember -Group $groupName -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*\$ConnectUser" })
    if (-not $member -and $PSCmdlet.ShouldProcess("$groupName", "Add $ConnectUser")) {
        Add-LocalGroupMember -Group $groupName -Member $ConnectUser
    }
}

# ---- the endpoint
$pssc = Join-Path $env:TEMP 'HvDashCollector.pssc'
$config = @{
    Path                = $pssc
    SessionType         = 'RestrictedRemoteServer'
    TranscriptDirectory = $TranscriptDir
    RoleDefinitions     = @{ $connectPrincipal = @{ RoleCapabilities = 'HvDashCollector' } }
    Author              = 'HvDash'
    Description         = 'HvDash read-only collector endpoint'
}
if ($isLocal) {
    $vgroups = @($VirtualAccountGroups)
    if ($Elevate -and ($vgroups -notcontains 'Administrators')) { $vgroups += 'Administrators' }
    New-PSSessionConfigurationFile @config -RunAsVirtualAccount -RunAsVirtualAccountGroups $vgroups
} else {
    New-PSSessionConfigurationFile @config -GroupManagedServiceAccount $RunAsGmsa
}

Test-PSSessionConfigurationFile -Path $pssc -Verbose | Out-Null

if ($PSCmdlet.ShouldProcess('HvDashCollector', 'Register PSSession configuration')) {
    if (Get-PSSessionConfiguration -Name HvDashCollector -ErrorAction SilentlyContinue) {
        Unregister-PSSessionConfiguration -Name HvDashCollector -Force
    }
    Register-PSSessionConfiguration -Name HvDashCollector -Path $pssc -Force | Out-Null

    # Show who may open the endpoint. Registering with role definitions is expected to grant that group access; this makes it visible.
    $perm = [string](Get-PSSessionConfiguration -Name HvDashCollector).Permission
    Write-Host "Who may open the HvDashCollector endpoint: $perm"
    if ($perm -notmatch [regex]::Escape(($connectPrincipal -split '\\')[-1])) {
        Write-Warning "'$connectPrincipal' is not in that list, so the appliance's account will be refused. Grant it access with: Set-PSSessionConfiguration -Name HvDashCollector -ShowSecurityDescriptorUI"
    }
    Write-Host "Registered. From a Windows machine that can reach this host: Invoke-Command -ComputerName $env:COMPUTERNAME -ConfigurationName HvDashCollector -ScriptBlock { Get-Command }"
}

# ---- workgroup: an HTTPS listener with a certificate the appliance can be told to trust
if ($isLocal -and $ConfigureHttps) {
    $names = @($DnsName)
    if (-not $names) { $names = @($env:COMPUTERNAME) }
    $cn  = $names[0]
    $san = (($names | ForEach-Object { "DNS=$_" }) -join '&')
    if ($IPAddress) { $san += "&IPAddress=$IPAddress" }

    $existing = @(Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' })
    if ($existing.Count -gt 0) {
        Write-Warning 'An HTTPS WinRM listener already exists and is left as it is. If its certificate is not one the appliance trusts, paste that certificate (or its CA) into the appliance, or remove the listener and run this again.'
    } elseif ($PSCmdlet.ShouldProcess('WinRM HTTPS on port 5986', 'Create a certificate, a listener and a firewall rule')) {
        # -DnsName and a custom subject alternative name cannot be combined, so the names go in the extension too.
        $cert = New-SelfSignedCertificate -Subject "CN=$cn" -FriendlyName 'HvDash WinRM' `
            -TextExtension @("2.5.29.17={text}$san", '2.5.29.37={text}1.3.6.1.5.5.7.3.1') `
            -CertStoreLocation Cert:\LocalMachine\My -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(5)
        New-WSManInstance -ResourceURI winrm/config/Listener -SelectorSet @{ Transport = 'HTTPS'; Address = '*' } `
            -ValueSet @{ Hostname = $cn; CertificateThumbprint = $cert.Thumbprint } | Out-Null

        $rule = @{ DisplayName = 'HvDash WinRM HTTPS (5986)'; Direction = 'Inbound'; Protocol = 'TCP'; LocalPort = 5986; Action = 'Allow' }
        if ($AllowFrom) { $rule.RemoteAddress = $AllowFrom }
        if (-not (Get-NetFirewallRule -DisplayName $rule.DisplayName -ErrorAction SilentlyContinue)) { New-NetFirewallRule @rule | Out-Null }

        $pemDir  = 'C:\ProgramData\HvDash'
        New-Item -ItemType Directory -Path $pemDir -Force | Out-Null
        $pemPath = Join-Path $pemDir "hvdash-$($env:COMPUTERNAME).pem"
        $b64 = [Convert]::ToBase64String($cert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
        "-----BEGIN CERTIFICATE-----`r`n$b64`r`n-----END CERTIFICATE-----" | Set-Content -Path $pemPath -Encoding ascii

        $shown = (@($names) + @($IPAddress)) | Where-Object { $_ }
        Write-Host ''
        Write-Host "HTTPS listener created for: $($shown -join ', '). Certificate saved to $pemPath"
        Write-Host 'On the appliance, Hyper-V > Nodes, paste this into "CA certificate to trust":'
        Write-Host ''
        Get-Content $pemPath | Write-Host
    }
}

if ($isLocal) {
    $target = if ($IPAddress) { "$env:COMPUTERNAME or $IPAddress" } else { $env:COMPUTERNAME }
    Write-Host ''
    Write-Host "On the appliance (Hyper-V > Nodes): connect account '$ConnectUser' (or '$env:COMPUTERNAME\$ConnectUser') with the password you chose,"
    Write-Host "endpoint HvDashCollector, and list this host by $target."
}
