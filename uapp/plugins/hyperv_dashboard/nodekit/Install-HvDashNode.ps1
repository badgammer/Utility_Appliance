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
                          the public certificate to C:\ProgramData\HvDash for the appliance. A listener this installer made earlier is reused if its certificate is still good
                          and carries the names asked for, and replaced if not.
.PARAMETER DnsName        (workgroup, with -ConfigureHttps) Names the appliance will use for this host. The first is the certificate's
                          name. Default: this computer's name.
.PARAMETER IPAddress      (workgroup, with -ConfigureHttps) Add this address to the certificate, if the appliance connects by IP address.
.PARAMETER AllowFrom      (workgroup, with -ConfigureHttps) Limit the firewall rule to this remote address or range (the appliance).
.PARAMETER EnablePSRemoting (workgroup) Run Enable-PSRemoting first (needed on a host where WinRM has never been set up).
.PARAMETER ReplaceHttpsListener (workgroup, with -ConfigureHttps) Replace an HTTPS WinRM listener whose certificate this installer did not make. Without it such a
                          listener is left alone. A listener whose certificate this installer DID make is replaced automatically when that certificate is
                          missing, expiring, or does not carry the names and address asked for now.
.PARAMETER SkipSelfTest   (workgroup) Do not test the finished endpoint by connecting to it from this host as the connect account.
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
    [Parameter(ParameterSetName = 'Local')][switch]$ReplaceHttpsListener,
    [Parameter(ParameterSetName = 'Local')][switch]$SkipSelfTest,

    [string]$TranscriptDir = 'C:\ProgramData\HvDash\JeaTranscripts'
)
$ErrorActionPreference = 'Stop'
$isLocal   = $PSCmdlet.ParameterSetName -eq 'Local'
$groupName = 'HvDash-Collectors'

$src  = Join-Path $PSScriptRoot 'HvDash.Node'
$ver  = (Import-PowerShellDataFile (Join-Path $src 'HvDash.Node.psd1')).ModuleVersion
$expectedFunctionNames = @((Import-PowerShellDataFile (Join-Path $src 'HvDash.Node.psd1')).FunctionsToExport)
$expectedFunctions = $expectedFunctionNames.Count

# The module goes DIRECTLY in its own folder, not in a version subfolder (...\HvDash.Node\0.3.0). Windows looks for a JEA role definition
# (RoleCapabilities\HvDashCollector.psrc) one level inside each module folder and does not look inside version folders, so with a version
# folder the endpoint registers fine and then fails every connection with "Could not find the role capability" (PowerShell issue #4105).
# $env:ProgramW6432 is the real "Program Files" even from a 32-bit PowerShell, whose $env:ProgramFiles is the x86 folder WinRM does not search.
$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$dest     = Join-Path $programFiles 'WindowsPowerShell\Modules\HvDash.Node'
$roleName = 'HvDashCollector'
$roleFile = Join-Path $dest "RoleCapabilities\$roleName.psrc"

function Find-HvDashRoleCapability {
    # What Windows does to find a role definition: <each folder in the machine module path>\<each module folder>\RoleCapabilities\<name>.psrc.
    param([string]$Name)
    $dirs = @([Environment]::GetEnvironmentVariable('PSModulePath', 'Machine') -split ';') + @(Join-Path $programFiles 'WindowsPowerShell\Modules')
    foreach ($dir in ($dirs | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        foreach ($module in @(Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue)) {
            $candidate = Join-Path $module.FullName "RoleCapabilities\$Name.psrc"
            if (Test-Path -LiteralPath $candidate) { $candidate }
        }
    }
}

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

function Set-HvDashRoleModules {
    # The role definition names the modules the collectors' commands come from (CimCmdlets, Hyper-V, Storage, NetAdapter...). A restricted endpoint loads
    # only a few basic modules by itself, so without them every collector fails with "CommandNotFoundException". Naming a module the host does NOT have
    # makes every session fail to start, so this keeps only the modules that exist here, and adds FailoverClusters when the host has it.
    param([string]$RoleFile)
    $original = [System.IO.File]::ReadAllText($RoleFile)
    $declared = @((Import-PowerShellDataFile -Path $RoleFile).ModulesToImport)
    $want = @($declared) + @('FailoverClusters' | Where-Object { $declared -notcontains $_ })
    $keep = @()
    $missing = @()
    foreach ($m in $want) {
        if ($m -eq 'HvDash.Node' -or (Get-Module -ListAvailable -Name $m -ErrorAction SilentlyContinue)) { $keep += $m } else { $missing += $m }
    }
    $list = ($keep | ForEach-Object { "'$_'" }) -join ', '
    $updated = $original -replace '(?m)^(\s*ModulesToImport\s*=\s*)@\([^)]*\)', ('${1}@(' + $list + ')')
    [System.IO.File]::WriteAllText($RoleFile, $updated, (New-Object System.Text.ASCIIEncoding))
    $check = @((Import-PowerShellDataFile -Path $RoleFile).ModulesToImport)
    if (($check -join ',') -ne ($keep -join ',')) {
        [System.IO.File]::WriteAllText($RoleFile, $original, (New-Object System.Text.ASCIIEncoding))
        throw "Could not write the module list into $RoleFile (it reads back as: $($check -join ', ')). The original file was restored."
    }
    [pscustomobject]@{ Loaded = $keep; Missing = $missing }
}

function Get-HvDashHttpsListeners {
    # Each HTTPS WinRM listener with the certificate it points at ($null in Certificate when that certificate no longer exists).
    foreach ($l in @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | Where-Object { $_.Keys -contains 'Transport=HTTPS' })) {
        $thumb = [string]@(Get-ChildItem $l.PSPath | Where-Object { $_.Name -eq 'CertificateThumbprint' })[0].Value
        $cert = $null
        if ($thumb) { $cert = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $thumb } | Select-Object -First 1 }
        [pscustomobject]@{ Path = $l.PSPath; Thumbprint = $thumb; Certificate = $cert }
    }
}

function Test-HvDashEndpointEndToEnd {
    # Connects to the finished endpoint from THIS host as the connect account and runs every collector, then tries commands that must be refused.
    # This is the same thing the appliance does, so a problem shows up here, during the installation, with the real error. Never fatal.
    param([string]$User, [securestring]$Password, [string[]]$Functions)
    $cred = New-Object System.Management.Automation.PSCredential($User, $Password)
    $session = $null
    try {
        $session = New-PSSession -ComputerName localhost -ConfigurationName HvDashCollector -Credential $cred -ErrorAction Stop
    } catch {
        Write-Warning "Could not open the endpoint from this host to test it, so it was not tested: $($_.Exception.Message)"
        return
    }
    try {
        $failed = 0
        foreach ($fn in $Functions) {
            $text = if ($fn -eq 'Get-HvDashVhdScan') { "$fn -Folder 'C:\ProgramData\Microsoft\Windows\Hyper-V' -Json" } else { "$fn -Json" }
            try {
                $out = @(Invoke-Command -Session $session -ScriptBlock ([scriptblock]::Create($text)) -ErrorAction Stop)
                if ($out.Count -ge 1 -and ([string]$out[-1]).StartsWith('{"schema"')) {
                    Write-Host ("  ok      {0}" -f $fn)
                } else {
                    $failed++
                    Write-Warning ("  FAILED  {0}: it returned {1} item(s) and none of them is the collector's answer" -f $fn, $out.Count)
                }
            } catch {
                $failed++
                Write-Warning ("  FAILED  {0}: {1}" -f $fn, $_.Exception.Message)
            }
        }
        $leaked = @()
        foreach ($text in @('Get-VM', 'Get-CimInstance -ClassName Win32_OperatingSystem', 'Get-Process', 'Get-ChildItem C:\')) {
            try {
                $null = Invoke-Command -Session $session -ScriptBlock ([scriptblock]::Create($text)) -ErrorAction Stop
                $leaked += $text
            } catch { }
        }
        if ($leaked.Count -gt 0) {
            Write-Warning "The endpoint also ALLOWS: $($leaked -join '; '). It is meant to allow only the Get-HvDash functions. Do not use it until this is understood."
        } else {
            Write-Host '  ok      commands that must be refused (Get-VM, Get-CimInstance, Get-Process, Get-ChildItem) are refused'
        }
        if ($failed -eq 0 -and $leaked.Count -eq 0) { Write-Host 'Self-test passed: every collector works through the endpoint, and nothing else is allowed.' }
        elseif ($failed -gt 0) { Write-Warning "$failed collector(s) failed through the endpoint. The appliance will see the same errors. Send them (or the lines above) for diagnosis." }
    } finally {
        if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue }
    }
}

function Write-HvDashCertificate {
    # Saves the certificate as PEM and prints it and its SHA-256 fingerprint, in the format the appliance's "Check certificate" shows.
    param($Cert, [string]$Why)
    $pemDir  = 'C:\ProgramData\HvDash'
    New-Item -ItemType Directory -Path $pemDir -Force | Out-Null
    $pemPath = Join-Path $pemDir "hvdash-$($env:COMPUTERNAME).pem"
    $b64 = [Convert]::ToBase64String($Cert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
    "-----BEGIN CERTIFICATE-----`r`n$b64`r`n-----END CERTIFICATE-----" | Set-Content -Path $pemPath -Encoding ascii
    $fingerprint = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($Cert.RawData)).Replace('-', ':')
    Write-Host ''
    Write-Host "$Why Certificate saved to $pemPath"
    Write-Host "SHA-256 fingerprint: $fingerprint"
    Write-Host 'On the appliance, Hyper-V > Nodes, either press "Check certificate" next to this host and compare that fingerprint, or paste this into "CA certificate to trust":'
    Write-Host ''
    Get-Content $pemPath | Write-Host
}

if ($PSCmdlet.ShouldProcess($dest, "Install module version $ver (replacing any earlier copy, including a version folder left by an older installer)")) {
    if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    Copy-Item -Path (Join-Path $src '*') -Destination $dest -Recurse -Force
    $found = @(Find-HvDashRoleCapability $roleName)
    if ($found.Count -eq 0) {
        throw "The role definition $roleName.psrc was copied to $roleFile but Windows would not find it there: it is not directly inside a module folder under the machine module path. Check the folders in the machine PSModulePath."
    }
    Write-Host "Module installed to $dest. Windows will find the role definition at: $($found[0])"
    $mods = Set-HvDashRoleModules $roleFile
    Write-Host "The endpoint loads these modules for the collectors: $($mods.Loaded -join ', ')"
    foreach ($m in $mods.Missing) {
        if ($m -eq 'FailoverClusters') { Write-Host "  ($m is not installed on this host, which is normal for a host that is not in a cluster: left out.)" }
        else { Write-Warning "The module '$m' is not installed on this host, so it was left out and the collectors that need it will fail. Install the Hyper-V PowerShell module / the missing Windows feature." }
    }
}
if ($PSCmdlet.ShouldProcess($TranscriptDir, 'Create transcript directory')) {
    New-Item -ItemType Directory -Path $TranscriptDir -Force | Out-Null
}

# ---- workgroup: the local group and the local account (neither has any rights of its own)
if ($isLocal) {
    if (-not (Get-LocalGroup -Name $groupName -ErrorAction SilentlyContinue)) {
        if ($PSCmdlet.ShouldProcess($groupName, 'Create local group')) {
            New-LocalGroup -Name $groupName -Description 'HvDash collector: may open the endpoint' | Out-Null
        }
    }
    if (-not (Get-LocalUser -Name $ConnectUser -ErrorAction SilentlyContinue)) {
        if (-not $ConnectPassword -and -not $WhatIfPreference) {
            $ConnectPassword = Read-Host -AsSecureString "Password for the new local account '$ConnectUser' (you will type it into the appliance)"
        }
        if ($PSCmdlet.ShouldProcess($ConnectUser, 'Create local user')) {
            New-LocalUser -Name $ConnectUser -Password $ConnectPassword -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires `
                -Description 'HvDash collector: no rights, endpoint only' | Out-Null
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
function Test-HvDashEndpoint {
    # Asks Windows what the endpoint gives this user. This is the step that fails when the role definition cannot be found, so doing it here
    # finds the problem during installation instead of at the appliance's first connection.
    param([string]$User, [int]$Expected)
    try {
        $cmds = @(Get-PSSessionCapability -ConfigurationName HvDashCollector -Username $User -ErrorAction Stop | Where-Object { $_.Name -like 'Get-HvDash*' })
        [pscustomobject]@{ Ok = ($cmds.Count -eq $Expected); Count = $cmds.Count; Error = $null }
    } catch {
        [pscustomobject]@{ Ok = $false; Count = 0; Error = $_.Exception.Message }
    }
}

# First by the role's name (the normal way). On a workgroup host, if Windows says it cannot find the role definition, register again naming
# the file itself (supported on Windows 10 1703 / Server 2016 and later).
$attempts = if ($isLocal) { @($false, $true) } else { @($false) }
foreach ($explicit in $attempts) {
    $role = if ($explicit) { @{ RoleCapabilityFiles = $roleFile } } else { @{ RoleCapabilities = $roleName } }
    $pssc = Join-Path $env:TEMP 'HvDashCollector.pssc'
    $config = @{
        Path                = $pssc
        SessionType         = 'RestrictedRemoteServer'
        TranscriptDirectory = $TranscriptDir
        RoleDefinitions     = @{ $connectPrincipal = $role }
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

    if (-not $PSCmdlet.ShouldProcess('HvDashCollector', 'Register PSSession configuration')) { break }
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
    if (-not $isLocal) { break }     # a domain host: there is no single account to ask about here

    $user  = "$env:COMPUTERNAME\$ConnectUser"
    $check = Test-HvDashEndpoint $user $expectedFunctions
    if ($check.Ok) {
        Write-Host "Checked: the endpoint gives $user all $($check.Count) collector functions$(if ($explicit) { ' (the role definition is referenced by its full path)' })."
        break
    }
    if ($check.Error -notmatch 'role capabilit') {
        Write-Warning "Could not confirm what the endpoint gives $user ($($check.Count) of $expectedFunctions collector functions): $($check.Error)"
        break
    }
    if ($explicit) {
        Write-Warning "Windows still cannot find the role definition: $($check.Error)"
        break
    }
    Write-Warning 'Windows could not find the role definition by name. Registering the endpoint again with the role definition''s full path.'
}
Write-Host "Registered. From a Windows machine that can reach this host: Invoke-Command -ComputerName $env:COMPUTERNAME -ConfigurationName HvDashCollector -ScriptBlock { Get-Command }"

# ---- workgroup: test the finished endpoint exactly as the appliance will use it
if ($isLocal -and -not $SkipSelfTest -and -not $WhatIfPreference) {
    if (-not $ConnectPassword) {
        $ConnectPassword = Read-Host -AsSecureString "Password of '$ConnectUser', to test the endpoint from this host (press Enter to skip the test)"
        if ($ConnectPassword -and $ConnectPassword.Length -eq 0) { $ConnectPassword = $null }
    }
    if ($ConnectPassword) {
        Write-Host ''
        Write-Host "Testing the endpoint from this host as $env:COMPUTERNAME\$ConnectUser (the same calls the appliance makes):"
        try {
            Test-HvDashEndpointEndToEnd "$env:COMPUTERNAME\$ConnectUser" $ConnectPassword $expectedFunctionNames
        } catch {
            Write-Warning "The self-test itself failed to run: $($_.Exception.Message)"
        }
    } else {
        Write-Host 'The endpoint was not tested (no password given). The appliance''s Test button, or "uappctl run hyperv-dashboard poll", will show whether it works.'
    }
}

# ---- workgroup: an HTTPS listener with a certificate the appliance can be told to trust
if ($isLocal -and $ConfigureHttps) {
    $names = @($DnsName)
    if (-not $names) { $names = @($env:COMPUTERNAME) }
    $cn  = $names[0]
    $san = (($names | ForEach-Object { "DNS=$_" }) -join '&')
    if ($IPAddress) { $san += "&IPAddress=$IPAddress" }
    $shown = @(@($names) + @($IPAddress) | Where-Object { $_ })
    # The certificate's friendly name carries the names it was made for, so a later run can tell whether it still matches what is being asked for now.
    $friendly = 'HvDash WinRM: ' + ((@($shown | ForEach-Object { $_.ToLowerInvariant() }) | Sort-Object -Unique) -join ', ')

    # What is there now? An HTTPS listener is kept only if it is still good; one whose certificate was deleted, has expired or does not carry the
    # names and address asked for is replaced. (A certificate this installer did not make is left alone unless -ReplaceHttpsListener is given.)
    $reuse = $null
    $foreign = $null
    $replace = @()
    foreach ($l in @(Get-HvDashHttpsListeners)) {
        if (-not $l.Certificate) {
            $replace += [pscustomobject]@{ Listener = $l; Why = 'its certificate no longer exists (it was deleted)' }
        } elseif ($l.Certificate.FriendlyName -like 'HvDash WinRM*') {
            if ($l.Certificate.FriendlyName -ne $friendly) {
                $replace += [pscustomobject]@{ Listener = $l; Why = "its certificate was made for different names ('$($l.Certificate.FriendlyName)', now wanted: '$friendly')" }
            } elseif ($l.Certificate.NotAfter -le (Get-Date).AddDays(30)) {
                $replace += [pscustomobject]@{ Listener = $l; Why = "its certificate expires on $($l.Certificate.NotAfter.ToString('yyyy-MM-dd'))" }
            } else {
                $reuse = $l.Certificate
            }
        } elseif ($ReplaceHttpsListener) {
            $replace += [pscustomobject]@{ Listener = $l; Why = "it uses a certificate this installer did not make ('$($l.Certificate.Subject)') and -ReplaceHttpsListener was given" }
        } else {
            $foreign = $l.Certificate
        }
    }

    foreach ($r in $replace) {
        if ($PSCmdlet.ShouldProcess("the HTTPS WinRM listener ($($r.Listener.Thumbprint))", "Remove it: $($r.Why)")) {
            Remove-Item -LiteralPath $r.Listener.Path -Recurse -Force
            Write-Host "Removed the HTTPS listener: $($r.Why)."
        }
    }
    if ($replace.Count -gt 0 -and -not $WhatIfPreference) {
        # Certificates this installer made earlier and that no listener uses any more.
        Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -like 'HvDash WinRM*' -and ($reuse -eq $null -or $_.Thumbprint -ne $reuse.Thumbprint) } | Remove-Item -ErrorAction SilentlyContinue
    }

    $cert = $null
    if ($reuse) {
        $cert = $reuse
        Write-Host "The existing HTTPS listener already uses a good certificate for: $($shown -join ', ') (expires $($cert.NotAfter.ToString('yyyy-MM-dd'))). It is kept."
    } elseif ($foreign) {
        Write-Warning "An HTTPS WinRM listener that uses a certificate this installer did not make ('$($foreign.Subject)') is left as it is. If the appliance does not trust it, press ""Check certificate"" on the appliance, or run this again with -ReplaceHttpsListener to replace it with one made for: $($shown -join ', ')."
        $cert = $foreign
    } elseif ($PSCmdlet.ShouldProcess('WinRM HTTPS on port 5986', "Create a certificate for $($shown -join ', '), a listener and a firewall rule")) {
        # -DnsName and a custom subject alternative name cannot be combined, so the names go in the extension too.
        $cert = New-SelfSignedCertificate -Subject "CN=$cn" -FriendlyName $friendly `
            -TextExtension @("2.5.29.17={text}$san", '2.5.29.37={text}1.3.6.1.5.5.7.3.1') `
            -CertStoreLocation Cert:\LocalMachine\My -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(5)
        New-WSManInstance -ResourceURI winrm/config/Listener -SelectorSet @{ Transport = 'HTTPS'; Address = '*' } `
            -ValueSet @{ Hostname = $cn; CertificateThumbprint = $cert.Thumbprint } | Out-Null
    }

    if ($cert -and -not $WhatIfPreference) {
        $rule = @{ DisplayName = 'HvDash WinRM HTTPS (5986)'; Direction = 'Inbound'; Protocol = 'TCP'; LocalPort = 5986; Action = 'Allow' }
        if ($AllowFrom) { $rule.RemoteAddress = $AllowFrom }
        if (Get-NetFirewallRule -DisplayName $rule.DisplayName -ErrorAction SilentlyContinue) {
            if ($AllowFrom) { Set-NetFirewallRule -DisplayName $rule.DisplayName -RemoteAddress $AllowFrom }      # a later run's address wins
        } else {
            New-NetFirewallRule @rule | Out-Null
        }
        $why = if ($reuse) { "HTTPS listener kept for: $($shown -join ', ')." } elseif ($foreign) { 'The existing HTTPS listener presents this certificate.' } else { "HTTPS listener created for: $($shown -join ', ')." }
        Write-HvDashCertificate $cert $why
    }
}

if ($isLocal) {
    $target = if ($IPAddress) { "$env:COMPUTERNAME or $IPAddress" } else { $env:COMPUTERNAME }
    Write-Host ''
    Write-Host "On the appliance (Hyper-V > Nodes): connect account '$ConnectUser' (or '$env:COMPUTERNAME\$ConnectUser') with the password you chose,"
    Write-Host "endpoint HvDashCollector, and list this host by $target."
}
