# HvDash node kit: setting up a Hyper-V host

This installs a small, read-only collector on each Hyper-V host and exposes it through a locked-down PowerShell remoting
endpoint (JEA). The Utility Appliance's Hyper-V Dashboard plugin signs in to that endpoint and asks it fixed questions.
Nothing on the host can be changed through it.

Examples use the domain CORP; replace as needed. Use a lab host or one node of a cluster first.

## What you create

| What | Purpose | Rights |
|---|---|---|
| `svc-hvdash-conn` (ordinary domain user) | The account the appliance signs in with. | None. It is only a member of the connect group. |
| `HvDash-Collectors` (global group) | Who may open the endpoint. | None of its own. |
| `svc-hvdash-run` (gMSA) | What the endpoint runs as on the host. | Local *Hyper-V Administrators* plus read-only cluster access (see step 3). |
| `HvDash-Nodes` (global group) | The hosts allowed to fetch the gMSA's password. | None. |

Two accounts on purpose: the one whose password is stored on the appliance can do nothing on a host except open this endpoint.
The appliance is Linux, so it signs in with the ordinary user account (NTLM). The gMSA is only for the endpoint on the host.

## 1. Active Directory (a domain controller or a machine with RSAT)

```powershell
# Only if the domain has no KDS root key yet (lab shortcut: effective immediately)
Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10))

New-ADGroup HvDash-Nodes -GroupScope Global -Path 'OU=Groups,DC=corp,DC=local'
Add-ADGroupMember HvDash-Nodes -Members (Get-ADComputer HV01)        # repeat for every node

New-ADGroup HvDash-Collectors -GroupScope Global -Path 'OU=Groups,DC=corp,DC=local'
New-ADUser svc-hvdash-conn -AccountPassword (Read-Host -AsSecureString 'Password') -Enabled $true -PasswordNeverExpires $true `
    -Path 'OU=Service Accounts,DC=corp,DC=local'
Add-ADGroupMember HvDash-Collectors -Members svc-hvdash-conn

New-ADServiceAccount svc-hvdash-run -DNSHostName svc-hvdash-run.corp.local -PrincipalsAllowedToRetrieveManagedPassword HvDash-Nodes
```

Restart each node (or `klist purge -li 0x3e7`) so it picks up its new group membership, then on the node:

```powershell
Install-ADServiceAccount svc-hvdash-run
Test-ADServiceAccount svc-hvdash-run        # must return True
```

## 2. WinRM over HTTPS on each node

The appliance connects to port 5986 by default and checks the certificate. The listener needs a certificate whose name matches
the host name you list in the appliance. If your own CA issued it, paste that CA's certificate into the appliance's Nodes page.

```powershell
winrm enumerate winrm/config/listener          # is there an HTTPS listener?
# If not (certificate from your CA, installed in LocalMachine\My):
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -like '*HV01*' -and $_.EnhancedKeyUsageList.FriendlyName -contains 'Server Authentication' } | Select-Object -First 1
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force
New-NetFirewallRule -DisplayName 'WinRM HTTPS' -Direction Inbound -LocalPort 5986 -Protocol TCP -Action Allow -RemoteAddress <appliance IP>
```

Plain HTTP (5985) also works: NTLM is encrypted at the message level. Untick "Use HTTPS" on the appliance if you choose that.

## 3. Rights for the run-as account (on each node)

```powershell
Add-LocalGroupMember -Group 'Hyper-V Administrators' -Member 'CORP\svc-hvdash-run$'
Grant-ClusterAccess -User 'CORP\svc-hvdash-run$' -ReadOnly          # on a cluster node
```

The storage collectors (pools, virtual disks, physical disks) may return nothing under these rights alone. They do not raise an
error, they just come back empty, and the appliance keeps the previous data and reports the collector as failing. If that
happens, add the account to the local *Administrators* group on the nodes, confirm the storage appears, and note it: finding
the minimum that works is the one thing this kit cannot know in advance.

## 4. Install the endpoint (elevated PowerShell, on each node, one at a time)

Registering the endpoint restarts WinRM briefly. Run it from this kit's folder:

```powershell
.\Install-HvDashNode.ps1 -ConnectGroup 'CORP\HvDash-Collectors' -RunAsGmsa 'CORP\svc-hvdash-run' -WhatIf
.\Install-HvDashNode.ps1 -ConnectGroup 'CORP\HvDash-Collectors' -RunAsGmsa 'CORP\svc-hvdash-run'
```

Pass the gMSA without the trailing `$` (the script strips it). Use the `$` only when granting rights, as above.

## 5. Check it from a Windows machine (optional)

```powershell
# Expect only the Get-HvDash* functions plus the JEA defaults
Invoke-Command -ComputerName HV01 -ConfigurationName HvDashCollector -ScriptBlock { Get-Command }
.\tools\Invoke-HvDashProbe.ps1 -Node HV01 -Collector Get-HvDashHostState
```

and confirm the lockdown (every one of these must be rejected):

```powershell
Invoke-Command -ComputerName HV01 -ConfigurationName HvDashCollector -ScriptBlock { Get-Process }
Invoke-Command -ComputerName HV01 -ConfigurationName HvDashCollector -ScriptBlock { Get-VM }
Invoke-Command -ComputerName HV01 -ConfigurationName HvDashCollector -ScriptBlock { Get-HvDashVhdScan -CsvPath 'C:\Windows' }
Invoke-Command -ComputerName HV01 -ConfigurationName HvDashCollector -ScriptBlock { Get-HvDashVhdScan -CsvPath 'C:\ClusterStorage\..' }
```

## 6. Point the appliance at it

On the appliance: Hyper-V, Nodes. Enter the host names, the connect account (`CORP\svc-hvdash-conn`) and its password, save, then
press **Test** next to a node. Or from its console: `sudo uappctl run hyperv-dashboard test-node HV01`, then
`sudo uappctl run hyperv-dashboard poll` to run every collector once and see the timings.

## Updating

The module version (`HvDash.Node.psd1`) and the appliance plugin move together. After the appliance is updated, download the
current kit and re-run `Install-HvDashNode.ps1` on each node. An older module answers the appliance with "the term ... is not
recognized" for any collector it does not have.
