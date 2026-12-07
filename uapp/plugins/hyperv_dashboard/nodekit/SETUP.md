# HvDash node kit: setting up a Hyper-V host

This installs a small, read-only collector on each Hyper-V host and exposes it through a locked-down PowerShell remoting
endpoint (JEA). The Utility Appliance's Hyper-V Dashboard plugin signs in to that endpoint and asks it fixed questions.
Nothing on the host can be changed through it.

**Which section do I follow?**

| Your host | Follow |
|---|---|
| A **single host in a workgroup** (no domain, no domain controller) | [Single host in a workgroup](#single-host-in-a-workgroup) below. No Active Directory, no gMSA, no cluster steps. |
| Hosts **in a domain** (a cluster, or standalone hosts that are domain-joined) | Sections 1 to 6 below. |

Examples in the domain sections use the domain CORP; replace as needed. Use a lab host or one node of a cluster first.

---

## Single host in a workgroup

Everything is done on the host, in an elevated PowerShell prompt, plus a few fields on the appliance. There is nothing to create in
Active Directory because there is no Active Directory: the installer makes a local group and a local user instead, and runs the
endpoint as a temporary account that belongs only to the *Hyper-V Administrators* group (not a full administrator).

What it creates on the host:

| What | Purpose | Rights |
|---|---|---|
| Local user `hvdash-conn` | The account the appliance signs in with. | None. It is only in the group below. |
| Local group `HvDash-Collectors` | The only principal allowed to open the endpoint. | None of its own. |
| A virtual account (per session, automatic) | What the endpoint runs as. | Member of *Hyper-V Administrators* only. |
| An HTTPS WinRM listener and a self-signed certificate (with `-ConfigureHttps`) | Encrypted, checked connections from the appliance. | |

### 1. Check WinRM

```powershell
Get-Service WinRM                          # must be Running (Windows Server normally has it on)
Get-NetConnectionProfile                   # a "Public" network blocks Enable-PSRemoting unless you add -SkipNetworkProfileCheck
```
If WinRM has never been set up, add `-EnablePSRemoting` to the install command below.

### 2. Install the endpoint, with an HTTPS listener

**Easiest: let the appliance write the command for you.** On the appliance, open Hyper-V, **Nodes**, "Install on a host", "A single host in a workgroup". Fill
in the host name and IP address the appliance will use to reach this host, leave "Only accept connections from" as the appliance's own address, and press
**Download Install-HvDash.ps1**. Copy that one file to the host (it contains this whole kit, and checks that it arrived intact) and run, in an elevated prompt:

```powershell
.\Install-HvDash.ps1 -WhatIf        # shows what it would do and changes nothing
.\Install-HvDash.ps1
```

If Windows refuses to run it because it came from the Internet: `Unblock-File .\Install-HvDash.ps1`, or `powershell -ExecutionPolicy Bypass -File .\Install-HvDash.ps1`.
It has two extra switches: `-Elevate` and `-EnablePSRemoting` (see below), and `-ExtractTo C:\HvDash` unpacks the kit without installing anything.
The file contains no password; it asks for the new local account's password on the host. Then go to step 3.

**Or by hand**, from this kit's folder. Use `-WhatIf` first. Registering the endpoint restarts WinRM briefly.

```powershell
# the appliance reaches the host by name (DNS resolves it) or by IP address; give what it will use. -AllowFrom limits the firewall rule.
.\Install-HvDashNode.ps1 -Local -ConfigureHttps -DnsName HV01 -IPAddress 10.0.0.5 -AllowFrom 10.0.0.9 -WhatIf
.\Install-HvDashNode.ps1 -Local -ConfigureHttps -DnsName HV01 -IPAddress 10.0.0.5 -AllowFrom 10.0.0.9
```

It asks for a password for `hvdash-conn` (choose a long random one: you type it into the appliance once). It then prints **who may open the
endpoint**, and, because of `-ConfigureHttps`, a block that starts `-----BEGIN CERTIFICATE-----`.

* **`-DnsName` / `-IPAddress` must match how the appliance will connect.** The certificate is checked: connecting by an address that is not
  in the certificate, or by a name that is not, is refused. Give both if you are not sure.
* If you have no DNS for the host, list it on the appliance by IP address and pass that address with `-IPAddress`.
* Check the line "Who may open the HvDashCollector endpoint" names `HV01\HvDash-Collectors`. If it does not, the installer warns; grant access with
  `Set-PSSessionConfiguration -Name HvDashCollector -ShowSecurityDescriptorUI`.

Plain HTTP (port 5985) also works with NTLM (the traffic is encrypted at the message level) and needs no certificate: skip `-ConfigureHttps`
and untick "Use HTTPS" on the appliance. HTTPS is recommended.

### 3. Tell the appliance

Hyper-V, **Nodes**:

* **Hosts to poll**: `HV01` (or the IP address you gave `-IPAddress`).
* **Connect account**: `hvdash-conn` (if it is refused, try `HV01\hvdash-conn`), and the password.
* **Certificate**, either way (leave "Check the node's TLS certificate" ticked once it works):
  * **Easiest: save the host first, then press "Check certificate" next to it.** It shows the certificate the host presents and whether this appliance would accept it, and
    **Trust this certificate** saves it. Compare the fingerprint it shows with the `SHA-256 fingerprint:` line the installer printed on the host before you trust it.
  * Or paste the whole `-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----` block the installer printed (it is also in `C:\ProgramData\HvDash\hvdash-HV01.pem`) into
    "CA certificate to trust". Line breaks, indentation and a missing header or footer are forgiven.
  * The address you list the host by must be **inside** the certificate (that is what `-IPAddress` and `-DnsName` are for). "Check certificate" says so if it is not.
  * (Advice elsewhere to run `openssl s_client ...` is for the appliance's Linux console; Windows does not have `openssl`. The button does the same.)

Save, press **Test** next to the host, then from the appliance's console run `sudo uappctl run hyperv-dashboard poll`.

### 4. What a single host shows

The Overview, Hosts, VMs and Alerts pages work as for a cluster. Two things differ:

* **Storage** lists the host's own disks by drive letter (`HV01 C:`, `HV01 D:`) with free space and low-space alerts. A disk mounted only in a
  folder, with no drive letter, is not listed.
* **Findings** (orphaned disk files, leftover checkpoint chains) search only the folders the host's VMs were found in, plus any you add on the Nodes
  page ("Disk files on a host that is not in a cluster"). The operating-system folders and the whole system drive are refused, both on the appliance and on
  the host, so the endpoint cannot be used to browse the system.

Physical-disk health appears only if Windows can see the disks themselves. Behind a hardware RAID controller it usually cannot: use the controller's own tools
for drive health.

### 5. If the storage information is empty

The collector runs as a virtual account in *Hyper-V Administrators*. The storage cmdlets may need more and, when they lack it, return nothing instead of an
error (the appliance then keeps what it had and flags the collector as failing). To find out whether that is the cause, re-run the installer with `-Elevate`,
which also puts the virtual account in *Administrators*:

```powershell
.\Install-HvDashNode.ps1 -Local -Elevate        # add -ConfigureHttps ... again only if the listener should be recreated; an existing one is left alone
```
The endpoint still exposes nothing but the read-only functions, and `-Elevate` only affects what those functions can read. If the storage appears, note that in
your records; if it does not, the cause is something else (a RAID controller, for example). Take `-Elevate` back by running the installer without it.

### 6. If the appliance says the endpoint "cannot find its role definition"

The appliance's Test button (or `poll`) reports this when the sign-in worked and the endpoint exists, but Windows cannot find `HvDashCollector.psrc`. Windows looks for a role definition
**directly inside** each module folder (`...\Modules\HvDash.Node\RoleCapabilities\`) and does **not** search version folders (`...\HvDash.Node\0.3.0\...`) (PowerShell issue #4105). Installers
before plugin version 1.1.1 used a version folder. **Fix: download a new `Install-HvDash.ps1` from the appliance and run it again**: it replaces the old copy, installs the module directly under
`HvDash.Node`, checks that Windows can find the role definition before it registers anything, and (workgroup host) asks Windows what the endpoint grants the account.

To repair a host by hand, without re-running the installer:

```powershell
$m = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules\HvDash.Node'
Get-ChildItem $m -Recurse | Select-Object -ExpandProperty FullName     # you want HvDash.Node.psd1 and RoleCapabilities\HvDashCollector.psrc directly under $m
# if they are under a version folder, move them up one level and remove the folder
Get-ChildItem $m -Directory | Where-Object Name -match '^\d+(\.\d+)+$' | ForEach-Object {
    Copy-Item (Join-Path $_.FullName '*') $m -Recurse -Force
    Remove-Item $_.FullName -Recurse -Force
}
# ask Windows what the endpoint gives the account (workgroup host); this is what the appliance's connection does
Get-PSSessionCapability -ConfigurationName HvDashCollector -Username "$env:COMPUTERNAME\hvdash-conn" | Where-Object Name -like 'Get-HvDash*' | Select-Object Name
```
You should see all the `Get-HvDash...` functions. If the command still says it cannot find the role capability, run `Restart-Service WinRM` and try again.

### 7. Check the lockdown (optional, from a Windows machine)

```powershell
$cred = Get-Credential HV01\hvdash-conn
.\tools\Invoke-HvDashProbe.ps1 -Node HV01 -Collector Get-HvDashHostState -Credential $cred -UseSSL
.\tools\Invoke-HvDashProbe.ps1 -Node HV01 -Collector Get-HvDashVhdScan -Folder 'D:\VMs' -Credential $cred -UseSSL
```
(This Windows machine must trust the certificate, or use plain HTTP and have the host in its TrustedHosts: that rule is for Windows clients only; the Linux
appliance does not need it.) These must be refused: `Get-Process`, `Get-VM`, and `Get-HvDashVhdScan -Folder 'C:\Windows'`.

---

## Domain host (a cluster, or domain-joined standalone hosts)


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

Registering the endpoint restarts WinRM briefly. You can also have the appliance generate a one-file installer with these two names already filled in
(Hyper-V, Nodes, "Install on a host", "A host in a domain"): copy `Install-HvDash.ps1` to the node and run it with `-WhatIf` first, then without. Or run it from this kit's folder:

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
