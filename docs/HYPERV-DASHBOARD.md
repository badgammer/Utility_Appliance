# Hyper-V Dashboard (`hyperv-dashboard`)

A read-only dashboard for Hyper-V hosts, failover clusters, Storage Spaces Direct, and **single hosts in a workgroup**. It shows what Windows Admin Center
shows for hosts and VMs without the wait, and it adds the disk problems that are easy to miss: orphaned VHD files and the
differencing disks a failed backup leaves behind. It is customer-specific by design: one appliance per customer, nothing
shared, no MSP console.

It **reads only**. Nothing on a host can be changed through it, and the appliance listens on no new port: the collector only
makes outbound WinRM connections to the hosts.

Enable it from the Plugins page, or `sudo uappctl plugin enable hyperv-dashboard` (this installs `pypsrp`, the PowerShell
remoting client, and starts the collector service). Then follow "Setting it up" below.

## What you see

| Page | What it shows |
|---|---|
| **Overview** | Hosts up, VMs running, open alerts, the fullest volume; each cluster and standalone host; nodes that stopped answering. Refreshes its numbers every 10 seconds. |
| **Hosts** | CPU and memory now and over 6 hours, VM counts, uptime, hardware, cluster node state and drain status. A host's page adds charts (6 hours to 30 days), its VMs and network adapters. |
| **VMs** | Every VM with state, host, CPU, memory (assigned and demand), uptime and IP address. Filter by name, state, host, cluster or flag; sort by CPU, memory or uptime. A VM's page has charts, its disks with the **chain of differencing disks behind each one**, and its adapters. |
| **Storage** | Cluster shared volumes (size, free space, 7-day trend, owner, redirected I/O, whether Storage Spaces Direct backs them), pools, virtual disks, physical disks (health, wear, temperature, errors) and repair jobs. |
| **Findings** | VMs with a hidden checkpoint chain, disk files no VM uses (with a CSV download), orphaned change-tracking files, VMs split across volumes, unreadable disks. |
| **Alerts** | What is wrong now and what cleared recently; acknowledge. |
| **Collectors** | What each call to each node costs and whether it works. First place to look when something is empty. |
| **Nodes** | The hosts, the account to connect with, intervals and thresholds, a **Test** button per host, and the node kit download. |

## How it works

```
 appliance (Linux)                                         each Hyper-V host
 +--------------------+      WinRM, port 5986 (HTTPS)     +------------------------------------+
 | collector service  | ---------------------------------> | JEA endpoint "HvDashCollector"     |
 |  one session per   |   connect account (ordinary user)  |  exposes only the Get-HvDash*      |
 |  (node, lane)      | <--------------------------------- |  functions; runs as a gMSA         |
 |  -> SQLite         |   one JSON text per call           |  read-only; no shell, no scripts   |
 +--------------------+                                    +------------------------------------+
```

- **Pull, not push.** The appliance asks each host. There is no agent, no scheduled task on the hosts, no token, no ingest
  endpoint on the appliance. (The original roadmap line said "ingest API"; the HvDash design this builds on was already a pull
  design, which exposes less.)
- **Two accounts on purpose.** The account whose password the appliance stores (the *connect account*) is an ordinary domain user
  in one group and nothing else; it can open the one endpoint and cannot log on to a host. The endpoint *runs as* a group-managed
  service account (gMSA) that has the read rights, and nobody holds its password.
- **A fixed menu.** The appliance can ask for seven things (below), sent as commands, never as script text. The endpoint runs in
  NoLanguage mode and would refuse a script. `Get-HvDashVhdScan` accepts only a cluster volume root and rejects `..`; the
  appliance applies the same rule before it asks.

| Collector | Runs on | Default every | Gives |
|---|---|---|---|
| `host_state` | every node | 10 s | CPU, memory, uptime, cluster node state |
| `vm_state` | every node | 10 s | state, CPU, memory, uptime, heartbeat of the VMs it owns |
| `cluster_state` | one node per cluster | 15 s | cluster, node states, VM group states, CSVs (space, owner, redirected I/O) |
| `storage_health` | one node per cluster | 5 min | pools, virtual disks, physical disks, repair jobs |
| `host_info` | every node | 1 h | hardware, OS, network adapters |
| `host_volumes` | every node **not in a cluster** | 5 min | the host's own fixed disks: size and free space (a single host's storage) |
| `vm_inventory` | every node | 1 h | each VM's disks, adapters, checkpoint count, config path |
| `vhd_scan` | the node that owns each cluster volume; on a host not in a cluster, that host, for the folders its VMs live in | 1 h | every VHD/VHDX/AVHDX and change-tracking file, with its parent link |

- **Each node has two sessions.** The live polls (host, VM, cluster) use one; the long ones (storage, inventory, VHD scan) use the
  other. A runspace runs one command at a time, so a five-minute scan on the live session would freeze the live numbers.
- **The lead node.** For cluster-level collectors the first reachable node in your list is asked, and it stays the lead; it changes
  when it stops answering or when the cluster collectors fail on it three times in a row.
- **A dead host is retried gently** (back-off up to a minute for live polls, 15 minutes for the slow ones) and is picked up again
  as soon as one try works.
- **History.** One sample per series per minute is kept 24 hours; 15-minute min/average/max rollups are kept 90 days
  (both adjustable). The 7-day volume trend and the 30-day charts come from the rollups.

## Setting it up

1. **On the nodes.** Download the node kit from the Nodes page and follow its `SETUP.md`. For hosts in a domain: create the connect account
   and group and the run-as gMSA, make sure WinRM has an HTTPS listener, and run `Install-HvDashNode.ps1` on each host (use `-WhatIf` first). For a
   **single host in a workgroup**: one command, `Install-HvDashNode.ps1 -Local -ConfigureHttps ...` (see "A single host" below).
   Start with one lab host or one node of a cluster. Registering the endpoint restarts WinRM briefly.
   **The appliance can write the command for you:** Hyper-V, Nodes, "Install on a host" generates **one script**, `Install-HvDash.ps1`, with the kit inside it and
   your settings filled in (see "The one-file installer" below). Copy it to the host and run it.
2. **On the appliance.** Hyper-V, Nodes: list **every** host by its own computer name, enter the connect account
   (`CORP\svc-hvdash-conn`) and password, save. If the WinRM certificates come from your own CA, paste its certificate so they can
   be checked (certificate checking is on by default).
3. **Check it.** Press **Test** next to a host, or from the console:
   ```
   sudo uappctl run hyperv-dashboard test-node HV01
   sudo uappctl run hyperv-dashboard poll
   ```
   `poll` runs every collector once, one call at a time, and prints the round-trip time of each and what failed and why.
   Run it before trusting the live view.
4. Choose which emails you want on the Notifications page (listed below).

## The one-file installer

**Hyper-V, Nodes, Install on a host** downloads `Install-HvDash.ps1`: a single PowerShell script that carries the whole node kit inside it (as a compressed block of text),
unpacks it to a temporary folder, and runs `Install-HvDashNode.ps1` with the settings you chose on the page. One file to copy, nothing to unzip, nothing to remember.

- **Two forms.** *A single host in a workgroup*: whether to set up HTTPS, the host name(s) and IP address the appliance will use (they go into the certificate), which address the
  host's firewall should accept (it suggests the address you reached the appliance at, when that is an IP address), and the local account name. *A host in a domain*: the connect group
  and the run-as gMSA. Settings are checked before a script is produced; a bad value sends you back to the form with the reason.
- **Run it** in an elevated PowerShell prompt on the host: `.\Install-HvDash.ps1 -WhatIf` first (it changes nothing), then `.\Install-HvDash.ps1`. Extra switches: `-ExtractTo <folder>` unpacks the kit and stops,
  and, for a workgroup host, `-Elevate` and `-EnablePSRemoting`. If Windows refuses it because it came from the Internet, `Unblock-File` it or start it with `powershell -ExecutionPolicy Bypass -File`.
- **It always matches the appliance.** The kit is generated from the files shipped in this plugin, so the script, the collectors and the plugin are the same version. After you update the
  appliance, download a new script. The header of the file names the plugin and module versions and the kit's SHA-256.
- **It tests the finished endpoint from the host.** On a workgroup host it asks for the connect account's password (unless it just created the account; Enter skips, `-SkipSelfTest` disables it),
  connects to its own endpoint as that account, runs every collector, and checks that `Get-VM`, `Get-CimInstance`, `Get-Process` and `Get-ChildItem` are refused. It prints each collector's
  real error. It never stops the installation, and the same problems are shown on the appliance.
- **It loads the modules the collectors need.** The role definition lists `CimCmdlets`, `Hyper-V`, `Storage` and `NetAdapter` (and `FailoverClusters` when the host has it) so the collectors' own
  commands exist in the session; a module the host lacks is left out rather than named, because naming a missing module makes every session fail. Loading a module does not make its commands available to the
  person connecting (only the `Get-HvDash` functions are), which the self-test checks.
- **It replaces its own stale HTTPS certificate.** On a second run, a listener whose certificate it made is kept if still good for the names asked for, and replaced if the certificate was deleted, is expiring or
  was made for other names. A certificate it did not make is left alone unless `-ReplaceHttpsListener` is given. `-WhatIf` says what would be replaced and why.
- **It checks the host as well as itself.** Before it registers anything it proves Windows can find the endpoint's role definition (the module is installed directly under `HvDash.Node`,
  not in a version folder, which Windows does not search); on a workgroup host it afterwards asks Windows what the endpoint gives the connect account, and if Windows cannot find the role definition by name
  it registers the endpoint again naming the file's full path. A warning at the end of the run means one of those did not work.
- **It checks itself.** A script copied through a remote console is easily cut short or altered. The script carries the kit's SHA-256 and refuses to run if the bytes do not match, with a message to
  download it again and copy it as a file rather than pasting its text.
- **It contains no secret.** No password, no token, no address of the appliance beyond what you typed. If it has to create the local account, the *installer on the host* asks for that account's password.
- **What a form value can do.** Everything typed is validated against a strict pattern before it is written (names, addresses and account names cannot contain a quote, a `#`, a line break, a `$` or any
  character that could end a string or a comment), and then written only inside a single-quoted string. A value is never evaluated as code. Downloads are recorded in the plugin's audit log.
- **Prefer the plain files?** The same page links the whole kit as `HvDash-NodeKit.zip`; the script contains exactly that zip.

## A single host (not in a cluster, usually a workgroup)

One Hyper-V host on its own works, with the same node kit and the same pages. The differences:

**Setup needs no Active Directory.** `Install-HvDashNode.ps1 -Local` creates a local group (`HvDash-Collectors`) and a local user (`hvdash-conn`),
registers the endpoint so only that group can open it, and runs the endpoint as a temporary virtual account that belongs **only** to *Hyper-V Administrators*
(a virtual account with no groups would be a full local administrator, which a read-only collector does not need). With `-ConfigureHttps` it also creates a
self-signed certificate, an HTTPS listener and a firewall rule, and prints the certificate. You paste that certificate into the Nodes page under "CA certificate to
trust", so the connection is encrypted **and checked**, with no certificate authority involved. `-DnsName` and `-IPAddress` must match how the appliance connects:
a certificate is only accepted for the names and addresses inside it.

**The host's disks are the volumes.** There are no cluster shared volumes, so the host's own fixed disks (those with a drive letter) are stored as volumes
(`HV01 C:`, `HV01 D:`), with free space, a 7-day trend and the same low-space alerts. They are named with the host because every host has a `D:`.

**Disk files are searched in the folders the VMs live in.** A cluster volume is searched from its root. A whole drive must not be, so for a host not in a
cluster the appliance works out the folders from what the host reports about its VMs (for the layout Hyper-V Manager makes, `<root>\<VM name>\Virtual Hard
Disks`, that is `<root>`, one level above all the VM folders, which is where a deleted VM's leftover disk is found), and you can add folders on the Nodes page. The
Nodes page shows exactly what is searched. The same rule is enforced on the host: **the operating-system folders (Windows, Program Files, other users' profiles, most of
ProgramData) and the whole system drive are refused**, so the endpoint cannot be used to browse the system. Findings for the host (orphaned files, leftover
checkpoint chains) then work as they do for a cluster, and are judged as soon as that one host has been polled and inventoried.

**Physical-disk health** appears when Windows can see the disks. Behind a hardware RAID controller it usually cannot, and Windows reports the controller's virtual
disk as healthy whatever the drives are doing: use the controller's own tools for drive health.

**Sign-in is NTLM with the local account.** Enter `hvdash-conn` (or `HOSTNAME\hvdash-conn`) as the connect account. There is no domain to fall back on.

**If storage information is empty** the virtual account may need more than *Hyper-V Administrators*. Re-run the installer with `-Elevate`, which adds *Administrators* to it;
the endpoint still exposes only the read-only functions. This is also the quickest way to answer the "rights for the run-as account" question below for your hardware.

### Why list every node

The appliance learns a VM from the host that owns it. A node that is not in the list contributes no VMs, so those VMs are
missing, and **every disk those VMs use would look orphaned**. For that reason, disk findings (orphans, hidden chains, split
storage) are **withheld for any cluster in which a node is not listed or has not yet delivered its first VM inventory**, with the
reason shown on the Findings page. The Overview and Nodes pages warn when a cluster reports hosts you did not list.

List nodes by their real computer name, not by an alias (such as the cluster name): an answer that says it came from a different
host than the one asked is refused, so data cannot be filed under the wrong host. IP addresses are accepted (the name check is
then skipped).

## Alerts and email

A rule yields a *condition*; an alert opens only after the condition has lasted its time, and clears by itself a minute after the
condition is gone. Warning and critical alerts are emailed (info is shown on the page only). A failed send is retried every five
minutes for up to a day; an all-clear email is sent only if the alert email was. Three or more alerts of one kind at once go as one
digest. Acknowledging marks it seen and silences nothing.

| Alert | Severity | After | Notification |
|---|---|---|---|
| A host stopped answering | critical | 90 s (adjustable) | `hyperv-dashboard.node_unreachable` |
| The cluster reports a node Down / Isolated; or a volume offline; or redirected I/O | critical / critical / warning | 60 s / 60 s / 10 min | `.cluster_problem` |
| A node is Paused (maintenance) | info | | shown only |
| A volume under 15% free (warning) or 8% (critical), including a single host's own disks (its system drive too) | | 5 min | `.capacity` |
| A pool, virtual disk or physical disk not Healthy; SSD wear over 90% | warning or critical | 2 min / 1 h | `.storage_health` |
| A VM in a Critical state (critical, 2 min); a clustered VM the cluster reports Failed (critical) or PartialOnline (warning), 5 min | | | `.vm_problem` |
| A collector keeps failing on a reachable host (3 in a row, nothing good for 5 min) | warning | | `.collector_failing` |
| Hidden checkpoint chain; orphan disk files; orphan change-tracking files; VM across volumes | warning / info | 2 h (adjustable) | `.findings` (**off by default**) |
| Any of the above cleared | | | `.resolved` |

**A scan that has never worked is not a clean volume.** A volume whose disk files have not been read successfully (the scan has not run yet, or has failed every time) has no files, so it would show no orphans and no leftover chains, exactly like a healthy one. The Findings page (and `uappctl run hyperv-dashboard findings`) therefore lists each such volume with the reason, above the lists. Other volumes' results are still shown, because one failed scan does not make them wrong. A volume that was read once and later fails is not a gap: its data is there, and the failing collector raises its own alert.

Two things are deliberately **not** alerted: a host that is unreachable raises one alert, not also one per collector and one from
the cluster; and findings for a cluster the appliance cannot fully see (above). The 2-hour wait on disk findings exists because
a running backup legitimately creates and removes differencing disks for a while.

## When a node shows no data

A node is only called **answering** when data has actually arrived from it. The Overview, Nodes, Collectors and Hosts pages, the dashboard card, the plugin's health and
`uappctl run hyperv-dashboard status` all use the same five states:

| State | Meaning | Where to look |
|---|---|---|
| **not polled yet** | Nothing has been asked of it yet. | Wait a few seconds; check the collector is running. |
| **connected, waiting for the first data** | It replied; the first answers are arriving. | Nothing, briefly. |
| **answering** | Data is arriving and nothing is failing. | |
| **answering, some collectors failing** | Data arrives, but one or more collectors keep failing (twice in a row, or never worked). | The reason is listed under the node, in the node's own words. |
| **answering, but no data is arriving** | The sign-in works and the endpoint exists, but the host collector fails every time, so there is nothing for this host. | The reason is on the Overview ("Nodes that need attention"), Nodes and Collectors pages. |
| **unreachable** | The call did not get through (network, sign-in, certificate, endpoint). | The reason is shown; for a certificate, use **Check certificate**. |

Earlier versions said "answering" whenever a call got a reply, even an error, and cleared the node's last error when that happened: a host whose every collector failed looked
healthy and the reason was only in a table on the Collectors page. Two consequences were also fixed: such a node no longer counts as "recently heard from" for the
purposes of deleting its VMs (a host whose VM list cannot be read is never taken as having none), and the Hosts page no longer shows a clustered node as **up** (what the
cluster says) when nothing at all is arriving from the node itself.

A host listed by **IP address** is matched to its volumes by what the host itself reports as its name. (Earlier it was matched by cutting the address at its first dot, so
`172.18.0.19` became `172` and its volumes were never scanned.)

## Certificates (Check certificate, Trust this certificate)

Connections to a node are HTTPS and the certificate is checked. When that fails, "not trusted" says little. On **Hyper-V > Nodes**, **Check certificate** next to a host connects, takes
the certificate the host presents (a bare TLS handshake: no sign-in, no password, nothing sent) and says, in plain words:

- whether **the name or address you list the host by is in the certificate**: this is the usual cause. A certificate is only accepted for the names and addresses inside it, so if you
  list the host as `172.18.0.19` the certificate must carry that address (the installer's `-IPAddress`), or list the host by a name that is in it;
- whether it has **expired** or is **not valid yet**, whether it is marked for server authentication, and who issued it;
- whether the certificate you saved is **the same one** the host presents (compared by SHA-256 fingerprint), or an older one, or another host's.

If the certificate is **self-signed**, covers the host's address and is within its dates, **Trust this certificate** saves it as trusted: no pasting. Before it does, compare the fingerprint
shown with the one the installer printed on the host (`SHA-256 fingerprint:`): a certificate fetched over a connection that is not yet verified proves only that the same certificate is
there now, so the fingerprint is the check that it is the host's own. Trusting fetches the certificate again and refuses if it changed. A certificate issued by a certificate authority is
not trusted this way (OpenSSL does not take someone else's certificate as its own trust anchor): paste the **authority's** certificate instead.

Pasting also got more forgiving: line breaks of any length, indentation, Windows line endings, text around the certificate (a prompt), several certificates, and a certificate copied without its
BEGIN/END lines are all accepted and stored clean. A certificate that is cut short, altered, or something else is refused with the reason, and a private key is always refused.

The commands `openssl s_client ...` that appear in some troubleshooting advice are for the **appliance's Linux console**, not for the Windows host (Windows has no `openssl`); the Check
certificate button does the same job without a console.

## Rights for the run-as account (an open item, deliberately visible)

The run-as account starts with local *Hyper-V Administrators* and read-only cluster access. **The storage cmdlets (pools, virtual
disks, physical disks) often need more, and when they lack it they do not raise an error: they return nothing.** The module runs
them with `-ErrorAction SilentlyContinue`, so on a node without the right they come back empty.

The appliance will not treat that as "the storage is gone":

- an empty storage report for a cluster that has storage is **refused**: the previous data stays and the run is recorded as failed
  (visible on the Collectors page and, after three in a row, as a `collector_failing` alert saying which right is probably missing);
- an empty VHD scan of a volume that had files is refused once, and accepted if the next scan agrees.

To find the minimum: add the account to local *Administrators* on a lab node, confirm the storage appears, then try removing it.
Record the result in the node kit's `SETUP.md`. This cannot be known in advance.

## Console

```
sudo uappctl run hyperv-dashboard status              # collector running?, nodes, per-collector timing
sudo uappctl run hyperv-dashboard poll [--only host_state,vm_state]
sudo uappctl run hyperv-dashboard test-node [HV01]
sudo uappctl run hyperv-dashboard alerts
sudo uappctl run hyperv-dashboard findings            # tab-separated: orphan files, hidden chains
```
The commands run as the service account (the database must never be created by root). The collector's log is under **Logs**
(`hyperv-dashboard`) and `journalctl -u uapp-plugin-hyperv-dashboard-collector`.

## Data and what is kept

`/var/lib/uapp/plugins/hyperv-dashboard/hyperv.db` (SQLite, WAL, mode 0600). It derives from the HvDash schema v1; the header of
`schema.sql` lists what changed. Nothing in it is a secret except what the nodes report about themselves. The connect account's
password is in the plugin's `config.yaml` (0600, `/etc/uapp/plugins/hyperv-dashboard/`), like the other plugins' credentials.
A VM that disappears from its (healthy) host is marked removed after 15 minutes and deleted after 30 days; a host that is not
answering keeps its VMs as they were.

## What has and has not been tested

**Tested** (the suite, `tests/test_hv_*.py`): the schema; settings validation; the transport against a stand-in for `pypsrp` with the same
interface (sessions, reuse, the retry after a dropped idle session, timeouts and stopping a hung call, error classification);
ingest of realistic envelopes (including every shape PowerShell can collapse a result into); the scheduler; alert rules, their
lifecycle and the owed-email logic; the collector runtime with real worker threads; the collector as a real process
polling fixture files; every web page and form; the console commands; a clean install with `pypsrp` absent; and static checks of
the PowerShell kit (the module, the role capability and the appliance's list agree; every collector honours `-Json`; the module
contains no command that changes anything).

**Not tested, because it needs a real Windows host:**

- The PowerShell itself. There is no PowerShell where this was built. The kit is the earlier HvDash module plus: a `-Json` switch on
  every collector (so one string comes back), a new `Get-HvDashHostInfo`, and the matching manifest, role and probe changes. The
  *original* functions of the earlier HvDash prototype had also not been run on a real node. Expect to fix
  small things on first contact.
- **That a module named in the role definition keeps its commands hidden from the person connecting, and that the file system provider named in `VisibleProviders` is enough for the folder scan.**
  JEA is documented to work this way and the installer's self-test checks both on every install (it tries `Get-VM`, `Get-CimInstance`, `Get-Process` and `Get-ChildItem`, and scans a harmless
  folder), but neither has been seen to pass on a real host yet.
- **A class of failure no test here can show:** inside a restricted endpoint eight commands (`Select-Object`, `Measure-Object`, `Get-Command`, `Get-Help`, `Get-FormatData`, `Out-Default`,
  `Clear-Host`, `Exit-PSSession`) are replaced by cut-down copies, for the module's own code too. The module calls none of them, and a test fails if one is added, but a different restriction
  could exist that I do not know about. Two such failures were found on the first real host (a missing module, then `Select-Object -First`); the installer's self-test and the appliance's pages are
  there to show the next one at once.
- The real `pypsrp` session against a real JEA endpoint: NTLM from a Linux appliance to a gMSA-backed endpoint, the
  `configuration_name` behaviour, and that the output arrives as a single string. The code uses the documented `pypsrp` interface
  and the stand-in has the same shape, but only a real connection proves it.
- Kerberos sign-in. It is selectable but needs the appliance configured for your realm; NTLM is the tested path.

**For the one-file installer, specifically.** The generation is tested: the file is plain ASCII with Windows line endings and no byte-order mark (Windows PowerShell 5.1 misreads anything else in a script), the kit
inside it is byte-for-byte the kit the zip download serves, the hash in the file matches, every parameter it passes exists in the right parameter set of the real `Install-HvDashNode.ps1`, `-WhatIf` is handed on to it, and
hostile input in every field is refused (and, were validation bypassed, the writer still refuses or quotes it). **Not tested, because there is no PowerShell where this was built:** that Windows PowerShell 5.1 actually runs the
script: the here-string of about 26 KB (about 330 lines of text, 30 KB for the whole script), `Get-FileHash`, unpacking with `System.IO.Compression.ZipFile`, and the splatted call. Run it with `-WhatIf` on a lab host first. A first run on a real host found two problems I could not see from here: a local-account description over Windows' 48-character limit, and the version-folder layout above; the first real connection then got as far as the endpoint's own error, which shows the TLS connection, the local-account sign-in and the endpoint's access list work (certificate trust too, if "Check the node's TLS certificate" was ticked).

**For the single-host / workgroup path, specifically.** The appliance side is tested: local-volume ingest, folder suggestion and scheduling, the folder rule (in Python,
and the PowerShell copy of it is checked character for character against it), upgrading an existing database, a single listed host run end to end through the real collector
process, and the certificate behavior (a self-signed certificate pasted as the trusted CA is accepted for the names and addresses inside it and refused otherwise, checked
with a real TLS server on Python 3.12). **Not tested, because it needs a Windows host:**

- `Install-HvDashNode.ps1 -Local` itself: creating the local user and group, registering the endpoint with a local group as the allowed principal (the installer prints
  who can open it and warns if the group is missing, because I could not confirm the group is granted access automatically), the virtual account being limited to the
  groups named, `New-SelfSignedCertificate` with a combined DNS and IP subject alternative name (the syntax is from Microsoft's and community documentation), creating the
  HTTPS listener with the certificate's name as its hostname, and the firewall rule.
- NTLM sign-in with a **local** account from the Linux client, in either `hvdash-conn` or `HOSTNAME\hvdash-conn` form.
- Whether `Win32_LogicalDisk` and `Get-PhysicalDisk` return what is expected from inside a virtual account that is only in *Hyper-V Administrators*.
- A newer Python (3.13 or later) tightens certificate checking and may reject a self-signed certificate that 3.12 accepts. The appliance's Rocky Linux 10 ships 3.12; if
  you hit a certificate error on another system, unticking "Check the node's TLS certificate" is the fallback.
- How long each call really takes on your hardware. **Run `poll` and read the timings.** If `host_state` or `vm_state` takes more than
  about half of its interval, lengthen the interval (the Collectors page flags it). The 5-second tier in the original design was
  conditional on exactly this; the default here is 10 seconds.

## If something fails

| Symptom | Cause and fix |
|---|---|
| Page says the collector is not running | `sudo systemctl start uapp-plugin-hyperv-dashboard-collector`; look at `journalctl -u uapp-plugin-hyperv-dashboard-collector -n 40`. |
| Test says it "rejected the sign-in" | Wrong username or password, or the account is locked. Use `DOMAIN\user`. |
| "refused the connection: this account is not allowed to open the endpoint" | The account is not in the connect group the endpoint was installed with (log off and on after adding it). |
| "has no 'HvDashCollector' endpoint" | `Install-HvDashNode.ps1` has not been run on that host, or the endpoint name differs from the Nodes page. |
| "certificate ... is not trusted" | Paste the issuing CA's certificate on the Nodes page, or (lab only) untick the certificate check. |
| "Could not reach ... on port 5986" | No HTTPS WinRM listener on the host, or a firewall in the way. Try untick HTTPS and port 5985. |
| "answering, but no data is arriving" | The node replies but its collectors fail. The reason is under the node on the Overview ("Nodes that need attention") and on the Collectors page. Typical: a function errors under the endpoint's restricted account (try `-Elevate`), or the node module is older than the appliance (re-run the installer). On the host, `Import-Module HvDash.Node -Force; Get-HvDashHostState -Json` shows whether the module itself works. |
| "answering, but no data is arriving" with `CommandNotFoundException` for `Get-CimInstance`, `Get-VM`, `Get-StoragePool`... | The endpoint's role definition does not load the module the collector uses (a restricted session loads only a few basic ones). A node installed before plugin 1.2.1 does not. The appliance's message names the module. Download a new `Install-HvDash.ps1` and run it again (SETUP.md, section 7): it lists the modules the host has and tests the endpoint from the host. |
| One collector fails with "A parameter cannot be found that matches parameter name 'First'" (`NamedParameterNotFound,Select-Object`) | A restricted endpoint replaces `Select-Object` (and seven other commands) with cut-down copies even for the node module's own code; it works at an ordinary prompt. Node module 0.3.2 avoids them all. Download a new `Install-HvDash.ps1` and run it again (SETUP.md, section 8). |
| `vhd_scan` fails with "Argument types do not match" ([System.ArgumentException]) | `@($list)` throws this when the list was made with `New-Object System.Collections.Generic.List[object]` on some PowerShell builds (PowerShell issue 27558). The scan built its result that way. Node module 0.3.3 and later use `[List[object]]::new()` and `.ToArray()`. A node on an older module: download a new `Install-HvDash.ps1` and run it again (SETUP.md has a by-hand patch). The Findings page lists the volumes that have never been scanned successfully, with this error, instead of showing an empty list. |
| "accepted the sign-in ... but the endpoint cannot find its role definition (HvDashCollector.psrc)" | Windows does not search module **version folders** for a JEA role definition (PowerShell issue #4105), and installers before plugin 1.1.1 installed the module in one. Download a new `Install-HvDash.ps1` and run it again; it replaces the old copy and checks the role definition is findable. A by-hand repair is in the node kit's SETUP.md, section 6. |
| "The term 'Get-HvDashHostInfo' is not recognized" | The node's module is older than the appliance's. Re-run the installer from the current kit. |
| "answer says it came from ..." | The node list holds an alias. List the host by its own name. |
| Storage is empty and Collectors shows `storage_health` failing "the run-as account probably lacks the rights" | See "Rights for the run-as account". |
| A VM is missing | Its host is not in the node list. |
| Workgroup host: "rejected the sign-in" | Try the other form of the account name (`hvdash-conn` or `HOSTNAME\hvdash-conn`); check the password; check the installer's "Who may open the endpoint" line names the local group. |
| Workgroup host: "certificate ... is not trusted" or a name mismatch | Press **Check certificate** on the Nodes page: it says whether the address you list the host by is in the certificate, whether the saved certificate is the one the host presents, and the dates. Then either **Trust this certificate**, or, if the address is not in it, download a new `Install-HvDash.ps1` (the Nodes page fills the form in from the host you listed) and run it again: it replaces the certificate it made earlier (no need to delete anything), and then trust the new one. |
| A single host shows no Findings | The Nodes page says which folders are searched: if it says "nothing yet", the first VM inventory has not arrived; if your VMs are somewhere the guess misses, add the folder there. |
| "Findings are withheld" | Some node of the cluster is not listed or has not delivered its first VM inventory yet (about a minute). |
| Numbers look stale | Collectors page: a collector failing, or one slower than its interval. |
