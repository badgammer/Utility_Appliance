# Hyper-V Dashboard (`hyperv-dashboard`)

A read-only dashboard for Hyper-V hosts, failover clusters and Storage Spaces Direct. It shows what Windows Admin Center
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
| `vm_inventory` | every node | 1 h | each VM's disks, adapters, checkpoint count, config path |
| `vhd_scan` | the node that owns each volume | 1 h | every VHD/VHDX/AVHDX and change-tracking file, with its parent link |

- **Each node has two sessions.** The live polls (host, VM, cluster) use one; the long ones (storage, inventory, VHD scan) use the
  other. A runspace runs one command at a time, so a five-minute scan on the live session would freeze the live numbers.
- **The lead node.** For cluster-level collectors the first reachable node in your list is asked, and it stays the lead; it changes
  when it stops answering or when the cluster collectors fail on it three times in a row.
- **A dead host is retried gently** (back-off up to a minute for live polls, 15 minutes for the slow ones) and is picked up again
  as soon as one try works.
- **History.** One sample per series per minute is kept 24 hours; 15-minute min/average/max rollups are kept 90 days
  (both adjustable). The 7-day volume trend and the 30-day charts come from the rollups.

## Setting it up

1. **On the nodes.** Download the node kit from the Nodes page and follow its `SETUP.md`: create the connect account and group,
   the run-as gMSA, make sure WinRM has an HTTPS listener, and run `Install-HvDashNode.ps1` on each host (use `-WhatIf` first).
   Start with one lab host or one node of a cluster. Registering the endpoint restarts WinRM briefly.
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
| A volume under 15% free (warning) or 8% (critical) | | 5 min | `.capacity` |
| A pool, virtual disk or physical disk not Healthy; SSD wear over 90% | warning or critical | 2 min / 1 h | `.storage_health` |
| A VM in a Critical state (critical, 2 min); a clustered VM the cluster reports Failed (critical) or PartialOnline (warning), 5 min | | | `.vm_problem` |
| A collector keeps failing on a reachable host (3 in a row, nothing good for 5 min) | warning | | `.collector_failing` |
| Hidden checkpoint chain; orphan disk files; orphan change-tracking files; VM across volumes | warning / info | 2 h (adjustable) | `.findings` (**off by default**) |
| Any of the above cleared | | | `.resolved` |

Two things are deliberately **not** alerted: a host that is unreachable raises one alert, not also one per collector and one from
the cluster; and findings for a cluster the appliance cannot fully see (above). The 2-hour wait on disk findings exists because
a running backup legitimately creates and removes differencing disks for a while.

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
- The real `pypsrp` session against a real JEA endpoint: NTLM from a Linux appliance to a gMSA-backed endpoint, the
  `configuration_name` behaviour, and that the output arrives as a single string. The code uses the documented `pypsrp` interface
  and the stand-in has the same shape, but only a real connection proves it.
- Kerberos sign-in. It is selectable but needs the appliance configured for your realm; NTLM is the tested path.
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
| "The term 'Get-HvDashHostInfo' is not recognized" | The node's module is older than the appliance's. Re-run the installer from the current kit. |
| "answer says it came from ..." | The node list holds an alias. List the host by its own name. |
| Storage is empty and Collectors shows `storage_health` failing "the run-as account probably lacks the rights" | See "Rights for the run-as account". |
| A VM is missing | Its host is not in the node list. |
| "Findings are withheld" | Some node of the cluster is not listed or has not delivered its first VM inventory yet (about a minute). |
| Numbers look stale | Collectors page: a collector failing, or one slower than its interval. |
