# Utility Appliance (uapp)

A small Rocky Linux 10 appliance with a web UI and a plugin system. You install the core once, then
enable only the plugins a given customer needs:

```
sudo bash ./install.sh                 # core: web UI, accounts, email alerts, plugin manager, job worker
# then either: web UI > Plugins > Enable (asks for a Linux sudo-user password), or on the console:
sudo uappctl plugin list
sudo uappctl plugin enable pa-acme         # Let's Encrypt certificates -> Palo Alto / IIS / this appliance
sudo uappctl plugin enable ping-monitor    # up/down monitoring with email alerts
```

## Status

| Component | State |
|---|---|
| `pa-acme` | **Done (phase 0).** The former PA-LE-APP appliance, moved over as plugin number one. Includes a trusted certificate for the appliance's own web UI. |
| Job queue and worker | **Done (phase 1).** Timers and buttons queue jobs; `uapp-worker` runs them. Jobs page, retries, timeouts. |
| `ping-monitor` | **Done (phase 2).** Ping or TCP checks every minute, status page, DOWN and recovered emails, parent devices. See `docs/PING-MONITOR.md`. |
| `smtp-relay` | Planned (phase 3) |
| `hyperv-dashboard` | Planned (phase 4) |
| Windows certificate targets | Planned (phase 5): IIS hardening, RD Gateway, Web Access, Broker, RDP listener. See "Roadmap" below. |

Phases 3, 4 and 5 do not depend on each other and can be built in any order.

## Documentation

| Document | What it covers |
|---|---|
| `docs/ARCHITECTURE.md` | The design: core and plugin boundary, trust model, job queue, web certificate flow, file ownership |
| `docs/PLUGINS.md` | Writing a plugin: manifest, lifecycle hooks, `ctx`, background jobs, databases, routine jobs |
| `docs/PING-MONITOR.md` | The device monitor: how it decides, parents, the ICMP permission, operating it, limits |
| `docs/NOTIFICATIONS.md` | The email sender (SMTP and Microsoft 365), rate limiting, every alert each plugin can raise |
| `docs/MIGRATING-FROM-PA-LE-APP.md` | Moving an existing standalone PA-LE-APP appliance over |

## What this repository does and does not give you yet

Phase 0 proves the plugin contract on code that already worked in production. Everything that was
testable without a real appliance is covered by the test suite (`pytest`, 703 tests; one ICMP test is
always skipped, which one depends on whether the host allows unprivileged ICMP). Things that
**have not been run** and need a first pass on a real host:

- `install.sh` on Rocky Linux 10 (syntax-checked only), including the kickstart and the ISO builder
  (`build-iso.sh` has not been run against a real Rocky 10 ISO)
- `uappctl plugin enable` doing real `dnf`, `pip`, `systemctl` and `firewall-cmd` calls (the test suite
  records those commands instead of executing them; `uappctl --dry-run plugin enable pa-acme` shows exactly what would run)
- `uapp-worker.service` under real systemd: starting it, `KillMode=mixed` draining a running job on `systemctl restart`,
  and `uappctl jobs ...` dropping root for real (the tests simulate the privilege drop; the worker, its process groups,
  timeouts, retries and the queue itself ARE tested with real processes and a real SQLite file)
- `uappctl plugin refresh-units` against real systemd (the tests check the units it writes and the commands it issues)
- `ping-monitor` on a real host: **real ICMP** (the sandbox it was written in forbids unprivileged ICMP sockets, so pings
  were tested against a fake ping socket and the denial path against the real kernel refusal; TCP checks, the sweep, the
  worker and the emails were tested end to end with real sockets), and the `every: 60s` timer under real systemd
  (`OnActiveSec` + `OnUnitActiveSec` + `AccuracySec=1s`; the tests check the unit text and run its command)
- a real certificate issuance and a real Palo Alto / IIS deployment through the moved code
  (the provider code is unchanged and its original tests pass, but it has not talked to a live firewall or a live
  Windows server from this layout)

## A trusted certificate for the appliance itself

Enable `pa-acme`, add a DNS provider, then open **Certificates > This appliance**, enter the hostname you will browse to
(create a DNS record for it that points at the appliance) and pick the DNS provider. It issues a Let's Encrypt
certificate, installs it as the web UI certificate, and renews it automatically. The UI restarts for a few seconds when a
certificate is applied, checks that it came back with the new certificate, and restores the previous one by itself if not.

Needs the current `install.sh` (it installs `uapp-web-restart.path`). Not yet run on a real host: the restart watcher,
the real `systemctl`, and a real issuance. The tests run the real restart script against a simulated service.
Console: `sudo uappctl webcert status`, `sudo uappctl webcert rollback`.

## Device up/down monitoring

Enable `ping-monitor`, then **Monitor > Add device** (or **Bulk add** to paste a list). Each device is checked once a
minute by ICMP ping or by connecting to a TCP port, and the overview shows the worst first with a 24-hour strip and uptime.

- A device is DOWN only after several failed sweeps in a row (default 3), and recovered after several good ones (default 2).
- **One outage is one email.** Give a device a parent (the firewall it sits behind); while the parent is down the device
  shows as unreachable and sends nothing of its own.
- A DOWN or recovered email that cannot be sent is retried every 5 minutes for up to 24 hours. A recovery email is only
  sent if the DOWN email was.
- If the appliance itself cannot run a check (for example it may not send ICMP), devices are **not** marked down: you get one
  "Monitor problem" email and a failed plugin health instead.

Ping uses unprivileged ping sockets, which need `net.ipv4.ping_group_range` to include the service account's group.
If it does not, the monitor says exactly what to run; TCP checks need nothing. Full details, commands and limits are in
`docs/PING-MONITOR.md`.

Console: `sudo uappctl run ping-monitor status`, `sudo uappctl run ping-monitor sweep --dry-run`.

## Roadmap

### Phase 3: `smtp-relay`

A long-running mail relay daemon with declared firewall ports, sharing the Microsoft 365 app registration that core
alerts already use.

### Phase 4: `hyperv-dashboard`

A Hyper-V and Windows Server status dashboard fed by a token-authenticated ingest API from per-node collectors.

### Phase 5: Windows certificate targets (planned, not built)

Goal: the `pa-acme` plugin issues Let's Encrypt certificates for IIS, Remote Desktop Gateway, Web Access, the Connection
Broker and the RDP listener, not only for Palo Alto firewalls and this appliance.

**Starting point.** An `iis` deploy target already exists from phase 0. It has never run against a live Windows server,
and reading it shows gaps to close first: names and paths are placed directly into PowerShell source, the PFX and its
passphrase travel inside script text (which Windows can record with script block logging), WinRM certificate verification is
off by default while a private key is sent, and the binding is updated through `netsh http` only.

| Step | Content |
|---|---|
| 5a | Foundation: a shared Windows base class for `iis`, `rds` and `rdp-listener`; static scripts with data passed as JSON; WinRM certificate verification on by default with host-certificate pinning; read the thumbprint back from Windows after every deploy; a PFX compatibility option for older Windows Server versions; an RSA key option; IIS-native bindings. Existing `iis` configs must keep working. |
| 5b | An `rds` target type: runs `Set-RDCertificate` against the Connection Broker for the RDGateway, RDWebAccess, RDRedirector and RDPublishing roles, with a preflight and a button that shows the current certificate per role. |
| 5c | An `rdp-listener` target type: sets the listener certificate in WMI for session hosts and standalone servers, and detects a Group Policy that overrides it. |
| 5d | Optional, only if needed: delayed redeploys for disruptive targets using the job queue, and a page comparing what is installed with what was issued. |

**Open questions that need a Windows lab before 5b**, because they are not answerable from here:

- Whether `Set-RDCertificate` run on the broker over NTLM WinRM can reach the other role servers, or needs Kerberos or CredSSP.
- How RDS tags and stores the certificates it imports itself, which decides whether cleanup by certificate name still applies.
- Which PFX encryption each Windows Server version in use will import.
- Which key types each RDS role accepts.
- Whether an IIS binding set this way survives an IIS restart.

**Constraints that do not change:**

- Let's Encrypt issues only for public DNS names. A Broker or publishing name that exists only in an internal AD domain
  cannot get a certificate from it.
- The RDPublishing certificate's thumbprint changes at every renewal, so a Group Policy that pins that thumbprint as a
  trusted publisher would need updating each time.
- `Set-RDCertificate` updates all servers of a role at once, and connections being set up during the change can fail.

Before building 5b, the RDS layout is needed (single server or separate Broker and Gateway, any HA farms, whether the
names are public) and the Windows Server versions in use.

## If something fails on the first run

| Symptom | Cause and fix |
|---|---|
| `sudo: uappctl: command not found` | `sudo` on Rocky/RHEL ignores your PATH and uses its own `secure_path`, which does not include `/usr/local/bin`. `install.sh` now links the command into `/usr/sbin`. On a host installed earlier: `sudo ln -sf /opt/uapp/bin/uappctl /usr/sbin/uappctl`, or just run `sudo /opt/uapp/bin/uappctl plugin list`. |
| `$'\r': command not found`, `bad interpreter: ...^M` | The files have Windows line endings (a Windows checkout or zip). `.gitattributes` now forces LF for scripts. On the host: `sed -i 's/\r$//' install.sh`, then `sudo bash ./install.sh`; the installer fixes the other scripts itself. |
| New certificate issued but the browser still shows the old one | The UI only loads a certificate when it restarts. Check `systemctl status uapp-web-restart.path` (missing means re-run `sudo bash ./install.sh`), then `sudo uappctl webcert status` (it shows the last apply result and whether the live listener serves the certificate on disk) and `sudo journalctl -u uapp-web-restart -n 30`. Also browse by the hostname, not the IP: a certificate for a name never matches an IP address. |
| Monitor page says "The monitor is not working properly" or "ICMP is not permitted" | The service account may not send ICMP. Follow the "ICMP permission" section of `docs/PING-MONITOR.md` (`net.ipv4.ping_group_range`). Devices are NOT marked down in the meantime, and TCP checks still work. |
| Sweeps are not on the Jobs page | They are routine jobs: hidden while they succeed (tick **Show routine jobs**), and shown when one fails. `sudo uappctl run ping-monitor status` shows when the last sweep ran. |
| Banner says "The job worker is not running" or jobs sit in `queued` | `sudo uappctl jobs status` (exit 1 if the worker is down), then `sudo systemctl status uapp-worker` and `sudo journalctl -u uapp-worker -n 40`. Start it with `sudo systemctl start uapp-worker`. If the banner says the worker is **paused**, the reason is shown (typically an unreadable `/etc/uapp/plugins.yaml`; fix ownership with `sudo chown -R uapp:uapp /etc/uapp`). Installed before the queue existed? Run `sudo bash ./install.sh` from the current source: it starts the worker and rewrites the plugins' timers (`sudo uappctl plugin refresh-units`). |
| Scheduled renewal "does nothing" in `systemctl status uapp-plugin-pa-acme-renew` | Timers now only queue a job and exit, so the unit shows a one-line "Queued job #N". The run itself is on the **Jobs** page (or `sudo uappctl jobs list`). |
| Browser says "refused to connect" after disabling or uninstalling a plugin | Fixed in this version. `plugin disable`/`upgrade`/`uninstall` run as root and left `/etc/uapp/plugins.yaml` root-owned (mode 0600), so the web service (user `uapp`) could not read it and crashed on start. Recover: `sudo chown -R uapp:uapp /etc/uapp /var/lib/uapp /var/log/uapp && sudo systemctl reset-failed uapp-web; sudo systemctl restart uapp-web`. Confirm the cause first with `sudo journalctl -u uapp-web -n 30 --no-pager` (look for `PermissionError ... plugins.yaml`) and `ls -l /etc/uapp`. Now files written by root take their directory's owner, and an unreadable `plugins.yaml` shows a banner in the UI instead of taking it down. |
| Plugins or System page says "Invalid username or password" for a password that is right | Fixed in this version. The web UI runs as the unprivileged `uapp` account, and `pam_unix` only lets a non-root process verify its own password, so the old in-process check could never pass. The check now runs as root through `libexec/verify-stepup.sh`. Update the source and re-run `sudo bash ./install.sh` (it installs the script and the sudoers line). Check: `sudo -u uapp sudo -n -l` should list `/opt/uapp/libexec/verify-stepup.sh ""`. If you then see "helper could not be started", the sudoers line is missing. If a right password still fails, check `sudo faillock --user <name>` (reset with `--reset`) and `journalctl -u uapp-web -n 30`. |
| Plugins page says it could not start the action (`a password is required`) | The host has the old sudoers rule. Re-run `sudo bash ./install.sh` from the current source to install the new unit and rule. |

## Rocky Linux 10 notes

- **CPU level.** Rocky 10 needs an x86-64-v3 CPU (AVX2 and related instructions) and there is no v2 build; AlmaLinux 10
  does ship one. A VM can fail to boot, or fail after a live migration, if the hypervisor masks CPU features (a mixed-age
  cluster, or a processor-compatibility setting). Check from **inside** the guest, on every host it may run on:
  `/lib64/ld-linux-x86-64.so.2 --help | grep supported` and look for `x86-64-v3 (supported, searched)`.
  On Hyper-V, check that processor compatibility mode is off for this VM, and test after a live migration.
  How Hyper-V's masking interacts with this has not been verified; the check above is the test.
- **Python.** The system Python is 3.12; the test suite was run on 3.12.
- **certbot** comes from EPEL 10. `plugin enable pa-acme` enables CRB first (EPEL's own guidance), then installs
  `epel-release` and `certbot`.
- **Hyper-V Gen 2** guests need the Secure Boot template set to "Microsoft UEFI Certificate Authority" (or Secure Boot off)
  to boot a Linux installer.

## Layout

```
uapp/core/                  web shell, auth, email alerts, plugin manager, job queue and worker, system updates
uapp/plugins/pa_acme/       certificates: manifest.yaml, web, scripts, DNS + deploy providers
uapp/plugins/ping_monitor/  device up/down monitor: probes, state machine, sweep, web
bin/uappctl                 console wrapper          systemd/    web UI, worker and restart-watcher units
libexec/                    root-only helpers        install.sh  core installer / updater
docs/                       design, plugin guide, monitor guide, notifications, migration
tests/                      pytest suite             iso-build/  kickstart, Packer, ISO builder
```

On the appliance: code in `/opt/uapp`, config in `/etc/uapp` (each plugin gets a private
`/etc/uapp/plugins/<id>/`), state in `/var/lib/uapp` (the job queue is `jobs.db`; each plugin's own data is under
`plugins/<id>/`), logs in `/var/log/uapp`.

## Development

```
pip install -r requirements-dev.txt
python -m pytest
```

No root and no systemd needed: the tests point every path at a temp directory and swap the OS layer
for a recorder (`UAPP_FAKE_SYSTEM=1`). The full suite takes a few minutes (it starts real worker processes and
uses real sockets).
