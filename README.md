# Utility Appliance (uapp)

A small Rocky Linux 10 appliance with a web UI and a plugin system. You install the core once, then
enable only the plugins a given customer needs:

```
sudo bash ./install.sh                 # core: web UI, accounts, email alerts, plugin manager
# then either: web UI > Plugins > Enable (asks for a Linux sudo-user password), or on the console:
sudo uappctl plugin list
sudo uappctl plugin enable pa-acme     # Let's Encrypt certificates -> Palo Alto / IIS
```

| Plugin | State |
|---|---|
| `pa-acme` | **Done (phase 0).** The former PA-LE-APP appliance, moved over as plugin number one. |
| job queue and worker | **Done (phase 1).** Timers and buttons queue jobs; `uapp-worker` runs them. Jobs page, retries, timeouts. |
| `ping-monitor` | **Done (phase 2).** Ping or TCP checks every minute, status page, DOWN/recovered emails, parent devices. See `docs/PING-MONITOR.md`. |
| `smtp-relay` | Planned (phase 3) |
| `hyperv-dashboard` | Planned (phase 4) |

See `docs/ARCHITECTURE.md` for the design, `docs/PLUGINS.md` for writing a plugin, and
`docs/MIGRATING-FROM-PA-LE-APP.md` for moving an existing appliance over.

## What this repository does and does not give you yet

Phase 0 proves the plugin contract on code that already worked in production. Everything that was
testable without a real appliance is covered by the test suite (`pytest`, 703 tests; one of them runs only on a host that allows unprivileged ICMP). Things that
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
  (the provider code is unchanged and its original tests pass, but it has not talked to a live firewall from this layout)

## A trusted certificate for the appliance itself

Enable `pa-acme`, add a DNS provider, then open **Certificates > This appliance**, enter the hostname you will browse to
(create a DNS record for it that points at the appliance) and pick the DNS provider. It issues a Let's Encrypt
certificate, installs it as the web UI certificate, and renews it automatically. The UI restarts for a few seconds when a
certificate is applied, checks that it came back with the new certificate, and restores the previous one by itself if not.

Needs the current `install.sh` (it installs `uapp-web-restart.path`). Not yet run on a real host: the restart watcher,
the real `systemctl`, and a real issuance. The tests run the real restart script against a simulated service.
Console: `sudo uappctl webcert status`, `sudo uappctl webcert rollback`.

## If something fails on the first run

| Symptom | Cause and fix |
|---|---|
| `sudo: uappctl: command not found` | `sudo` on Rocky/RHEL ignores your PATH and uses its own `secure_path`, which does not include `/usr/local/bin`. `install.sh` now links the command into `/usr/sbin`. On a host installed earlier: `sudo ln -sf /opt/uapp/bin/uappctl /usr/sbin/uappctl`, or just run `sudo /opt/uapp/bin/uappctl plugin list`. |
| `$'\r': command not found`, `bad interpreter: ...^M` | The files have Windows line endings (a Windows checkout or zip). `.gitattributes` now forces LF for scripts. On the host: `sed -i 's/\r$//' install.sh`, then `sudo bash ./install.sh`; the installer fixes the other scripts itself. |
| New certificate issued but the browser still shows the old one | The UI only loads a certificate when it restarts. Check `systemctl status uapp-web-restart.path` (missing means re-run `sudo bash ./install.sh`), then `sudo uappctl webcert status` (it shows the last apply result and whether the live listener serves the certificate on disk) and `sudo journalctl -u uapp-web-restart -n 30`. Also browse by the hostname, not the IP: a certificate for a name never matches an IP address. |
| Monitor page says "The monitor is not working properly" / "ICMP is not permitted" | The service account may not send ICMP. Follow the "ICMP permission" section of `docs/PING-MONITOR.md` (`net.ipv4.ping_group_range`). Devices are NOT marked down in the meantime, and TCP checks still work. |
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
  I have not verified how Hyper-V's masking interacts with this; the check above is the test.
- **Python.** The system Python is 3.12; the test suite was run on 3.12.
- **certbot** comes from EPEL 10. `plugin enable pa-acme` enables CRB first (EPEL's own guidance), then installs
  `epel-release` and `certbot`.
- **Hyper-V Gen 2** guests need the Secure Boot template set to "Microsoft UEFI Certificate Authority" (or Secure Boot off)
  to boot a Linux installer.

## Layout

```
uapp/core/              web shell, auth, email alerts, plugin manager, system updates
uapp/plugins/pa_acme/   certificates: manifest.yaml, web, scripts, DNS + deploy providers
uapp/plugins/ping_monitor/  device up/down monitor: probes, state machine, sweep, web
bin/uappctl             console wrapper          systemd/    web UI unit, runtime dirs
libexec/                root-only helpers        install.sh  core installer / updater
tests/                  pytest suite             iso-build/  kickstart, Packer, ISO builder
```

On the appliance: code in `/opt/uapp`, config in `/etc/uapp` (each plugin gets a private
`/etc/uapp/plugins/<id>/`), state in `/var/lib/uapp`, logs in `/var/log/uapp`.

## Development

```
pip install -r requirements-dev.txt
python -m pytest
```

No root and no systemd needed: the tests point every path at a temp directory and swap the OS layer
for a recorder (`UAPP_FAKE_SYSTEM=1`).
