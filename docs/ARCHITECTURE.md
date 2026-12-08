# Architecture

## Shape

```
                 browser
                    |  https :8443
            +-------v--------+        +--------------------+
            |  uapp-web      |        |  systemd timers    |  one pair of units per scheduled
            |  Flask/gunicorn|        |  uapp-plugin-<id>- |  plugin command, generated on enable
            |  core pages +  |        |  <command>.timer   |
            |  plugin pages  |        +---------+----------+
            +---+--------+---+                  |
                |        |                      v
      uapp.core.*        |             uappctl run <id> <command>
 (auth, notifications,   |                      |
  plugin_manager, ...)   |   +------------------v-------------------+
                         +-->|  uapp/plugins/<id>/                  |
                             |  manifest.yaml  web.py  plugin.py ... |
                             +--------------------------------------+
```

Everything runs as the unprivileged `uapp` account except the System Updates helper units, the web-certificate
restart watcher and `uappctl plugin enable/disable/upgrade`, which need root because they install packages and
units or restart a service.

## The core owns

- the web shell (login, TOTP, CSRF, dashboard, Plugins, Notifications, Logs, System, Account)
- the single email sender (SMTP or Microsoft 365 Graph) and per-alert rate limiting
- `core.yaml`, `users.yaml`, `plugins.yaml`, and the plugin lifecycle
- the job queue and the worker that runs it (below)

## A plugin owns

A manifest plus whatever code it needs. Nothing else in the repository changes when a plugin is added.
The manifest declares: requirements, ports, web blueprint, nav entry, alert events, commands, and which
commands run on a schedule. See `PLUGINS.md`.

## Decisions and why

| Decision | Reason |
|---|---|
| One repo, plugins in-tree, installed on demand | All plugins are first-party. No registry, signing or download logic to get wrong. `UAPP_PLUGIN_PATH` allows site-local plugins. |
| Real Python package (`uapp.core.*`, `uapp.plugins.<pkg>.*`) | The old tree relied on `sys.path.insert` and flat imports. `msp_console/app.py` documents a bug where `import auth` resolved to the wrong module. That cannot survive several plugins each having `base.py`/`web.py`. |
| Manifest is the only thing the core reads | The core can list, validate and show a plugin (including its alert events and ports) without importing its code. A plugin whose code is broken still shows up on the Plugins page. |
| Alerts are namespaced events (`pa-acme.renewal_failed`) | One sender, one Notifications page, and plugins cannot collide. |
| Scheduling is systemd timers generated from the manifest | Survives reboots, visible with `systemctl list-timers`, logs in the journal. A plugin never owns a cron entry. |
| Target OS: Rocky Linux 10 | System Python 3.12, certbot from EPEL 10. Rocky 10 requires an x86-64-v3 CPU (see README). |
| `UAPP_DRY_RUN` / `UAPP_FAKE_SYSTEM` | `--dry-run` shows an operator the exact commands. The fake mode lets the whole lifecycle be tested off-appliance. |
| MSP multi-tenant profile dropped | One appliance per customer matches the plugin model, and the old installer refused to switch a host between profiles. It can come back later as its own plugin. |

## Trust model (read this before adding a plugin that holds secrets)

- **Login is enforced by the core** on every route of every plugin blueprint. A plugin cannot forget it.
- **CSRF is the plugin's job.** Call `check_csrf()` in POST handlers and put `csrf_token()` in forms.
- **Plugins are not sandboxed from each other.** Plugin web code runs inside the web process, and every
  timer runs as the same account, so any plugin could read another's `/etc/uapp/plugins/<id>/`.
  Per-plugin directories are 0700 and a plugin only opens its own `ctx` paths, but that is
  convention, not enforcement. That is acceptable for first-party code on a single-customer appliance;
  it is the reason `UAPP_PLUGIN_PATH` must be root-owned. If a plugin ever needs real isolation
  (for example one exposed to the internet), give it its own service user and unit.
- Application code under `/opt/uapp` is root-owned and read-only to the service account.
- `uapp-web.service` does not set `NoNewPrivileges` because the System Updates page needs PAM
  (setuid helper) and `sudo`. This is unchanged from the standalone appliance and documented in the unit.

## Enabling a plugin from the web UI

```
 browser --(Linux sudo-user password, PAM)--> uapp-web (user 'uapp')
    writes /run/uapp/plugin-request.json   {"action": "enable", "plugin": "pa-acme", ...}
    sudo -n systemctl start --no-block uapp-plugin-action.service      (one exact sudoers line)
                                                    |
                          uapp-plugin-action.service (root, oneshot) -- python -m uapp.core.plugin_action
                             re-validates the request, runs plugin_manager.enable/disable/upgrade,
                             writes /run/uapp/system/plugin-action{.log,-status.json}
 browser polls /plugins/status and reloads when the run ends (the web UI restarts at the end of an enable)
```

The sudoers rule cannot take a plugin name (no wildcards), so the unit takes no arguments: it reads the
request file and treats it as hostile input (regular file opened with `O_NOFOLLOW`, owned by root or the
service account, under 4 KB, JSON, action in {enable, disable, upgrade}, plugin id must be one the appliance
itself discovered under `/opt/uapp`). Nothing from the request reaches a shell.

The password check itself runs as root. `pam_unix` only lets a non-root process verify its own password (its
setuid helper exists for re-authenticating the calling user), so the unprivileged web account can never
verify another Linux user's password, however correct it is. The web process therefore runs one more fixed
sudoers command, `/opt/uapp/libexec/verify-stepup.sh` (no arguments allowed), and sends the credentials as
JSON on stdin (never on a command line or in a file). The helper (`uapp/core/stepup_helper.py`) validates the
user name against a strict pattern, makes one PAM call, checks `wheel` membership, and answers with an exit
code. System Updates uses the same helper. Failed tries count against the real Linux account's own
`pam_faillock` policy (default 3 on Rocky/RHEL), so the web form locks out after 2.

What the password prompt protects: someone with only a logged-in browser session. What it does not:
a compromised web process, which could write the request and call the sudoers rule itself. That is the
same trust level as System Updates and as `sudo uappctl`. The runner therefore also refuses to run if the
plugin's directories contain a symbolic link, and the shared file helpers never follow links
(`lchown`, `O_NOFOLLOW`), so a planted link cannot point root at an arbitrary file.

## Changing the host name or IP address from the web UI

Same pattern as above, with one difference: an IP change can lock everyone out, so it is a proposal until confirmed.
`uapp-network-action.service` (root, oneshot, no arguments, `ExecStopPost` runs `settle`) re-validates
`/run/uapp/network-request.json`, applies the change with `nmcli`, then waits for a confirmation written by the web account
(`/run/uapp/network-confirm`), which can only come from someone who reached the appliance at its new address. No confirmation, an
early revert, or any failure puts the saved settings back. The previous settings are kept in a root-only record
(`/var/lib/uapp-network/pending.json`) so `uapp-network-recover.service` can undo an unconfirmed change after a restart. The web unit
gains no port and no privilege; the sudoers file gains one line. See SYSTEM-NETWORK.md.

## The appliance's own web certificate

`pa-acme` can get a Let's Encrypt certificate for the appliance itself (Certificates > **This appliance**: enter the
hostname and a DNS provider, and it creates a domain plus a `this-appliance` deploy target of type `uapp-web`,
then issues). DNS-01 validation means the appliance does not need to be reachable from the internet. The file work
is core (`uapp/core/webcert.py`), because the web UI is core; the plugin only calls `webcert.install()`.

```
certbot deploy hook (uapp)  -> webcert.install(): validate pair, keep ONE previous copy (*.prev),
                               atomic replace of /etc/uapp/web-tls/webui.{crt,key}, drop restart-requested
uapp-web-restart.path (root) sees the marker  ->  uapp-web-restart.service  ->  libexec/restart-web-after-cert.sh
   1. remove the marker first (a failing run cannot retrigger itself)
   2. systemctl restart uapp-web (nothing to wait for: jobs run in uapp-worker.service, another unit and cgroup)
   3. probe https://127.0.0.1:8443 AS THE SERVICE ACCOUNT: it must answer AND serve the certificate now on disk
   4. otherwise: `uappctl webcert rollback` (as the service account), restart again, raise
      pa-acme.appliance_cert_rollback, exit 1
```

Design points:
- Root does only `rm` of the marker and `systemctl restart`. Every read or write of certificate files
  (probe, rollback, status record, alert) runs as the service account via `runuser`, so a symbolic link planted in
  the service account's directories cannot make root overwrite a file. No new sudoers rule is needed.
- The probe compares the certificate the listener serves against the file on disk. A service that restarted but
  kept serving a stale certificate counts as a failure.
- Installing a pair identical to the current one changes nothing and does not restart the UI, so a "re-apply" or a
  redeploy never bounces it needlessly.
- Only one previous generation is kept. After an automatic rollback the rejected pair stays as `*.failed` for diagnosis.
- Console recovery: `sudo uappctl webcert status` (also checks the live listener), `sudo uappctl webcert rollback`.

History: this script used to wait up to 15 minutes for UI-started jobs, because they were children of the web service
and a restart killed them. The job worker (below) removed that.

## Jobs: the queue and the worker

```
 timer (uapp-plugin-<id>-<cmd>.timer)  --\
 web UI button (e.g. Run renewal now)  ---+--> uappctl jobs enqueue / jobs.enqueue()   (as 'uapp')
 uappctl jobs retry / Jobs page "Run again" -/                |
                                                              v
                                       /var/lib/uapp/jobs.db  (SQLite, WAL, mode 0600)
                                                              ^
                                                              |  polls once a second
                  uapp-worker.service (user 'uapp', its own cgroup)
                     python -m uapp run <plugin> <command> <args...>   in its OWN process group
                     stdout+stderr -> pipe -> /var/lib/uapp/jobs/<id>.log   (hard 20 MB cap)
```

- **A job is a reference, never a command line.** It names a plugin and a command from that plugin's manifest, plus
  string arguments. The worker runs only commands the appliance itself discovered under `/opt/uapp`, with the arguments as
  separate argv entries (nothing goes through a shell). A process that can write the queue can therefore run what it could
  already run as the service account, nothing more. The worker is not root and has no sudo.
- **One active job per (plugin, key).** The key names the work ("renew-vpn.example.com"). While a job with that key is
  queued, waiting to retry or running, another with the same key is refused. It is a partial unique index, so it holds when
  a timer and the web button fire in the same instant. The pa-acme timer uses the same key as "Run renewal now"
  (`renew-ALL`), so they can no longer run twice at once (before the queue they could). A timer whose last run is still
  going is a quiet no-op, not a pile-up and not a failed unit.
- **Rules per command, in the manifest** (`timeout`, `retries`, `retry_delay`, `group`; see PLUGINS.md). A failed or
  timed-out job with attempts left returns to the queue after `retry_delay * 2^(n-1)` seconds. Jobs in the same
  `(plugin, group)` never run together (pa-acme's renew and redeploy share certbot's directory), and at most 2 run at once.
  Cancel, a plugin being disabled, and an interrupted worker are never retried: a half-done renewal or deploy should be
  looked at by a person first.
- **A job's processes end with the job.** Timeout, cancel and shutdown send SIGTERM to the process group, then SIGKILL
  after 10 seconds; when the main process ends, anything it left behind in the group is killed.
- **Output is capped exactly.** A small thread per running job copies the pipe into the log and stops writing at the cap
  (then the job is stopped). It is a thread, not the poll loop, because a job writing faster than the loop polls could
  otherwise fill the disk before a once-a-second size check noticed.
- **If plugins.yaml cannot be read the worker pauses** (jobs stay queued, the banner says why) instead of treating an
  unreadable record as "plugin disabled" and cancelling work.
- **Restarting the worker** (`systemctl restart uapp-worker`, which `install.sh` does) lets running jobs finish for up to
  60 seconds (`KillMode=mixed`, `TimeoutStopSec=120`), then stops the rest and records them as interrupted. Jobs left
  `running` by a worker that died are marked interrupted at the next start, which also frees their keys.
- **Root never opens the database.** A SQLite file created by root is root-owned and unwritable for the web UI and the
  worker, the same bug class that once took the web UI down. `jobs.connect()` refuses to run as root, and
  `uappctl jobs ...` drops to the service account before doing anything, so `sudo uappctl jobs list` works.
- **Scheduling stays in systemd timers** (calendar expressions, catch-up after downtime). A timer's service unit now just
  runs `uappctl jobs enqueue` and exits; the output of the run is on the Jobs page, not in the timer's journal.
  `install.sh` runs `uappctl plugin refresh-units`, which rewrites the timers of already-enabled plugins, so an appliance
  upgraded from before the queue moves over by itself.
- **The Jobs page** lists jobs (filter by plugin and state), follows a running job's output live, and has Cancel and Run
  again. A banner on every page says when the worker is not running (it writes a heartbeat every 5 seconds) or is paused,
  because queued work would otherwise wait silently. Finished jobs and their output are kept 30 days.

- **`every:` schedules and routine jobs (Phase 2).** A manifest task can say `every: 60s` instead of an OnCalendar
  `schedule:`; the timer uses `OnActiveSec` + `OnUnitActiveSec` + `AccuracySec=1s` (see PLUGINS.md). A command can be
  `routine: true`: its successful runs are hidden from the Jobs page, ignored by the page's change detector, logged at debug
  level and deleted after 6 hours (the worker prunes hourly). Failures are never routine. The `jobs.db` schema gained a
  `routine` column; `jobs.connect()` runs an idempotent migration, so an appliance upgraded in place keeps its history.
- **Long-running services (Phase 3).** A manifest `services:` block makes the plugin manager write, enable, restart (on upgrade or a
  changed unit) and remove a systemd unit for a daemon, the way `tasks:` does for timers. The unit runs `python -m uapp serve
  <plugin> <service>` as the service account with the same sandbox as the worker; `privileged_ports: true` adds one ambient
  capability, `CAP_NET_BIND_SERVICE`, for a daemon that must listen below port 1024. See PLUGINS.md.
- **`run_as: service`.** `uappctl run <plugin> <command>` for a command that declares it, `uappctl plugin status` and
  `uappctl jobs ...` drop to the service account before touching anything, so `sudo uappctl ...` can never create a
  root-owned database or status file.

## File ownership (why root-run commands cannot lock the web UI out)

`uappctl` and the plugin runner execute as root; the web UI reads the same files as the `uapp` account on every
request. Anything root creates would be root-owned 0600 and unreadable to the web process, which crashed it at
startup once (uninstalling a plugin rewrote `plugins.yaml` as root). Two defences, plus a third for the failure case:

1. `yamlstore.save` (and `webcert`'s own writers) give every file they create (data, lock, backups directory, backup copies) the owner and group of
   the directory it lives in, before the file becomes visible. No-op for non-root.
2. `plugin_manager.save_state` also hands `plugins.yaml` and its lock back to the service account explicitly.
3. The web UI treats an unreadable or damaged `plugins.yaml` as "no plugins" and shows a banner with the fix, instead
   of failing to start. The mutating commands (`enable`/`disable`/`upgrade`/`uninstall`, and the Plugins page) refuse
   to act on a record they cannot read, so a damaged file is never overwritten from an empty guess.

## Known limits

- The worker polls once a second, so a queued job starts up to a second later, and the Jobs page refreshes every few
  seconds. Fine for renewals and probes, not a real-time system.
- One worker process, 2 concurrent jobs. There is no priority or per-plugin concurrency limit yet, so two long jobs
  at once delay the monitor's once-a-minute sweep until one finishes (its health says so after 3 minutes).
- Log files (`/var/log/uapp/uapp.log` and `plugins/*.log`) are not rotated. The monitor writes only state changes and
  problems, and the worker logs routine jobs at debug level, to keep that slow, but add a logrotate rule for long-lived hosts.
- A job interrupted by a worker restart is not retried automatically (on purpose, see above).
- The web UI enables, disables and upgrades built-in plugins by the same pattern as System Updates (see
  "Enabling a plugin from the web UI" above). `uapp-plugin-action.service` does not set `UAPP_PLUGIN_PATH`,
  so root never loads code from outside `/opt/uapp` on that path: manage site-local plugins with
  `sudo uappctl`. There is no UI for `uninstall` or `--purge`; those stay on the console on purpose.
- `plugin upgrade` re-applies a plugin when its code changed; there are no data-migration helpers beyond the
  plugin's own `upgrade(ctx, from_version)` hook.

## Roadmap

1. **Phase 1 (done):** worker service, SQLite job queue, retries and timeouts, Jobs page.
2. **Phase 2 (done):** `ping-monitor` (`every:` schedules, alert events, per-plugin SQLite state, dashboard widget). See PING-MONITOR.md.
3. **Phase 3 (done):** `smtp-relay` (a long-running daemon unit, declared ports, shares the Microsoft 365 app registration with core
   alerts). See SMTP-RELAY.md.
4. **Phase 4 (built, node kit untested on a real host):** `hyperv-dashboard` (a long-running collector service that pulls from a JEA endpoint
   on each host over WinRM; per-plugin SQLite with history; an alert state machine with owed email; a PowerShell node kit shipped
   inside the plugin and downloadable from its UI). See HYPERV-DASHBOARD.md.
