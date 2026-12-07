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

Everything runs as the unprivileged `uapp` account except the three System Updates helper units and
`uappctl plugin enable/disable/upgrade`, which need root because they install packages and units.

## The core owns

- the web shell (login, TOTP, CSRF, dashboard, Plugins, Notifications, Logs, System, Account)
- the single email sender (SMTP or Microsoft 365 Graph) and per-alert rate limiting
- `core.yaml`, `users.yaml`, `plugins.yaml`, and the plugin lifecycle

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
   2. wait for UI-started jobs (lock files) to finish: they live in the web unit's cgroup and a restart kills them
   3. systemctl restart uapp-web
   4. probe https://127.0.0.1:8443 AS THE SERVICE ACCOUNT: it must answer AND serve the certificate now on disk
   5. otherwise: `uappctl webcert rollback` (as the service account), restart again, raise
      pa-acme.appliance_cert_rollback, exit 1
```

Design points:
- Root does only `rm` of the marker, the idle wait and `systemctl restart`. Every read or write of certificate files
  (probe, rollback, status record, alert) runs as the service account via `runuser`, so a symbolic link planted in
  the service account's directories cannot make root overwrite a file. No new sudoers rule is needed.
- The probe compares the certificate the listener serves against the file on disk. A service that restarted but
  kept serving a stale certificate counts as a failure.
- Installing a pair identical to the current one changes nothing and does not restart the UI, so a "re-apply" or a
  redeploy never bounces it needlessly.
- Only one previous generation is kept. After an automatic rollback the rejected pair stays as `*.failed` for diagnosis.
- Console recovery: `sudo uappctl webcert status` (also checks the live listener), `sudo uappctl webcert rollback`.

Known limit (phase 1 removes it): the idle wait exists only because UI-started jobs are children of the web service.
A real worker service would run them outside the web unit's cgroup and the wait would be unnecessary. A lock left by a
crashed job delays the restart by up to 15 minutes, after which it restarts anyway.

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

## Known limits in phase 0

- Background renewals started from the web UI are still detached subprocesses with lock files
  (`uapp.core.jobs`). The seam is in place: phase 1 replaces it with a worker and a SQLite queue
  without touching plugin code.
- The web UI enables, disables and upgrades built-in plugins by the same pattern as System Updates (see
  "Enabling a plugin from the web UI" above). `uapp-plugin-action.service` does not set `UAPP_PLUGIN_PATH`,
  so root never loads code from outside `/opt/uapp` on that path: manage site-local plugins with
  `sudo uappctl`. There is no UI for `uninstall` or `--purge`; those stay on the console on purpose.
- `plugin upgrade` re-applies a plugin when its code changed; there are no data-migration helpers beyond the
  plugin's own `upgrade(ctx, from_version)` hook.

## Roadmap

1. **Phase 1:** worker service, SQLite job queue, scheduler (replaces `uapp.core.jobs`, retries, job history page).
2. **Phase 2:** `ping-monitor` (scheduler, alert events, per-plugin SQLite state, dashboard widget).
3. **Phase 3:** `smtp-relay` (long-running daemon unit, declared ports, shares the Microsoft 365 app registration with core alerts).
4. **Phase 4:** `hyperv-dashboard` (token-authenticated ingest API for node collectors).
