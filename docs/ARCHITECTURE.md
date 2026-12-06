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

## Known limits in phase 0

- Background renewals started from the web UI are still detached subprocesses with lock files
  (`uapp.core.jobs`). The seam is in place: phase 1 replaces it with a worker and a SQLite queue
  without touching plugin code.
- Plugins are enabled and disabled from the console only. The web UI shows their state and the exact
  command to run; it does not run root operations itself.
- `plugin upgrade` re-applies a plugin when its code changed; there are no data-migration helpers beyond the
  plugin's own `upgrade(ctx, from_version)` hook.

## Roadmap

1. **Phase 1:** worker service, SQLite job queue, scheduler (replaces `uapp.core.jobs`, retries, job history page).
2. **Phase 2:** `ping-monitor` (scheduler, alert events, per-plugin SQLite state, dashboard widget).
3. **Phase 3:** `smtp-relay` (long-running daemon unit, declared ports, shares the Microsoft 365 app registration with core alerts).
4. **Phase 4:** `hyperv-dashboard` (token-authenticated ingest API for node collectors).
