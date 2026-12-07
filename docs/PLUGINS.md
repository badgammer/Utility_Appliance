# Writing a plugin

A plugin is a Python package in `uapp/plugins/<package>/` (or in a directory listed in `UAPP_PLUGIN_PATH`)
containing a `manifest.yaml`. `pa_acme/` is the worked example; `tests/plugin_factory.py` builds a minimal one.

## manifest.yaml

```yaml
id: ping-monitor            # required. lowercase letters, digits, hyphens (3-40 chars). Used in URLs, paths, event names
name: Device Up/Down Monitor  # required
version: 0.1.0              # required
api_version: 1              # required. Must equal the appliance's plugin API (uapp.PLUGIN_API_VERSION)
description: One sentence.

requires:
  os_enable_repos: [crb]    # dnf repo ids to enable first (dnf config-manager --set-enabled). A failure only warns
  os_repos: [epel-release]  # then these packages that provide repositories, in their own dnf transaction
  os_packages: [certbot]    # then the packages you actually need
  python: ["dnspython>=2.4"]  # pip, into the appliance venv

ports: ["25/tcp"]           # inbound firewalld ports, opened on enable, closed on disable
                            # (a port stays open while another enabled plugin also declares it)

plugin: ".plugin:Plugin"    # optional; default is <package>.plugin:Plugin, and no class at all is fine
web: ".web:bp"              # optional Flask Blueprint, mounted at /p/<id>/ when the plugin is enabled
nav:                        # optional top-level menu entry
  label: Devices
  endpoint: ping_monitor.overview   # <blueprint name>.<view function>

events:                     # alert types this plugin can raise; shown on the Notifications page
  device_down:
    label: Device went down     # checkbox text
    subject: Device down        # email subject
    default: true               # on by default?
    min_hours: 1                # minimum hours between repeats of the same (event, key)
    key_label: Device           # what the key is called in the email body (default "Item")

commands:                   # things `uappctl run <id> <command> [args]` can do. exactly one of entry / exec
  sweep:  {entry: ".jobs:sweep"}        # python: def sweep(ctx, argv) -> int
  report:                               # script path relative to the plugin dir (cannot escape it)
    exec: scripts/report.sh
    run_as: service         # `uappctl run` drops root first (see "Databases" below). Only 'service' is accepted
    routine: true           # high-frequency housekeeping: successful runs are hidden from the Jobs page and kept 6 hours
    timeout: 600            # seconds a job may run before the worker stops it (default 3600, max 86400)
    retries: 2              # extra attempts after a failure or timeout (default 0, max 5)
    retry_delay: 30         # base of the exponential backoff in seconds: 30s, then 60s, ... (default 60, max 3600)
    group: reports          # jobs with the same group (within this plugin) never run at the same time

tasks:                      # commands that run on a schedule (systemd timer -> a job in the queue)
  - command: sweep
    every: 60s              # EITHER a repeating interval (30s, 5m, 2h; 10 seconds to 24 hours) ...
    key: sweep-all          # optional; the job's key, default is the command name (see "Background work" below)
  - command: report
    schedule: "*-*-* 03:30" # ... OR a systemd OnCalendar expression (never both)
    random_delay: 30        # optional RandomizedDelaySec
```

`every` counts from the last run (`OnUnitActiveSec`) and sets `AccuracySec=1s`; systemd's default accuracy is a whole
minute, which would let a 60-second timer slip and bunch up. It has no catch-up after downtime (that makes no sense for
something that runs every minute); `schedule` timers do catch up (`Persistent=true`). Each tick starts one short Python
process that queues the job, so keep `every` as long as the work allows.

A plugin that needs a daemon (a mail listener, an API) declares a **service** instead of a timer:

```yaml
services:
  daemon:
    entry: ".daemon:serve"       # python: def serve(ctx, argv) -> int. Runs in the foreground until it gets SIGTERM
    description: SMTP listener   # optional, shown in the unit and the Plugins page
    privileged_ports: true       # optional: may listen below port 1024 (see below). Default false
    stop_timeout: 60             # optional: seconds systemd waits after SIGTERM before killing it (default 30, max 600)
```

`plugin enable` writes `uapp-plugin-<id>-<name>.service`, enables and starts it; `plugin upgrade` restarts it (a running daemon
keeps the old code in memory, so bump `version` whenever its code changes); `plugin disable` stops and removes it; and
`uappctl plugin refresh-units` rewrites it, restarting only if the unit text changed. The Plugins page shows whether each service is
running. A service name must not equal a command name (their systemd units would collide).

The unit runs `python -m uapp serve <id> <name>` as the service account with `NoNewPrivileges`, `ProtectSystem=strict`,
`PrivateTmp`, `ProtectHome` and no capabilities. With `privileged_ports: true` it gets exactly one, `CAP_NET_BIND_SERVICE`, as an
**ambient** capability (that is what lets an unprivileged daemon listen on port 25; it works with `NoNewPrivileges`). Declare the
port in `ports:` too, so firewalld opens it. Run the same thing by hand with `sudo uappctl serve <id> <name>` (as the service
account, so it cannot bind a privileged port: pass a high `--port` for debugging, with the real one stopped).

A daemon must follow the same rules as everything else here: open databases only as the service account, never in `install()` (see
"Databases"), and re-read its settings when they change rather than needing a restart. `smtp-relay` is the worked example
(`daemon.py` reloads its settings and the Microsoft 365 credentials every second, and a renewed web certificate for STARTTLS).

Relative references starting with `.` resolve inside the plugin package. Invalid manifests are skipped
and listed on the Plugins page and in `uappctl plugin list`; one bad plugin never hides the others.

## Lifecycle hooks (`uapp/core/plugin.py`)

Subclass `BasePlugin`; every hook has a safe default.

| Hook | When | Notes |
|---|---|---|
| `install(ctx)` | `plugin enable`, after requirements and directories | **Must be idempotent**: re-running `enable` is the repair path. Runs as root. |
| `enable(ctx)` | after units and ports are in place | |
| `disable(ctx)` | before timers stop and ports close | An exception here is reported but never blocks the disable. |
| `upgrade(ctx, from_version)` | `plugin upgrade`, code changed | Put data migrations here. |
| `uninstall(ctx, purge)` | `plugin uninstall` | `purge=True` deletes the plugin's `/etc` and `/var` afterwards. |
| `health(ctx) -> dict` | dashboard, Plugins page, `plugin status` | `{"status": "ok"\|"warn"\|"fail"\|"unknown", "detail": "..."}`. Exceptions are contained. |
| `widget(ctx) -> dict\|None` | dashboard | Plain data: `title`, `stats: [{label, value}]`, `note`, `link` (endpoint name), `link_text`. The core renders it. |

`enable` and `upgrade` run as root. Files your hooks create are chowned to the service account afterwards
(so the web UI and timers can write them); do not rely on root-only permissions for plugin files.

## `ctx` (`uapp/core/context.py`)

```
ctx.id  ctx.name  ctx.version
ctx.etc_dir ctx.var_dir ctx.log_file        private directories, created on enable
ctx.config_path(name)  ctx.load_config(default)  ctx.save_config(data)    atomic, 0600, 30 rolling backups
ctx.log                                     logging.Logger "uapp.plugin.<id>"
ctx.notify(event, key="", detail="")        email alert through the core sender; never raises
ctx.enqueue(command, args=None, key=None)   queue one of YOUR manifest commands as a job -> (True, job_id) | (False, reason)
ctx.jobs                                    uapp.core.jobs: enqueue / is_busy(key) / active() ...
ctx.system                                  dnf / pip / systemctl / firewalld wrappers
```

Open only your own `ctx` paths. See the trust model in `ARCHITECTURE.md`.

## Web code

- Create `bp = Blueprint("<id with underscores>", __name__, template_folder="templates")`. **Do not set a
  `url_prefix`**; the core mounts you at `/p/<id>/`.
- Namespace templates under `templates/<package>/` so they cannot collide with core templates, and
  `{% extends "base.html" %}` to get the shell.
- Use relative endpoints (`url_for('.domains_list')`) inside your blueprint; use `url_for('logs', source='<id>')`
  to link to your log.
- Login is enforced for you. **Call `check_csrf()` in every POST handler** and put `csrf_token()` in forms
  (`from uapp.core.web.security import check_csrf`).
- Never hard-code `/p/<id>/` in JavaScript; use `url_for` (see `domain_form.html` for the pattern).
- A plugin whose web module raises on import is skipped and shown as "failed to load".

## Databases (and why root must never create them)

A plugin that keeps a SQLite database should put it in `ctx.var_dir` and open it **only as the service account**. The
`install()`, `enable()` and `upgrade()` hooks run as root, and a file created by root is root-owned: the web UI and the
next job (both the service account) could no longer write it. So those hooks must not touch the database, and your commands
that do should say `run_as: service`, which makes `uappctl run` (and `sudo uappctl run`) drop to the service account first.
Also refuse to run as root inside the code (`ping_monitor/db.py` is a worked example), create the file lazily on first use,
and never follow a symbolic link.

## Routine jobs

`routine: true` is for something that runs every minute or so. Its successful runs would otherwise bury the jobs people care
about, so they are hidden from the Jobs page (tick **Show routine jobs** to see them), do not make the page reload, are kept
6 hours instead of 30 days, and are logged at debug level. A routine job that fails, times out or is cancelled is shown and
kept like any other. Make such a command exit non-zero **rarely**: for a permanent problem, report it once (and again at
most hourly) rather than failing 1440 jobs a day. `ping-monitor` shows how.

## Alerts

Declare events in the manifest, then call `ctx.notify("device_down", key="router-1", detail="...")`.
From a shell script or another process: `python -m uapp notify event ping-monitor.device_down --key router-1`
(always exits 0, so it can never fail the script that calls it).

## Enable / disable from the web UI

The Plugins page runs `enable`, `disable` and `upgrade` for you, after a Linux sudo-user password check.
Your plugin needs nothing extra for this: the page builds its buttons from the manifest and the runner calls the
same lifecycle code as `uappctl`. Keep `install()` idempotent and quick to fail with a clear message: whatever
it raises is shown to the operator on the page (and the full log is kept in `/run/uapp/system/plugin-action.log`).

## Background work

Anything that takes more than a moment (a renewal, a probe sweep, a report) should be a **job**, not something your web
request or timer runs itself. Put the work in a manifest `commands:` entry, then queue it:

```python
ok, job_id = ctx.enqueue("report", ["monthly"], key="report-monthly")      # from a web route: jobs.enqueue(PLUGIN_ID, ...)
if not ok:
    flash(job_id, "error")        # on refusal the second value is the reason, e.g. "'report-monthly' is already queued or running as job #7 (running)."
```

- The **key** names the thing being worked on. While a job with that key is queued, waiting to retry or running, a second
  one is refused, so a timer and a button can never run the same work twice at once. Jobs without a key never collide.
  Use `jobs.is_busy(plugin, key)` / `jobs.active(plugin)` to show "running" state on your pages.
- Arguments are plain strings, at most 20 of 300 characters, and are passed to the command as separate argv entries.
  **Never put secrets in them**: they are stored in the queue and shown on the Jobs page. Read secrets from your plugin's
  config inside the command instead.
- The command runs in `uapp-worker.service` as `python -m uapp run <id> <command> <args>`, in its own process group,
  with stdout and stderr captured to the job's log (what you `print` is what the operator sees on the Jobs page). Exit code 0
  is success; anything else is a failure (and is retried if you set `retries`).
- Your command must be safe to run again after a failure and after being killed at the timeout. The worker stops
  anything still running in the job's process group when the job ends.
- Do **not** set `retries` on a command that sends its own failure alert or spends a rate-limited resource (pa-acme's
  renew does both): a silent retry hides the problem.
- Use `group` when two commands must not overlap (they share a directory, a lock, or an API with a rate limit).
- A job only starts while its plugin is enabled; a queued job whose plugin was disabled is cancelled.

## Running things

`uappctl run <id> <command> [args]` runs a command right now in your terminal (the worker runs exactly the same thing
for a job), so test a command by running it by hand. Its exit code is the command's exit code. Timers no longer run
commands directly; they queue a job (`uappctl jobs enqueue ...`). To exercise the whole path:
`sudo uappctl jobs enqueue <id> <command> [args]`, then `sudo uappctl jobs list` / `jobs show <n> --log`.

## Testing

Tests never touch the host: `tests/conftest.py` points every path at a temp dir and sets `UAPP_FAKE_SYSTEM=1`.
`tests/plugin_factory.make_plugin()` writes a throwaway plugin so the manager and web shell can be
exercised end to end (see `test_plugin_manager.py` and `test_web.py`).
