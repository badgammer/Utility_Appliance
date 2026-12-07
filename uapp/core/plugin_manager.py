"""
Plugin discovery, state and lifecycle.

A plugin is a package under uapp/plugins/<package>/ containing manifest.yaml. The manifest is the
single source of truth the core reads: what the plugin needs installed, which web blueprint and
dashboard widget it offers, which alert events it can raise, which commands it exposes and which of
those run on a schedule, and which firewall ports it needs. See docs/PLUGINS.md for the full schema.

Enabled state lives in /etc/uapp/plugins.yaml. The web process registers blueprints only for enabled
plugins, so a disabled plugin's code is never imported by the web UI.
"""
import datetime
import importlib
import logging
import os
import re
import shlex
import subprocess
from dataclasses import dataclass, field

import yaml

from uapp import PLUGIN_API_VERSION
from uapp.core import paths, system, yamlstore
from uapp.core.context import PluginContext
from uapp.core.plugin import BasePlugin

log = logging.getLogger("uapp.plugin_manager")

ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,38}[a-z0-9]$")
GROUP_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")
# Per-command job options (manifest `commands.<name>`): how the worker runs it.
DEFAULT_TIMEOUT = 3600          # seconds a job may run before the worker kills it
MAX_TIMEOUT = 86400
MAX_RETRIES = 5
DEFAULT_RETRY_DELAY = 60        # base of the exponential backoff, seconds
MAX_RETRY_DELAY = 3600
# Scheduled tasks: `schedule:` (a systemd OnCalendar expression) OR `every:` (a short repeating interval).
EVERY_RE = re.compile(r"^(\d{1,5})(s|m|h)$")
MIN_EVERY_SECONDS = 10
MAX_EVERY_SECONDS = 86400
# A command's successful runs are hidden from the default Jobs list and deleted after this long when it is
# declared `routine: true` (high-frequency housekeeping such as a once-a-minute sweep). Failures are never routine.
ROUTINE_KEEP_HOURS = 6
# Long-running services (manifest `services:`): a daemon the appliance keeps running under systemd.
SERVICE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,29}$")
DEFAULT_STOP_TIMEOUT = 30
MAX_STOP_TIMEOUT = 600
PORT_RE = re.compile(r"^\d{1,5}/(tcp|udp)$")
UNIT_PREFIX = "uapp-plugin-"
WEB_UNIT = "uapp-web.service"


class PluginError(Exception):
    """Message is safe to show an operator."""


@dataclass
class Manifest:
    id: str
    name: str
    version: str
    api_version: int
    description: str
    package: str                      # importable package, e.g. uapp.plugins.pa_acme
    directory: str
    raw: dict = field(default_factory=dict)

    @property
    def events(self) -> dict:
        return self.raw.get("events") or {}

    @property
    def requires(self) -> dict:
        return self.raw.get("requires") or {}

    @property
    def ports(self) -> list:
        return list(self.raw.get("ports") or [])

    @property
    def commands(self) -> dict:
        return self.raw.get("commands") or {}

    @property
    def tasks(self) -> list:
        return list(self.raw.get("tasks") or [])

    @property
    def services(self) -> dict:
        return self.raw.get("services") or {}

    @property
    def nav(self) -> dict:
        return self.raw.get("nav") or {}


# ------------------------------------------------------------------ discovery

def plugins_root() -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "plugins")


def plugin_dirs() -> list:
    """Built-in plugin directory first, then any in UAPP_PLUGIN_PATH (os.pathsep separated).

    Site-local plugins in UAPP_PLUGIN_PATH run with the same privileges as the appliance itself, so
    that path must be root-owned and not writable by the service account. Extra directories are
    added to the uapp.plugins package path so their plugins import as uapp.plugins.<package>.
    """
    import uapp.plugins as pkg
    dirs = [plugins_root()]
    for d in os.environ.get("UAPP_PLUGIN_PATH", "").split(os.pathsep):
        d = os.path.abspath(d) if d else ""
        if d and os.path.isdir(d) and d not in dirs:
            dirs.append(d)
    for d in dirs:
        if d not in pkg.__path__:
            pkg.__path__.append(d)
    return dirs


def _validate(raw: dict, directory: str) -> list:
    problems = []
    for key in ("id", "name", "version", "api_version"):
        if key not in raw:
            problems.append(f"missing '{key}'")
    if "id" in raw and not ID_RE.match(str(raw["id"])):
        problems.append("id must be lowercase letters, digits and hyphens (3-40 chars)")
    for p in raw.get("ports") or []:
        if not PORT_RE.match(str(p)):
            problems.append(f"port '{p}' must look like 25/tcp")
    cmds = raw.get("commands") or {}
    for name, spec in cmds.items():
        if not isinstance(spec, dict) or not (("entry" in spec) ^ ("exec" in spec)):
            problems.append(f"command '{name}' needs exactly one of entry/exec")
            continue
        if "exec" in spec:
            target = os.path.normpath(os.path.join(directory, spec["exec"]))
            if not target.startswith(os.path.abspath(directory) + os.sep):
                problems.append(f"command '{name}' exec path escapes the plugin directory")
        problems.extend(_validate_job_options(name, spec))
    for t in raw.get("tasks") or []:
        if t.get("command") not in cmds:
            problems.append(f"task references unknown command '{t.get('command')}'")
        has_sched, has_every = bool(t.get("schedule")), "every" in t
        if has_sched and has_every:
            problems.append(f"task for '{t.get('command')}': use either schedule or every, not both")
        elif not has_sched and not has_every:
            problems.append("task needs a schedule (systemd OnCalendar value) or an every interval such as 60s")
        elif has_every and every_seconds(t["every"]) is None:
            problems.append(f"task for '{t.get('command')}': every must look like 30s, 5m or 2h "
                            f"(between {MIN_EVERY_SECONDS} seconds and 24 hours)")
        if "key" in t and not (isinstance(t["key"], str) and 0 < len(t["key"]) <= 100 and t["key"].isprintable()):
            problems.append(f"task for '{t.get('command')}': key must be a short printable string")
    problems.extend(_validate_services(raw.get("services"), cmds))
    return problems


def _validate_services(services, cmds: dict) -> list:
    if services is None:
        return []
    if not isinstance(services, dict):
        return ["services must be a mapping of name -> settings"]
    out = []
    for name, spec in services.items():
        if not isinstance(name, str) or not SERVICE_NAME_RE.match(name):
            out.append(f"service '{name}': the name must be lowercase letters, digits and hyphens (max 30 chars)")
            continue
        if name in cmds:
            out.append(f"service '{name}' has the same name as a command (their systemd units would collide)")
        if not isinstance(spec, dict) or not isinstance(spec.get("entry"), str) or not spec["entry"].strip():
            out.append(f"service '{name}' needs an entry such as '.daemon:serve'")
            continue
        if "privileged_ports" in spec and not isinstance(spec["privileged_ports"], bool):
            out.append(f"service '{name}': privileged_ports must be true or false")
        if "stop_timeout" in spec and not _is_int(spec["stop_timeout"], 5, MAX_STOP_TIMEOUT):
            out.append(f"service '{name}': stop_timeout must be a whole number of seconds from 5 to {MAX_STOP_TIMEOUT}")
        if "description" in spec and not (isinstance(spec["description"], str) and len(spec["description"]) <= 100
                                          and spec["description"].isprintable()):
            out.append(f"service '{name}': description must be short printable text")
    return out


def every_seconds(value):
    """'60s' / '5m' / '2h' -> seconds, or None if it is not a valid interval (or out of range)."""
    m = EVERY_RE.match(str(value).strip()) if isinstance(value, (str, int)) and not isinstance(value, bool) else None
    if not m:
        return None
    n = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)]
    return n if MIN_EVERY_SECONDS <= n <= MAX_EVERY_SECONDS else None


def task_schedule_text(task: dict) -> str:
    """Human text for a task's schedule, for the Plugins page and unit descriptions."""
    return f"every {task['every']}" if "every" in task else str(task.get("schedule", ""))


def _is_int(v, lo, hi) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _validate_job_options(name: str, spec: dict) -> list:
    out = []
    if "timeout" in spec and not _is_int(spec["timeout"], 1, MAX_TIMEOUT):
        out.append(f"command '{name}': timeout must be a whole number of seconds from 1 to {MAX_TIMEOUT}")
    if "retries" in spec and not _is_int(spec["retries"], 0, MAX_RETRIES):
        out.append(f"command '{name}': retries must be a whole number from 0 to {MAX_RETRIES}")
    if "retry_delay" in spec and not _is_int(spec["retry_delay"], 1, MAX_RETRY_DELAY):
        out.append(f"command '{name}': retry_delay must be a whole number of seconds from 1 to {MAX_RETRY_DELAY}")
    if "group" in spec and not (isinstance(spec["group"], str) and GROUP_RE.match(spec["group"])):
        out.append(f"command '{name}': group must be lowercase letters, digits, '.', '_' or '-' (max 40 chars)")
    if "routine" in spec and not isinstance(spec["routine"], bool):
        out.append(f"command '{name}': routine must be true or false")
    if "run_as" in spec and spec["run_as"] != "service":
        out.append(f"command '{name}': run_as can only be 'service' (the unprivileged appliance account)")
    return out


def command_options(manifest: "Manifest", command: str) -> dict:
    """The effective job options of a manifest command, with defaults applied."""
    spec = manifest.commands.get(command) or {}
    return {
        "timeout": int(spec.get("timeout", DEFAULT_TIMEOUT)),
        "retries": int(spec.get("retries", 0)),
        "retry_delay": int(spec.get("retry_delay", DEFAULT_RETRY_DELAY)),
        "group": spec.get("group") or None,
        "routine": bool(spec.get("routine", False)),
    }


_PROBLEMS = {}


def discover() -> dict:
    """{plugin_id: Manifest} for every valid manifest. Invalid ones are skipped and listed in problems()."""
    found = {}
    _PROBLEMS.clear()
    entries = []
    seen_pkgs = set()
    for root in plugin_dirs():
        for pkg in sorted(os.listdir(root)):
            if pkg not in seen_pkgs and os.path.isfile(os.path.join(root, pkg, "manifest.yaml")):
                seen_pkgs.add(pkg)
                entries.append((pkg, os.path.join(root, pkg)))
    for pkg, d in entries:
        mf = os.path.join(d, "manifest.yaml")
        try:
            with open(mf) as f:
                raw = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError) as exc:
            _PROBLEMS[pkg] = [f"cannot read manifest: {exc}"]
            continue
        probs = _validate(raw, d)
        if probs:
            _PROBLEMS[pkg] = probs
            log.warning("Skipping plugin '%s': %s", pkg, "; ".join(probs))
            continue
        m = Manifest(
            id=str(raw["id"]), name=str(raw["name"]), version=str(raw["version"]),
            api_version=int(raw["api_version"]), description=str(raw.get("description", "")),
            package=f"uapp.plugins.{pkg}", directory=d, raw=raw,
        )
        if m.id in found:
            _PROBLEMS[pkg] = [f"duplicate plugin id '{m.id}'"]
            continue
        found[m.id] = m
    return found


def problems() -> dict:
    return dict(_PROBLEMS)


def get(plugin_id: str) -> Manifest:
    m = discover().get(plugin_id)
    if m is None:
        known = ", ".join(sorted(discover())) or "none"
        raise PluginError(f"Unknown plugin '{plugin_id}'. Available: {known}.")
    return m


# ------------------------------------------------------------------ state

def load_state() -> dict:
    """The enabled-plugins record. STRICT: raises PluginError if the file cannot be read or parsed, so
    enable/disable/upgrade can never carry on from an empty guess and overwrite a record they could not read."""
    path = paths.plugin_state_file()
    try:
        data = yamlstore.load(path, {"enabled": {}})
    except (OSError, yaml.YAMLError) as exc:
        raise PluginError(
            f"Cannot read {path}: {exc}. If this says 'Permission denied', run: "
            f"sudo chown -R {system.service_user()}:{system.service_user()} {paths.etc()}   "
            "If the file is damaged, restore one from the backups/ directory next to it.") from exc
    data.setdefault("enabled", {})
    return data


def state_problem():
    """None if the state file is fine, else the message to show. Read-only callers (web UI) use this."""
    try:
        load_state()
        return None
    except PluginError as exc:
        return str(exc)


def save_state(data: dict) -> None:
    yamlstore.save(paths.plugin_state_file(), data, backup=False)
    # Belt and braces with yamlstore's own ownership handling: the web UI reads this file as the service
    # account on every request, so it must never be left root-owned.
    system.chown_service(paths.plugin_state_file())
    system.chown_service(paths.plugin_state_file() + ".lock")


def enabled_ids() -> list:
    """Read-only: an unreadable state file means "none enabled" here, so the web UI can still start and
    tell the operator what is wrong (see state_problem()) instead of crashing."""
    try:
        return sorted(i for i in load_state()["enabled"] if i in discover())
    except PluginError:
        return []


def is_enabled(plugin_id: str) -> bool:
    try:
        return plugin_id in load_state()["enabled"]
    except PluginError:
        return False


# ------------------------------------------------------------------ loading code

def resolve(manifest: Manifest, ref: str):
    """'.web:bp' (relative to the plugin package) or 'pkg.mod:attr' -> the object."""
    mod_name, _, attr = ref.partition(":")
    if mod_name.startswith("."):
        mod_name = manifest.package + mod_name
    mod = importlib.import_module(mod_name)
    return getattr(mod, attr) if attr else mod


def instance(manifest: Manifest) -> BasePlugin:
    ref = manifest.raw.get("plugin")
    if ref:
        return resolve(manifest, ref)()
    try:
        return importlib.import_module(manifest.package + ".plugin").Plugin()
    except ModuleNotFoundError as exc:
        if exc.name == manifest.package + ".plugin":
            return BasePlugin()
        raise


def context(manifest_or_id) -> PluginContext:
    m = manifest_or_id if isinstance(manifest_or_id, Manifest) else get(manifest_or_id)
    return PluginContext(m)


def safe_health(manifest: Manifest) -> dict:
    try:
        return instance(manifest).health(context(manifest)) or {"status": "unknown", "detail": ""}
    except Exception as exc:  # noqa: BLE001 - a broken plugin must not break the plugins page
        return {"status": "fail", "detail": f"Health check raised {type(exc).__name__}: {exc}"}


# ------------------------------------------------------------------ commands and tasks

def run_command(plugin_id: str, command: str, argv: list = None) -> int:
    """Run one of the plugin's manifest commands in this process (entry) or as a child (exec)."""
    m = get(plugin_id)
    spec = m.commands.get(command)
    if spec is None:
        raise PluginError(f"Plugin '{plugin_id}' has no command '{command}'. "
                          f"Available: {', '.join(sorted(m.commands)) or 'none'}.")
    ctx = context(m)
    argv = list(argv or [])
    if "entry" in spec:
        rc = resolve(m, spec["entry"])(ctx, argv)
        return int(rc or 0)
    script = os.path.join(m.directory, spec["exec"])
    env = dict(os.environ, UAPP_PLUGIN_ID=m.id, UAPP_HOME=paths.home())
    return subprocess.run(["/bin/bash", script, *argv], env=env).returncode


def _unit_base(plugin_id: str, command: str) -> str:
    return f"{UNIT_PREFIX}{plugin_id}-{command}"


def render_task_units(m: Manifest, task: dict) -> tuple:
    """(unit_base_name, service_unit_text, timer_unit_text) for one scheduled command."""
    cmd = task["command"]
    base = _unit_base(m.id, cmd)
    # The timer no longer RUNS the command; it puts a job in the queue and exits. The worker
    # (uapp-worker.service) runs it, so timeouts, retries, serialisation and the Jobs page apply to scheduled
    # work exactly as they do to work started from the web UI. The key defaults to the command name, so a
    # scheduled run that is still queued or running makes the next tick a no-op instead of piling up.
    key = task.get("key") or cmd
    service = f"""[Unit]
Description=Utility appliance plugin {m.id}: queue {cmd}
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User={system.service_user()}
Group={system.service_user()}
Environment=PYTHONPATH={paths.home()}
Environment=UAPP_HOME={paths.home()}
ExecStart={system.venv_python()} -m uapp jobs enqueue --key {shlex.quote(key)} --source timer {m.id} {cmd}
ProtectSystem=strict
ReadWritePaths={paths.etc()} {paths.var()} {paths.log_dir()} {paths.run()}
NoNewPrivileges=true
PrivateTmp=true
"""
    delay = int(task.get("random_delay", 0) or 0)
    if "every" in task:
        # A repeating interval measured from the last run. OnActiveSec makes the first run happen shortly after
        # the timer starts (enable, or boot). AccuracySec=1s matters: systemd's default accuracy is a whole MINUTE,
        # so without it a 60-second timer is allowed to slip and bunch up. No Persistent= here: catching up on
        # missed runs makes no sense for something that runs every minute.
        secs = every_seconds(task["every"])
        timer_lines = ["OnActiveSec=5s", f"OnUnitActiveSec={secs}s", "AccuracySec=1s"]
        if delay:
            timer_lines.append(f"RandomizedDelaySec={delay}")
    else:
        timer_lines = [f"OnCalendar={task['schedule']}"]
        if delay:
            timer_lines.append(f"RandomizedDelaySec={delay}")
        timer_lines.append("Persistent=true")
    timer = (f"[Unit]\nDescription=Utility appliance plugin {m.id}: schedule for {cmd}\n\n"
             "[Timer]\n" + "\n".join(timer_lines) + "\n\n[Install]\nWantedBy=timers.target\n")
    return base, service, timer


def run_service(plugin_id: str, name: str, argv: list = None) -> int:
    """Run one of the plugin's manifest services in THIS process, in the foreground, until it returns (a service
    stops when systemd sends SIGTERM). This is what the generated unit's ExecStart runs."""
    m = get(plugin_id)
    spec = m.services.get(name)
    if spec is None:
        raise PluginError(f"Plugin '{plugin_id}' has no service '{name}'. "
                          f"Available: {', '.join(sorted(m.services)) or 'none'}.")
    return int(resolve(m, spec["entry"])(context(m), list(argv or [])) or 0)


def service_unit_name(plugin_id: str, name: str) -> str:
    return f"{_unit_base(plugin_id, name)}.service"


def render_service_unit(m: Manifest, name: str) -> str:
    """The systemd unit text of one long-running service.

    Same account and sandbox as the web UI and worker. A service that listens on a port below 1024 (SMTP on 25) is
    given exactly one capability, CAP_NET_BIND_SERVICE, as an AMBIENT capability, which works with NoNewPrivileges
    and avoids running as root or using a setuid helper. Everything else is dropped."""
    spec = m.services[name]
    user = system.service_user()
    stop = int(spec.get("stop_timeout", DEFAULT_STOP_TIMEOUT))
    caps = ["AmbientCapabilities=CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE"] \
        if spec.get("privileged_ports") else ["CapabilityBoundingSet="]
    desc = spec.get("description") or name
    return "\n".join([
        "[Unit]",
        f"Description=Utility appliance plugin {m.id}: {desc}",
        "Wants=network-online.target",
        "After=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"User={user}",
        f"Group={user}",
        f"WorkingDirectory={paths.home()}",
        f"Environment=PYTHONPATH={paths.home()}",
        f"Environment=UAPP_HOME={paths.home()}",
        "Environment=PYTHONDONTWRITEBYTECODE=1",
        f"Environment=HOME={paths.var()}",
        f"ExecStart={system.venv_python()} -m uapp serve {m.id} {name}",
        "Restart=always",
        "RestartSec=5",
        f"TimeoutStopSec={stop}",
        "ProtectSystem=strict",
        f"ReadWritePaths={paths.etc()} {paths.var()} {paths.log_dir()} {paths.run()}",
        "ProtectHome=true",
        "PrivateTmp=true",
        "NoNewPrivileges=true",
        "ProtectKernelTunables=true",
        "ProtectKernelModules=true",
        "ProtectControlGroups=true",
        "RestrictSUIDSGID=true",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        *caps,
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ])


def services_state(m: Manifest) -> list:
    """[{'name', 'unit', 'active'}] for the Plugins page. Asks systemd (read-only, works for the service account)."""
    return [{"name": n, "unit": service_unit_name(m.id, n), "active": system.unit_active(service_unit_name(m.id, n))}
            for n in sorted(m.services)]


# ------------------------------------------------------------------ lifecycle

def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _port_claims(exclude: str = None) -> dict:
    """{port: [plugin ids]} for enabled plugins, optionally excluding one."""
    claims = {}
    found = discover()
    for pid in load_state()["enabled"]:
        if pid == exclude or pid not in found:
            continue
        for p in found[pid].ports:
            claims.setdefault(p, []).append(pid)
    return claims


def _restart_web() -> None:
    if system.unit_active(WEB_UNIT):
        system.systemctl("try-restart", WEB_UNIT, check=False)


def _fix_ownership(ctx) -> None:
    """Plugin hooks run as root during enable/upgrade. Anything they create (config, lock files,
    SQLite) must end up owned by the service account, or the web UI and timers (which run as that
    account) could not write to it later."""
    system.chown_service(ctx.etc_dir, recursive=True)
    system.chown_service(ctx.var_dir, recursive=True)
    system.chown_service(ctx.log_file)


def _step(label: str, fn, *args):
    try:
        return fn(*args)
    except PluginError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise PluginError(f"{label} failed: {exc}") from exc


def enable(plugin_id: str, progress=print) -> Manifest:
    m = get(plugin_id)
    if m.api_version != PLUGIN_API_VERSION:
        raise PluginError(
            f"Plugin '{m.id}' was written for plugin API {m.api_version}; this appliance provides {PLUGIN_API_VERSION}.")
    system.require_root(f"Enabling '{m.id}'")
    ctx = context(m)
    inst = instance(m)
    req = m.requires

    for repo_id in req.get("os_enable_repos", []):
        progress(f"Enabling the '{repo_id}' repository")
        if not system.dnf_enable_repo(repo_id):
            progress(f"Warning: could not enable repository '{repo_id}'; continuing (it may not exist on this OS)")

    repos = [p for p in req.get("os_repos", []) if not system.rpm_installed(p)]
    if repos:
        progress(f"Installing repositories: {', '.join(repos)}")
        _step("Installing OS repositories", system.dnf_install, repos)
    pkgs = [p for p in req.get("os_packages", []) if not system.rpm_installed(p)]
    if pkgs:
        progress(f"Installing OS packages: {', '.join(pkgs)}")
        _step("Installing OS packages", system.dnf_install, pkgs)
    if req.get("python"):
        progress(f"Installing Python packages: {', '.join(req['python'])}")
        _step("Installing Python packages", system.pip_install, req["python"])

    progress("Creating the plugin's private directories")
    _step("Creating directories", ctx.ensure_dirs)

    progress("Running the plugin's install step")
    if not system.dry_run():
        _step("Plugin install()", inst.install, ctx)

    if m.tasks:
        progress("Installing scheduled tasks")
        _step("Installing scheduled tasks", _install_tasks, m)

    for port in m.ports:
        progress(f"Opening firewall port {port}")
        _step(f"Opening port {port}", system.firewall_open, port)

    if system.dry_run():
        if m.services:
            progress(f"Would install and start {len(m.services)} service(s): {', '.join(sorted(m.services))}")
        progress("(dry run: plugin hooks not called, state not saved)")
        return m
    _step("Plugin enable()", inst.enable, ctx)
    if m.services:
        # After enable(): the plugin's own setup is done before its daemon starts, and ownership (below) is fixed
        # before the first connection. A failure here leaves the plugin NOT marked enabled, so a retry is safe.
        _fix_ownership(ctx)
        progress(f"Starting {', '.join(sorted(m.services))}")
        _step("Starting services", _install_services, m, True)
    _fix_ownership(ctx)

    state = load_state()
    state["enabled"][m.id] = {"version": m.version, "enabled_at": _now()}
    save_state(state)
    system.chown_service(paths.plugin_state_file())
    system.chown_service(paths.plugin_state_file() + ".lock")
    progress("Restarting the web UI to load the plugin")
    _restart_web()
    return m


def _install_tasks(m: Manifest) -> None:
    for task in m.tasks:
        base, service, timer = render_task_units(m, task)
        system.write_file(os.path.join(system.unit_dir(), base + ".service"), service)
        system.write_file(os.path.join(system.unit_dir(), base + ".timer"), timer)
    system.daemon_reload()
    for task in m.tasks:
        system.systemctl("enable", "--now", _unit_base(m.id, task["command"]) + ".timer")


def _remove_tasks(m: Manifest) -> None:
    for task in m.tasks:
        base = _unit_base(m.id, task["command"])
        system.systemctl("disable", "--now", base + ".timer", check=False)
        for suffix in (".service", ".timer"):
            if system.dry_run():
                break
            try:
                os.remove(os.path.join(system.unit_dir(), base + suffix))
            except OSError:
                pass
    if m.tasks:
        system.daemon_reload()


def _install_services(m: Manifest, restart: bool) -> list:
    """Write the unit of every manifest service and make sure it is enabled and running. A service whose unit text
    changed is restarted, and so is every service when `restart` is true (the plugin's code on disk changed, and a
    running daemon keeps the old code in memory until it restarts). Returns the names that were (re)started."""
    if not m.services:
        return []
    changed = {}
    for name in m.services:
        path = os.path.join(system.unit_dir(), service_unit_name(m.id, name))
        text = render_service_unit(m, name)
        try:
            with open(path) as f:
                changed[name] = f.read() != text
        except OSError:
            changed[name] = True
        system.write_file(path, text)
    system.daemon_reload()
    restarted = []
    for name in m.services:
        unit = service_unit_name(m.id, name)
        system.systemctl("enable", "--now", unit)
        if restart or changed[name]:
            system.systemctl("restart", unit)
            restarted.append(name)
    return restarted


def _remove_services(m: Manifest) -> None:
    for name in m.services:
        unit = service_unit_name(m.id, name)
        system.systemctl("disable", "--now", unit, check=False)
        if not system.dry_run():
            try:
                os.remove(os.path.join(system.unit_dir(), unit))
            except OSError:
                pass
    if m.services:
        system.daemon_reload()


def refresh_units(progress=print) -> list:
    """Re-render the timer/service units of every ENABLED plugin from its current manifest. This is what moves an
    appliance installed before the job queue existed from "timers run the command" to "timers queue a job",
    and what picks up a changed schedule after the code was updated. Idempotent. Returns the plugin ids done."""
    system.require_root("Refreshing plugin units")
    state = load_state()["enabled"]
    done = []
    found = discover()
    for pid in sorted(state):
        m = found.get(pid)
        if m is None or not (m.tasks or m.services):
            continue
        if m.tasks:
            progress(f"Refreshing {len(m.tasks)} scheduled task(s) of {pid}")
            _step("Refreshing scheduled tasks", _install_tasks, m)
        if m.services:
            progress(f"Refreshing {len(m.services)} service(s) of {pid}")
            _step("Refreshing services", _install_services, m, False)
        done.append(pid)
    return done


def disable(plugin_id: str, progress=print) -> Manifest:
    m = get(plugin_id)
    if plugin_id not in load_state()["enabled"]:
        raise PluginError(f"Plugin '{plugin_id}' is not enabled.")
    system.require_root(f"Disabling '{m.id}'")
    ctx = context(m)
    inst = instance(m)
    try:
        if not system.dry_run():
            inst.disable(ctx)
    except Exception as exc:  # noqa: BLE001 - never let a plugin hook stop a disable
        progress(f"Warning: plugin disable() raised {type(exc).__name__}: {exc}")
    progress("Stopping scheduled tasks")
    _remove_tasks(m)
    if m.services:
        progress(f"Stopping {', '.join(sorted(m.services))}")
        _remove_services(m)
    still_claimed = _port_claims(exclude=m.id)
    for port in m.ports:
        if port in still_claimed:
            progress(f"Keeping port {port} open (also used by {', '.join(still_claimed[port])})")
        else:
            progress(f"Closing firewall port {port}")
            system.firewall_close(port)
    if system.dry_run():
        return m
    state = load_state()
    state["enabled"].pop(m.id, None)
    save_state(state)
    _restart_web()
    return m


def upgrade(plugin_id: str, progress=print) -> Manifest:
    """Re-apply an enabled plugin after the code on disk changed (new manifest, new units, migrations)."""
    m = get(plugin_id)
    if plugin_id not in load_state()["enabled"]:
        raise PluginError(f"Plugin '{plugin_id}' is not enabled.")
    old = load_state()["enabled"][plugin_id].get("version", "")
    system.require_root(f"Upgrading '{m.id}'")
    ctx = context(m)
    progress(f"Upgrading {m.id} {old or '?'} -> {m.version}")
    if m.requires.get("python"):
        _step("Installing Python packages", system.pip_install, m.requires["python"])
    ctx.ensure_dirs()
    if not system.dry_run():
        _step("Plugin upgrade()", instance(m).upgrade, ctx, old)
        _fix_ownership(ctx)
    if m.tasks:
        _step("Refreshing scheduled tasks", _install_tasks, m)
    if m.services:
        progress(f"Restarting {', '.join(sorted(m.services))} to load the new code")
        _step("Restarting services", _install_services, m, True)
    for port in m.ports:
        _step(f"Opening port {port}", system.firewall_open, port)
    if system.dry_run():
        return m
    state = load_state()
    state["enabled"][m.id] = {"version": m.version, "enabled_at": state["enabled"][m.id].get("enabled_at", _now()),
                              "upgraded_at": _now()}
    save_state(state)
    _restart_web()
    return m


def uninstall(plugin_id: str, purge: bool = False, progress=print) -> Manifest:
    m = get(plugin_id)
    if plugin_id in load_state()["enabled"]:
        disable(plugin_id, progress)
    if system.dry_run():
        progress("(dry run: nothing else to show)")
        return m
    ctx = context(m)
    try:
        instance(m).uninstall(ctx, purge)
    except Exception as exc:  # noqa: BLE001
        progress(f"Warning: plugin uninstall() raised {type(exc).__name__}: {exc}")
    if purge:
        import shutil
        for d in (ctx.etc_dir, ctx.var_dir):
            progress(f"Deleting {d}")
            shutil.rmtree(d, ignore_errors=True)
    else:
        progress(f"Configuration kept in {ctx.etc_dir} (use --purge to delete it).")
    return m
