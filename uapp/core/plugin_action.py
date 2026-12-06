"""
Enable / disable / upgrade a plugin from the web UI.

This is the same privilege pattern as System Updates (see system_updates.py), with one difference:
the action needs a PARAMETER (which plugin), and sudoers rules cannot safely take wildcards. So:

    web process (uapp, unprivileged)                     root
    ---------------------------------                    ----
    1. require a Linux sudo-user's password (PAM)
    2. write /run/uapp/plugin-request.json   (atomic)
    3. sudo systemctl start --no-block                 -> uapp-plugin-action.service
       uapp-plugin-action.service                          python -m uapp.core.plugin_action
                                                           4. re-validate the request from scratch
                                                           5. run plugin_manager.enable/disable/upgrade
                                                           6. write status + log under /run/uapp/system

The request file is written by the less-trusted account, so the root side treats it as hostile input:
regular file only (O_NOFOLLOW), owned by root or the service account, tiny, JSON, the action must be one
of three words and the plugin id must be one that the appliance itself discovered under /opt/uapp.
Nothing from the request is ever passed to a shell.

What the password check does and does not protect (be clear-eyed about this): it stops someone who has
only a logged-in browser session. It does NOT stop a compromised web process, which could write the
request and call the same sudo rule itself. That is exactly the trust level of the System Updates page,
and of `sudo uappctl`, and the reason the web unit stays sandboxed and the code under /opt/uapp is
root-owned.
"""
import datetime
import json
import logging
import os
import pwd
import re
import stat
import sys

from uapp.core import paths

log = logging.getLogger("uapp.plugin_action")

UNIT = "uapp-plugin-action.service"
ACTIONS = ("enable", "disable", "upgrade")
MAX_REQUEST_BYTES = 4096
# The exact argv the web process runs. iso-build/sudoers.d/uapp-updates must allow exactly this line
# (tests/test_plugin_action.py checks they agree).
START_ARGV = ["sudo", "-n", "systemctl", "start", "--no-block", UNIT]


class ActionError(Exception):
    """Message is safe to show an operator."""


# ------------------------------------------------------------------ paths

def request_path() -> str:
    return os.path.join(paths.run(), "plugin-request.json")


def status_dir() -> str:
    return os.path.join(paths.run(), "system")


def status_path() -> str:
    return os.path.join(status_dir(), "plugin-action-status.json")


def log_path() -> str:
    return os.path.join(status_dir(), "plugin-action.log")


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean(text, limit=120) -> str:
    """One printable line: used for anything that ends up in a log."""
    return re.sub(r"[^\x20-\x7e]", "?", str(text or ""))[:limit]


# ================================================================== web side (unprivileged)

def get_status() -> dict:
    try:
        with open(status_path()) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def get_log(max_lines: int = 200) -> str:
    try:
        with open(log_path(), errors="replace") as f:
            return "".join(f.readlines()[-max_lines:])
    except OSError:
        return ""


def _unit_active() -> bool:
    from uapp.core import system_updates
    code, out, _ = system_updates._run(["systemctl", "is-active", UNIT])
    return out.strip() in ("active", "activating")


def is_running() -> bool:
    """Running = the unit is active. (A status file that says 'running' but no unit is a crashed run.)"""
    return _unit_active()


def request_action(action: str, plugin_id: str, requested_by: str, authenticated_as: str) -> tuple:
    """Queue the action. Step-up authentication is the CALLER's job (views.py). Returns (ok, message)."""
    from uapp.core import plugin_manager, system_updates

    if action not in ACTIONS:
        return False, f"Unknown action '{_clean(action, 30)}'."
    try:
        manifest = plugin_manager.get(plugin_id)
    except plugin_manager.PluginError as exc:
        return False, str(exc)
    problem = plugin_manager.state_problem()
    if problem:                       # never guess "not enabled" from a record we could not read
        return False, problem
    enabled = plugin_manager.is_enabled(manifest.id)
    if action == "enable" and enabled:
        return False, f"'{manifest.id}' is already enabled. Use Upgrade to re-apply it."
    if action in ("disable", "upgrade") and not enabled:
        return False, f"'{manifest.id}' is not enabled."
    if is_running():
        return False, "Another plugin action is already running. Wait for it to finish."

    body = json.dumps({
        "action": action, "plugin": manifest.id, "requested_by": _clean(requested_by, 60),
        "authenticated_as": _clean(authenticated_as, 60), "requested_at": _now(),
    })
    os.makedirs(os.path.dirname(request_path()), exist_ok=True)
    tmp = request_path() + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(body)
    os.replace(tmp, request_path())

    code, out, err = system_updates._run(START_ARGV)
    if code != 0:
        try:
            os.unlink(request_path())
        except OSError:
            pass
        log.error("Could not start %s: %s", UNIT, err or out)
        return False, f"Could not start the plugin action: {(err or out or 'unknown error').strip()[:300]}"
    log.info("Plugin %s '%s' requested by web user '%s' (step-up: Linux user '%s')",
             action, manifest.id, _clean(requested_by), _clean(authenticated_as))
    return True, f"{action.capitalize()} of '{manifest.id}' started. This page updates when it finishes."


# ================================================================== root side

def _expected_uids() -> set:
    uids = {0, os.geteuid()}
    try:
        from uapp.core import system
        uids.add(pwd.getpwnam(system.service_user()).pw_uid)
    except KeyError:
        pass
    return uids


def owner_ok(st) -> bool:
    return st.st_uid in _expected_uids()


def read_request() -> dict:
    """Read and validate the request file as hostile input. Raises ActionError."""
    from uapp.core import plugin_manager
    try:
        fd = os.open(request_path(), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise ActionError("No plugin action was requested (request file missing).") from None
    except OSError as exc:
        raise ActionError(f"Request file could not be opened safely: {exc.strerror}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ActionError("Request is not a regular file.")
        if not owner_ok(st):
            raise ActionError("Request file has an unexpected owner; refusing it.")
        if st.st_size > MAX_REQUEST_BYTES:
            raise ActionError("Request file is too large.")
        raw = os.read(fd, MAX_REQUEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        os.unlink(request_path())       # consume it: one request, one run
    except OSError:
        pass
    try:
        req = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ActionError("Request is not valid JSON.") from None
    if not isinstance(req, dict):
        raise ActionError("Request is malformed.")
    action, plugin = req.get("action"), req.get("plugin")
    if action not in ACTIONS:
        raise ActionError("Request has an unknown action.")
    if not isinstance(plugin, str) or plugin not in plugin_manager.discover():
        raise ActionError("Request names a plugin this appliance does not have.")
    return {"action": action, "plugin": plugin, "requested_by": _clean(req.get("requested_by")),
            "authenticated_as": _clean(req.get("authenticated_as"))}


def preflight_no_symlinks(plugin_id: str) -> None:
    """Root is about to chown and write inside directories the service account owns. Refuse to proceed if
    anything in them is a symbolic link (a planted link could point root at an arbitrary file)."""
    for base in (paths.plugin_etc(plugin_id), paths.plugin_var(plugin_id), os.path.dirname(paths.plugin_log(plugin_id))):
        if os.path.islink(base):
            raise ActionError(f"{base} is a symbolic link; refusing to continue.")
        if not os.path.isdir(base):
            continue
        for root, dirs, files in os.walk(base):
            for name in dirs + files:
                p = os.path.join(root, name)
                if os.path.islink(p):
                    raise ActionError(f"{p} is a symbolic link; refusing to continue. Remove it and retry.")


def _write_status(**fields) -> None:
    os.makedirs(status_dir(), exist_ok=True)
    tmp = status_path() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(fields, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, status_path())


class _Log:
    def __init__(self):
        os.makedirs(status_dir(), exist_ok=True)
        fd = os.open(log_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
        self.f = os.fdopen(fd, "w")

    def __call__(self, message: str) -> None:
        self.f.write(f"{_now()} {message}\n")
        self.f.flush()

    def close(self):
        self.f.close()


def run_pending() -> int:
    """Entry point of uapp-plugin-action.service. Exit code 0 = the action succeeded."""
    from uapp.core import plugin_manager, system

    started = _now()
    out = _Log()
    try:
        try:
            req = read_request()
        except ActionError as exc:
            out(f"REFUSED: {exc}")
            _write_status(state="failed", action="", plugin="", message=str(exc), started_at=started, finished_at=_now())
            return 2
        action, pid = req["action"], req["plugin"]
        _write_status(state="running", action=action, plugin=pid, requested_by=req["requested_by"],
                      authenticated_as=req["authenticated_as"], started_at=started)
        out(f"{action} {pid}: requested by web user '{req['requested_by']}', "
            f"confirmed by Linux user '{req['authenticated_as']}'")
        try:
            preflight_no_symlinks(pid)
            getattr(plugin_manager, action)(pid, progress=out)
        except (ActionError, plugin_manager.PluginError, system.SystemError_) as exc:
            out(f"FAILED: {exc}")
            _write_status(state="failed", action=action, plugin=pid, requested_by=req["requested_by"],
                          message=str(exc), started_at=started, finished_at=_now())
            return 1
        except Exception as exc:  # noqa: BLE001 - never leave the status stuck on 'running'
            out(f"FAILED with an unexpected error: {type(exc).__name__}: {exc}")
            _write_status(state="failed", action=action, plugin=pid, requested_by=req["requested_by"],
                          message=f"{type(exc).__name__}: {exc}", started_at=started, finished_at=_now())
            return 1
        out(f"DONE: {action} {pid} succeeded")
        _write_status(state="ok", action=action, plugin=pid, requested_by=req["requested_by"],
                      message="", started_at=started, finished_at=_now())
        return 0
    finally:
        out.close()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s plugin-action %(levelname)s %(message)s",
                        stream=sys.stderr)
    return run_pending()


if __name__ == "__main__":
    sys.exit(main())
