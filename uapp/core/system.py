"""
Thin wrappers around the OS operations plugin lifecycle needs: dnf, pip, systemd, firewalld, file
installs. Everything goes through run() and write_file() so there are two non-executing modes:

    UAPP_DRY_RUN=1      `uappctl --dry-run ...`: PLAN ONLY. Commands are recorded in CALLS and printed;
                        nothing is written, no plugin hook is called, no state is saved.
    UAPP_FAKE_SYSTEM=1  Used by the test suite: OS commands (dnf, pip, systemctl, firewall-cmd) are
                        recorded in CALLS instead of executed, but file operations under the UAPP_*
                        directories still happen, so the whole enable/disable flow can be exercised on
                        a machine that is not a Rocky Linux appliance.
"""
import grp
import logging
import os
import pwd
import shutil
import subprocess
import sys

from uapp.core import paths

log = logging.getLogger("uapp.system")

CALLS = []      # (argv list) recorded in dry-run mode


class SystemError_(Exception):
    """A required OS operation failed. Message is safe to show an operator."""


def dry_run() -> bool:
    """Plan-only mode (uappctl --dry-run)."""
    return os.environ.get("UAPP_DRY_RUN") == "1"


def fake() -> bool:
    """Record OS commands instead of running them (tests)."""
    return os.environ.get("UAPP_FAKE_SYSTEM") == "1"


def simulated() -> bool:
    return dry_run() or fake()


def service_user() -> str:
    return os.environ.get("UAPP_USER", "uapp")


def venv_python() -> str:
    cand = os.path.join(paths.home(), "venv", "bin", "python")
    return cand if os.path.exists(cand) else sys.executable


def is_root() -> bool:
    return os.geteuid() == 0


def require_root(action: str) -> None:
    if not simulated() and not is_root():
        raise SystemError_(f"{action} needs root. Re-run with sudo.")


def run(argv: list, check: bool = True, timeout: int = 900):
    """Run a command. Returns (returncode, stdout, stderr). Raises SystemError_ if check and rc != 0."""
    if simulated():
        CALLS.append(list(argv))
        return 0, "", ""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        if check:
            raise SystemError_(f"Command not found: {argv[0]}") from exc
        return 127, "", str(exc)
    except subprocess.TimeoutExpired as exc:
        raise SystemError_(f"Command timed out after {timeout}s: {' '.join(argv)}") from exc
    if check and r.returncode != 0:
        raise SystemError_(f"{' '.join(argv)} failed ({r.returncode}): {(r.stderr or r.stdout).strip()[:500]}")
    return r.returncode, r.stdout, r.stderr


# ----------------------------------------------------------------- packages

def rpm_installed(pkg: str) -> bool:
    if simulated():
        return False
    if shutil.which("rpm") is None:
        return False
    return run(["rpm", "-q", pkg], check=False)[0] == 0


def dnf_enable_repo(repo_id: str) -> bool:
    """Enable an existing dnf repository (e.g. 'crb'). Returns False if that could not be done, so the
    caller can warn and carry on (a repo that is already enabled by default, or absent on this distro,
    must not abort an enable)."""
    run(["dnf", "install", "-y", "dnf-plugins-core"])
    return run(["dnf", "config-manager", "--set-enabled", repo_id], check=False)[0] == 0


def dnf_install(pkgs: list) -> None:
    if pkgs:
        run(["dnf", "install", "-y", *pkgs])


def pip_install(requirements: list) -> None:
    if requirements:
        run([venv_python(), "-m", "pip", "install", "--quiet", *requirements])


# ----------------------------------------------------------------- files / ownership

def chown_service(path: str, recursive: bool = False) -> None:
    """chown to the service account when running as root and the account exists (no-op otherwise)."""
    if simulated() or not is_root():
        return
    try:
        uid = pwd.getpwnam(service_user()).pw_uid
        gid = grp.getgrnam(service_user()).gr_gid
    except KeyError:
        return
    targets = [path]
    if recursive and os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            targets += [os.path.join(root, n) for n in dirs + files]
    for t in targets:
        try:
            # lchown: never follow a symlink. These trees are owned by the (less trusted) service
            # account, so a planted link must not make root re-own something it points at.
            os.lchown(t, uid, gid)
        except OSError:
            pass


def ensure_dir(path: str, mode: int = 0o700) -> None:
    if dry_run():
        return
    if os.path.islink(path):
        raise SystemError_(f"{path} is a symbolic link; refusing to use it (remove it and retry).")
    os.makedirs(path, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    chown_service(path)


def write_file(path: str, content: str, mode: int = 0o644) -> None:
    if simulated():
        CALLS.append(["write", path])
    if dry_run():
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


# ----------------------------------------------------------------- systemd

def unit_dir() -> str:
    return os.environ.get("UAPP_UNIT_DIR", "/etc/systemd/system")


def systemctl(*args, check: bool = True):
    return run(["systemctl", *args], check=check)


def daemon_reload() -> None:
    systemctl("daemon-reload")


def unit_active(name: str) -> bool:
    if simulated():
        return False
    return run(["systemctl", "is-active", "--quiet", name], check=False)[0] == 0


# ----------------------------------------------------------------- firewalld

def firewalld_active() -> bool:
    if simulated():
        return True
    return shutil.which("firewall-cmd") is not None and unit_active("firewalld")


def firewall_open(port: str) -> bool:
    """port like '25/tcp'. Returns True if a rule was applied, False if firewalld is not in use."""
    if not firewalld_active():
        return False
    run(["firewall-cmd", "--permanent", "--add-port=" + port])
    run(["firewall-cmd", "--reload"])
    return True


def firewall_close(port: str) -> bool:
    if not firewalld_active():
        return False
    run(["firewall-cmd", "--permanent", "--remove-port=" + port], check=False)
    run(["firewall-cmd", "--reload"], check=False)
    return True
