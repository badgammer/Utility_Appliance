"""
Background job helper (Phase 0: lock files + detached subprocess).

This is the seam Phase 1 replaces with a real worker and SQLite job queue. Plugins call only the
functions below, so the swap will not touch plugin code:

    start_background(plugin_id, lock_name, argv, env=None)   start argv detached, hold a lock meanwhile
    is_busy(plugin_id, lock_name=None)                       any / a specific lock currently held
    active(plugin_id)                                        list of held lock names
"""
import os
import re
import shlex
import subprocess

from uapp.core import paths


def _dir(plugin_id: str) -> str:
    d = os.path.join(paths.run(), "plugins", plugin_id)
    os.makedirs(d, exist_ok=True)
    return d


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value)


def _lock(plugin_id: str, lock_name: str) -> str:
    return os.path.join(_dir(plugin_id), safe_name(lock_name) + ".lock")


def is_busy(plugin_id: str, lock_name: str = None) -> bool:
    if lock_name is None:
        return bool(active(plugin_id))
    return os.path.exists(_lock(plugin_id, lock_name))


def active(plugin_id: str) -> list:
    d = _dir(plugin_id)
    return sorted(f[:-len(".lock")] for f in os.listdir(d) if f.endswith(".lock"))


def start_background(plugin_id: str, lock_name: str, argv: list, env: dict = None) -> None:
    lock = _lock(plugin_id, lock_name)
    with open(lock, "w") as f:
        f.write(str(os.getpid()))
    full_env = dict(os.environ)
    full_env.update(env or {})
    cmd = " ".join(shlex.quote(a) for a in argv)
    subprocess.Popen(
        ["/bin/bash", "-c", f"{cmd}; rm -f {shlex.quote(lock)}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, env=full_env,
    )
