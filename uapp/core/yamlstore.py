"""
Atomic, locked YAML read/write with rolling backups. Used for every config file the appliance
owns (core.yaml, users.yaml, plugins.yaml, each plugin's own config).

    load(path, default)   -> dict   (missing file -> deep copy of default)
    save(path, data)               write via temp file + os.replace, mode 0600, keep 30 backups
"""
import copy
import datetime
import fcntl
import os
import shutil

import yaml

KEEP_BACKUPS = 30


def _backup_dir(path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(path)), "backups")


def load(path: str, default: dict = None) -> dict:
    default = {} if default is None else default
    if not os.path.exists(path):
        return copy.deepcopy(default)
    with open(path, "r") as f:
        data = yaml.safe_load(f)
    return data if isinstance(data, dict) else copy.deepcopy(default)


def _prune(backup_dir: str, prefix: str, keep: int) -> None:
    files = sorted(
        (os.path.join(backup_dir, f) for f in os.listdir(backup_dir) if f.startswith(prefix)),
        key=os.path.getmtime,
    )
    for old in files[:-keep]:
        try:
            os.remove(old)
        except OSError:
            pass


def save(path: str, data: dict, backup: bool = True) -> None:
    path = os.path.abspath(path)
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    lock_fd = os.open(path + ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "w") as lock_f:
        fcntl.flock(lock_f, fcntl.LOCK_EX)
        try:
            if backup and os.path.exists(path):
                bdir = _backup_dir(path)
                os.makedirs(bdir, exist_ok=True)
                stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
                base = os.path.splitext(os.path.basename(path))[0]
                shutil.copy2(path, os.path.join(bdir, f"{base}-{stamp}.yaml"))
                _prune(bdir, base + "-", KEEP_BACKUPS)
            tmp = path + ".tmp"
            if os.path.lexists(tmp):
                os.unlink(tmp)          # never write through a stale or planted link
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                yaml.safe_dump(data, f, default_flow_style=False, sort_keys=False)
            os.replace(tmp, path)
        finally:
            fcntl.flock(lock_f, fcntl.LOCK_UN)
