"""
Atomic, locked YAML read/write with rolling backups. Used for every config file the appliance
owns (core.yaml, users.yaml, plugins.yaml, each plugin's own config).

    load(path, default)   -> dict   (missing file -> deep copy of default)
    save(path, data)               write via temp file + os.replace, mode 0600, keep 30 backups

OWNERSHIP. The appliance's config tree belongs to the unprivileged service account, but `uappctl` and the
plugin runner write these files as root. A file created by root would be root-owned 0600, and the web UI
(running as the service account) could no longer read it, which takes the whole UI down. So when running
as root, everything this module creates (the data file, its lock, the backups directory and the backup
copies) is given the owner and group of the directory it lives in. That is the service account for every
directory the installer and `ensure_dir` create, and it is a no-op for non-root writers.
"""
import copy
import datetime
import fcntl
import os
import shutil

import yaml

KEEP_BACKUPS = 30


def _dir_owner(path: str) -> tuple:
    """(uid, gid) of the directory holding `path`: the owner every file in it is meant to have."""
    st = os.stat(os.path.dirname(os.path.abspath(path)))
    return st.st_uid, st.st_gid


def _adopt(owner: tuple, *, fd: int = None, path: str = None) -> None:
    """Give a file we just created the directory's owner. Only root can (and needs to) do this."""
    if os.geteuid() != 0:
        return
    try:
        if fd is not None:
            os.fchown(fd, *owner)
        else:
            os.lchown(path, *owner)        # lchown: never follow a link
    except OSError:
        pass


def dir_owner(path: str) -> tuple:
    """Public form of _dir_owner for other core modules that write root-or-service-account files."""
    return _dir_owner(path)


def adopt(owner: tuple, *, fd: int = None, path: str = None) -> None:
    """Public form of _adopt: give a file just created by root the directory's owner (no-op if not root)."""
    _adopt(owner, fd=fd, path=path)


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
    owner = _dir_owner(path)
    lock_fd = os.open(path + ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    _adopt(owner, fd=lock_fd)
    with os.fdopen(lock_fd, "w") as lock_f:
        fcntl.flock(lock_f, fcntl.LOCK_EX)
        try:
            if backup and os.path.exists(path):
                bdir = _backup_dir(path)
                if not os.path.isdir(bdir):
                    os.makedirs(bdir, exist_ok=True)
                    _adopt(owner, path=bdir)
                stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
                base = os.path.splitext(os.path.basename(path))[0]
                backup_path = os.path.join(bdir, f"{base}-{stamp}.yaml")
                shutil.copy2(path, backup_path)
                _adopt(owner, path=backup_path)
                _prune(bdir, base + "-", KEEP_BACKUPS)
            tmp = path + ".tmp"
            if os.path.lexists(tmp):
                os.unlink(tmp)          # never write through a stale or planted link
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            _adopt(owner, fd=fd)
            with os.fdopen(fd, "w") as f:
                yaml.safe_dump(data, f, default_flow_style=False, sort_keys=False)
            os.replace(tmp, path)
        finally:
            fcntl.flock(lock_f, fcntl.LOCK_UN)
