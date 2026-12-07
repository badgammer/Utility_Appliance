"""
The dashboard's database: <plugin var dir>/hyperv.db (SQLite, WAL, mode 0600), opened by the service account only.

ROOT NEVER OPENS IT, for the same reason as the job queue and the other plugins' databases: a SQLite file created by
root is root-owned, and then neither the collector nor the web UI could write it. connect() refuses to run as root,
`uappctl run hyperv-dashboard ...` drops to the service account first (manifest run_as: service), and the plugin's
install()/upgrade() hooks, which do run as root, never touch it.

The schema (schema.sql) is applied under a file lock whenever PRAGMA user_version is behind, so the collector and the
web UI starting at the same moment cannot both try to create it.
"""
import contextlib
import fcntl
import json
import os
import sqlite3
import time

from uapp.core import system

SCHEMA_VERSION = 3
SCHEMA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")


class HvError(Exception):
    """Message is safe to show an operator."""


def db_path(ctx) -> str:
    return os.path.join(ctx.var_dir, "hyperv.db")


@contextlib.contextmanager
def _schema_lock(ctx):
    fd = os.open(os.path.join(ctx.var_dir, "hyperv.db.lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def connect(ctx) -> sqlite3.Connection:
    """A new short-lived connection. Foreign keys are enforced on every connection."""
    if os.geteuid() == 0 and not system.simulated():
        raise HvError("The dashboard database is never opened as root (it would become root-owned and unwritable for "
                      "the collector and the web UI). Use: sudo uappctl run hyperv-dashboard <command>")
    path = db_path(ctx)
    d = os.path.dirname(path)
    if os.path.islink(d) or os.path.islink(path):
        raise HvError(f"{path} (or its directory) is a symbolic link; refusing to use it.")
    os.makedirs(d, exist_ok=True)
    new = not os.path.exists(path)
    try:
        conn = sqlite3.connect(path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA foreign_keys = ON")
        if conn.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
            with _schema_lock(ctx):
                if conn.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
                    with open(SCHEMA_FILE) as f:
                        conn.executescript(f.read())
                    _migrate(conn)
                    conn.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)}")
    except sqlite3.Error as exc:
        raise HvError(f"Cannot open the dashboard database {path}: {exc}") from exc
    if new:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return conn


def _migrate(conn) -> None:
    """Bring a database made by an older version up to date. CREATE TABLE IF NOT EXISTS does not add a column to a table that
    already exists, so every column added after version 1 is added here. Idempotent."""
    for table, column, ddl in (("csv", "is_system", "INTEGER NOT NULL DEFAULT 0"), ("node_status", "last_contact", "INTEGER")):
        if column in {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}:
            continue
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
        except sqlite3.OperationalError as exc:
            if "duplicate column" not in str(exc).lower():          # another process added it a moment ago
                raise
    conn.execute("UPDATE node_status SET last_contact = last_ok WHERE last_contact IS NULL AND last_ok IS NOT NULL")


def now() -> int:
    return int(time.time())


# ------------------------------------------------------------------ meta
def meta_get(conn, key: str, default=None):
    r = conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
    return r["v"] if r else default


def meta_set(conn, key: str, value) -> None:
    conn.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(value)))


def write_heartbeat(conn, info: dict) -> None:
    meta_set(conn, "daemon", json.dumps(info))


def read_heartbeat(conn):
    """The collector's last heartbeat (with 'age' in seconds), or None if it never wrote one or it is unreadable."""
    raw = meta_get(conn, "daemon")
    if not raw:
        return None
    try:
        d = json.loads(raw)
        d["age"] = time.time() - float(d["ts"])
        return d
    except (ValueError, KeyError, TypeError):
        return None


def audit(conn, actor: str, action: str, target: str = "", ok: bool = True, ip: str = "") -> None:
    conn.execute("INSERT INTO audit_log (ts, actor, action, target, source_ip, success) VALUES (?, ?, ?, ?, ?, ?)",
                 (now(), (actor or "")[:60], action[:60], (target or "")[:200], (ip or "")[:60], int(ok)))
