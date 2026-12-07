"""
The job queue: a small SQLite database that the web UI, timers and CLI put work into and the worker
(uapp.core.worker, run by uapp-worker.service) takes work out of.

WHAT A JOB IS. A reference to a command a plugin declares in its manifest (`commands:`), plus arguments. It is
never a command line: the worker runs `python -m uapp run <plugin> <command> <args...>` with the arguments as
separate argv entries (nothing is interpreted by a shell), and only for commands the appliance itself discovered
under /opt/uapp. A process that can write this database can therefore run exactly what it could already run as
the service account (the plugin commands), nothing more.

Plugin-facing API (also reachable as ctx.jobs / ctx.enqueue):

    enqueue(plugin, command, args=None, key=None, ...)  -> (True, job_id) | (False, reason)
    is_busy(plugin, key=None)    a job is queued, retrying or running (for that key)
    active(plugin)               labels (key, or the command name) of the queued/running jobs

ONE JOB PER (plugin, key). `key` names the thing being worked on ("renew-vpn.example.com"). While a job with that
key is queued, waiting to retry or running, enqueueing the same key again is refused with a message instead of
queueing a duplicate. This is a database constraint (a partial unique index), so it holds even when a timer and
the web UI try at the same instant. Jobs without a key never collide.

STATES. queued -> running -> succeeded | failed | cancelled | timeout. A failed or timed-out job with attempts
left goes back to `queued` with a later not_before (exponential backoff) instead of finishing.

ROUTINE JOBS. A command declared `routine: true` in its manifest is high-frequency housekeeping (the ping monitor's
once-a-minute sweep). Its SUCCESSFUL runs are hidden from the default Jobs list and deleted after ROUTINE_KEEP_HOURS,
so they cannot bury the jobs a person cares about; its failures, timeouts and cancellations are shown and kept like
any other job's.

ROOT NEVER OPENS THIS DATABASE. A SQLite file created by root is root-owned and unwritable by the service
account, which is the same bug class that once took the web UI down (see yamlstore). connect() refuses to run as
root outside the test fake, and `uappctl jobs ...` calls drop_privileges() first so `sudo uappctl jobs list`
works and the files always belong to the service account.
"""
import json
import logging
import os
import pwd
import re
import sqlite3
import time

from uapp.core import paths, system

log = logging.getLogger("uapp.jobs")

ACTIVE_STATES = ("queued", "running")
FINISHED_STATES = ("succeeded", "failed", "cancelled", "timeout")
MAX_ARGS = 20
MAX_ARG_LEN = 300
MAX_KEY_LEN = 200
HEARTBEAT_STALE_SECONDS = 20

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    plugin        TEXT NOT NULL,
    command       TEXT NOT NULL,
    args          TEXT NOT NULL DEFAULT '[]',
    key           TEXT,
    state         TEXT NOT NULL,
    source        TEXT NOT NULL DEFAULT 'manual',
    requested_by  TEXT NOT NULL DEFAULT '',
    grp           TEXT,
    timeout_s     INTEGER NOT NULL,
    max_attempts  INTEGER NOT NULL DEFAULT 1,
    retry_delay_s INTEGER NOT NULL DEFAULT 60,
    attempt       INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL,
    not_before    REAL NOT NULL,
    started_at    REAL,
    finished_at   REAL,
    exit_code     INTEGER,
    pid           INTEGER,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    message       TEXT NOT NULL DEFAULT '',
    retry_of      INTEGER,
    routine       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS jobs_state ON jobs(state, not_before);
CREATE INDEX IF NOT EXISTS jobs_finished ON jobs(finished_at);
CREATE UNIQUE INDEX IF NOT EXISTS jobs_one_active_per_key ON jobs(plugin, key)
    WHERE key IS NOT NULL AND state IN ('queued', 'running');
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


# Bumped when the schema changes; _migrate() brings an older database (an appliance upgraded in place) up to date.
SCHEMA_VERSION = 2


class JobError(Exception):
    """Message is safe to show an operator."""


def now() -> float:
    return time.time()


# ------------------------------------------------------------------ connection / privileges

def drop_privileges() -> bool:
    """If running as root, become the service account (permanently) before touching the queue.
    Returns True if it dropped. A no-op for non-root and in the test fake."""
    if os.geteuid() != 0 or system.simulated():
        return False
    user = system.service_user()
    try:
        pw = pwd.getpwnam(user)
    except KeyError as exc:
        raise JobError(f"The service account '{user}' does not exist; cannot open the job queue safely.") from exc
    os.initgroups(pw.pw_name, pw.pw_gid)
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ.update(HOME=pw.pw_dir if os.path.isdir(pw.pw_dir) else paths.var(), USER=pw.pw_name, LOGNAME=pw.pw_name)
    if os.geteuid() == 0:
        raise JobError("Could not drop root privileges; refusing to open the job queue.")
    return True


def _refuse_root() -> None:
    if os.geteuid() == 0 and not system.simulated():
        raise JobError("The job queue is never opened as root (it would become root-owned and unwritable for the "
                       "web UI and worker). Use `uappctl jobs ...`, which switches to the service account.")


def connect() -> sqlite3.Connection:
    """A new short-lived connection (one per call: safe across gunicorn threads and processes)."""
    _refuse_root()
    db = paths.jobs_db()
    d = os.path.dirname(db)
    if os.path.islink(d) or os.path.islink(db):
        raise JobError(f"{db} (or its directory) is a symbolic link; refusing to use it.")
    os.makedirs(d, exist_ok=True)
    new = not os.path.exists(db)
    try:
        conn = sqlite3.connect(db, timeout=10, isolation_level=None)     # autocommit; BEGIN where needed
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        _migrate(conn)
    except sqlite3.Error as exc:
        raise JobError(f"Cannot open the job queue {db}: {exc}") from exc
    if new:
        try:
            os.chmod(db, 0o600)
        except OSError:
            pass
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Idempotent upgrade of a database created by an older version. CREATE TABLE IF NOT EXISTS does not add a
    column to a table that already exists, so every column added after Phase 1 is added here."""
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(jobs)")}
    if "routine" not in cols:
        try:
            conn.execute("ALTER TABLE jobs ADD COLUMN routine INTEGER NOT NULL DEFAULT 0")
        except sqlite3.OperationalError as exc:
            if "duplicate column" not in str(exc).lower():          # another process migrated it a moment ago
                raise
    conn.execute("INSERT INTO meta (k, v) VALUES ('schema_version', ?) "
                 "ON CONFLICT(k) DO UPDATE SET v=excluded.v WHERE CAST(v AS INTEGER) < CAST(excluded.v AS INTEGER)",
                 (str(SCHEMA_VERSION),))


def logs_dir() -> str:
    d = paths.jobs_dir()
    if os.path.islink(d):
        raise JobError(f"{d} is a symbolic link; refusing to use it.")
    os.makedirs(d, exist_ok=True)
    return d


def log_path(job_id: int) -> str:
    return os.path.join(paths.jobs_dir(), f"{int(job_id)}.log")


# ------------------------------------------------------------------ validation

def _clean_arg(a) -> str:
    if not isinstance(a, str):
        raise JobError("Job arguments must be strings.")
    if len(a) > MAX_ARG_LEN or "\x00" in a:
        raise JobError("A job argument is too long or contains a NUL character.")
    return a


def _clean_key(key):
    if key is None or key == "":
        return None
    key = "".join(ch for ch in str(key) if ch.isprintable())[:MAX_KEY_LEN]
    return key or None


# ------------------------------------------------------------------ enqueue

def enqueue(plugin: str, command: str, args: list = None, key: str = None, *, source: str = "manual",
            requested_by: str = "", retry_of: int = None, require_enabled: bool = True) -> tuple:
    """
    Queue a manifest command. Returns (True, job_id), or (False, reason) when the request is refused
    (unknown plugin/command, plugin not enabled, a job with this key is already queued or running).
    Raises JobError only when the queue itself cannot be used (cannot open the database).
    """
    from uapp.core import plugin_manager as pm

    try:
        m = pm.get(plugin)
    except pm.PluginError as exc:
        return False, str(exc)
    if command not in m.commands:
        return False, (f"Plugin '{plugin}' has no command '{command}'. "
                       f"Available: {', '.join(sorted(m.commands)) or 'none'}.")
    if require_enabled:
        problem = pm.state_problem()
        if problem:
            return False, problem
        if not pm.is_enabled(plugin):
            return False, f"Plugin '{plugin}' is not enabled."
    try:
        argv = [_clean_arg(a) for a in (args or [])]
    except JobError as exc:
        return False, str(exc)
    if len(argv) > MAX_ARGS:
        return False, f"Too many arguments (max {MAX_ARGS})."
    key = _clean_key(key)
    opts = pm.command_options(m, command)
    t = now()
    conn = connect()
    try:
        try:
            cur = conn.execute(
                "INSERT INTO jobs (plugin, command, args, key, state, source, requested_by, grp, timeout_s, "
                "max_attempts, retry_delay_s, created_at, not_before, retry_of, routine) "
                "VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (plugin, command, json.dumps(argv), key, source[:30], (requested_by or "")[:60], opts["group"],
                 opts["timeout"], 1 + opts["retries"], opts["retry_delay"], t, t, retry_of, int(opts["routine"])))
        except sqlite3.IntegrityError:
            row = conn.execute("SELECT id, state FROM jobs WHERE plugin=? AND key=? AND state IN ('queued','running')",
                               (plugin, key)).fetchone()
            what = f"job #{row['id']} ({row['state']})" if row else "a job"
            return False, f"'{key}' is already queued or running as {what}."
        return True, cur.lastrowid
    finally:
        conn.close()


# ------------------------------------------------------------------ plugin-facing queries

def is_busy(plugin: str, key: str = None) -> bool:
    conn = connect()
    try:
        if key is None:
            row = conn.execute("SELECT 1 FROM jobs WHERE plugin=? AND state IN ('queued','running') LIMIT 1",
                               (plugin,)).fetchone()
        else:
            row = conn.execute("SELECT 1 FROM jobs WHERE plugin=? AND key=? AND state IN ('queued','running') LIMIT 1",
                               (plugin, key)).fetchone()
        return row is not None
    finally:
        conn.close()


def active(plugin: str) -> list:
    """Labels of the plugin's queued/running jobs: the key, or the command name for key-less jobs."""
    conn = connect()
    try:
        rows = conn.execute("SELECT key, command FROM jobs WHERE plugin=? AND state IN ('queued','running')",
                            (plugin,)).fetchall()
        return sorted({r["key"] or r["command"] for r in rows})
    finally:
        conn.close()


# ------------------------------------------------------------------ reading (UI / CLI)

def _row(r) -> dict:
    d = dict(r)
    try:
        d["args"] = json.loads(d.get("args") or "[]")
    except ValueError:
        d["args"] = []
    d["active"] = d["state"] in ACTIVE_STATES
    d["cancel_requested"] = bool(d["cancel_requested"])
    d["routine"] = bool(d.get("routine", 0))
    return d


def get(job_id: int):
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM jobs WHERE id=?", (int(job_id),)).fetchone()
        return _row(r) if r else None
    finally:
        conn.close()


# A routine job is "uninteresting" while it is queued, running or succeeded; a failure, timeout or cancel is not.
_ROUTINE_QUIET = "(routine = 1 AND state IN ('queued', 'running', 'succeeded'))"


def list_jobs(plugin: str = None, state: str = None, limit: int = 100, include_routine: bool = True) -> list:
    """Active jobs first (running, then queued, oldest first), then finished jobs newest first.
    include_routine=False hides the quiet side of routine jobs (see the module docstring)."""
    where, params = [], []
    if not include_routine:
        where.append(f"NOT {_ROUTINE_QUIET}")
    if plugin:
        where.append("plugin = ?")
        params.append(plugin)
    if state == "active":
        where.append("state IN ('queued','running')")
    elif state:
        where.append("state = ?")
        params.append(state)
    sql = "SELECT * FROM jobs" + (" WHERE " + " AND ".join(where) if where else "")
    sql += (" ORDER BY CASE state WHEN 'running' THEN 0 WHEN 'queued' THEN 1 ELSE 2 END, "
            "CASE WHEN state IN ('running','queued') THEN id END ASC, id DESC LIMIT ?")
    params.append(max(1, min(int(limit), 1000)))
    conn = connect()
    try:
        return [_row(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def summary() -> dict:
    """{'queued': n, 'running': n, 'signature': str}. queued/running count EVERY job (the banner needs them);
    the signature is a cheap change detector for the Jobs page poll and ignores the quiet side of routine jobs,
    otherwise a once-a-minute sweep would reload the page every minute."""
    conn = connect()
    try:
        rows = conn.execute("SELECT state, COUNT(*) AS n FROM jobs GROUP BY state").fetchall()
        by = {r["state"]: r["n"] for r in rows}
        sig = conn.execute(f"SELECT COALESCE(MAX(id), 0) AS last, COALESCE(MAX(finished_at), 0) AS done, "
                           f"COUNT(CASE WHEN state='queued' THEN 1 END) AS q, "
                           f"COUNT(CASE WHEN state='running' THEN 1 END) AS r "
                           f"FROM jobs WHERE NOT {_ROUTINE_QUIET}").fetchone()
        return {"queued": by.get("queued", 0), "running": by.get("running", 0),
                "signature": f"{sig['last']}:{sig['q']}:{sig['r']}:{sig['done']}"}
    finally:
        conn.close()


def read_log(job_id: int, offset: int = 0, limit: int = 200_000) -> tuple:
    """(text, new_offset). Reads at most `limit` bytes starting at `offset`; a UI polls with the new offset."""
    path = log_path(job_id)
    try:
        with open(path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            offset = max(0, min(int(offset), size))
            f.seek(offset)
            data = f.read(limit)
    except FileNotFoundError:
        return "", 0
    return data.decode("utf-8", errors="replace"), offset + len(data)


def log_tail(job_id: int, max_bytes: int = 200_000) -> str:
    path = log_path(job_id)
    try:
        size = os.path.getsize(path)
        text, _ = read_log(job_id, max(0, size - max_bytes), max_bytes)
        return ("[... earlier output not shown ...]\n" if size > max_bytes else "") + text
    except OSError:
        return ""


# ------------------------------------------------------------------ cancel / retry

def cancel(job_id: int) -> tuple:
    """Queued jobs are cancelled at once; running jobs are flagged and the worker kills them within a second."""
    conn = connect()
    try:
        r = conn.execute("SELECT state FROM jobs WHERE id=?", (int(job_id),)).fetchone()
        if r is None:
            return False, f"No job #{job_id}."
        if r["state"] in FINISHED_STATES:
            return False, f"Job #{job_id} already finished ({r['state']})."
        n = conn.execute("UPDATE jobs SET state='cancelled', finished_at=?, message='Cancelled before it started.', "
                         "cancel_requested=1 WHERE id=? AND state='queued'", (now(), int(job_id))).rowcount
        if n:
            return True, f"Job #{job_id} cancelled."
        conn.execute("UPDATE jobs SET cancel_requested=1 WHERE id=? AND state='running'", (int(job_id),))
        return True, f"Cancelling job #{job_id}: the worker will stop it shortly."
    finally:
        conn.close()


def retry(job_id: int, requested_by: str = "") -> tuple:
    """Queue a fresh copy of a finished job (same plugin, command, arguments and key)."""
    j = get(job_id)
    if j is None:
        return False, f"No job #{job_id}."
    if j["active"]:
        return False, f"Job #{job_id} is still {j['state']}."
    return enqueue(j["plugin"], j["command"], j["args"], j["key"], source="retry", requested_by=requested_by,
                   retry_of=j["id"])


# ------------------------------------------------------------------ worker heartbeat / health

def write_heartbeat(note: str = "") -> None:
    conn = connect()
    try:
        conn.execute("INSERT INTO meta (k, v) VALUES ('worker', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                     (json.dumps({"ts": now(), "pid": os.getpid(), "note": note}),))
    finally:
        conn.close()


def worker_status() -> dict:
    """{'alive': bool, 'age': seconds|None, 'pid': int|None, 'note': str}"""
    conn = connect()
    try:
        r = conn.execute("SELECT v FROM meta WHERE k='worker'").fetchone()
    finally:
        conn.close()
    if not r:
        return {"alive": False, "age": None, "pid": None, "note": ""}
    try:
        d = json.loads(r["v"])
        age = now() - float(d["ts"])
    except (ValueError, KeyError, TypeError):
        return {"alive": False, "age": None, "pid": None, "note": ""}
    return {"alive": age <= HEARTBEAT_STALE_SECONDS, "age": age, "pid": d.get("pid"), "note": d.get("note", "")}


def queue_health() -> dict:
    """What the UI banner needs. Never raises: a broken queue is itself something to report."""
    try:
        w = worker_status()
        s = summary()
        return {"ok": True, "worker_alive": w["alive"], "worker_age": w["age"], "note": w["note"],
                "queued": s["queued"], "running": s["running"], "error": ""}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "worker_alive": False, "worker_age": None, "note": "", "queued": 0, "running": 0,
                "error": str(exc)}


def prune(keep_days: int = 30, routine_keep_hours: float = None) -> int:
    """Delete finished jobs (and their output files) older than keep_days, and SUCCESSFUL routine jobs older than
    routine_keep_hours (default plugin_manager.ROUTINE_KEEP_HOURS). Returns the number removed."""
    from uapp.core import plugin_manager as pm
    t = now()
    cutoff = t - keep_days * 86400
    routine_cutoff = t - (routine_keep_hours if routine_keep_hours is not None else pm.ROUTINE_KEEP_HOURS) * 3600
    conn = connect()
    try:
        ids = [r["id"] for r in conn.execute(
            "SELECT id FROM jobs WHERE (state IN ('succeeded','failed','cancelled','timeout') AND finished_at < ?) "
            "OR (routine = 1 AND state = 'succeeded' AND finished_at < ?)", (cutoff, routine_cutoff)).fetchall()]
        if ids:
            conn.executemany("DELETE FROM jobs WHERE id=?", [(i,) for i in ids])
    finally:
        conn.close()
    for i in ids:
        try:
            os.unlink(log_path(i))
        except OSError:
            pass
    return len(ids)


SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]")


def safe_name(value: str) -> str:
    return SAFE_NAME_RE.sub("_", value)
