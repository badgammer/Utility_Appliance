"""
The monitor's database: devices, their current state, recent check results, daily totals and state-change events.

It lives in the plugin's private directory (/var/lib/uapp/plugins/ping-monitor/monitor.db) and is opened by the
service account only: by the sweep (a job run by the worker) and by the web pages. ROOT NEVER OPENS IT, for the same
reason as the job queue: a SQLite file created by root is root-owned, and then neither the web UI nor the next sweep
can write it. connect() refuses to run as root, `uappctl run ping-monitor ...` drops to the service account first
(manifest run_as: service), and the plugin's install()/upgrade() hooks, which do run as root, never touch it.
"""
import os
import sqlite3
import time

from uapp.core import system
from uapp.plugins.ping_monitor import validate
from uapp.plugins.ping_monitor.validate import ValidationError

SCHEMA_VERSION = 1
STATES = ("unknown", "up", "down", "unreachable")

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL COLLATE NOCASE UNIQUE,
    host        TEXT NOT NULL,
    check_type  TEXT NOT NULL DEFAULT 'ping',
    port        INTEGER,
    enabled     INTEGER NOT NULL DEFAULT 1,
    parent_id   INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    down_after  INTEGER,
    notes       TEXT NOT NULL DEFAULT '',
    created_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS device_state (
    device_id     INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    state         TEXT NOT NULL DEFAULT 'unknown',
    since         REAL,
    last_check    REAL,
    last_ok       REAL,
    last_rtt_ms   REAL,
    fail_streak   INTEGER NOT NULL DEFAULT 0,
    ok_streak     INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    alerted_down  INTEGER NOT NULL DEFAULT 0,
    pending       TEXT,
    pending_since REAL,
    pending_note  TEXT NOT NULL DEFAULT '',
    next_try      REAL
);
CREATE TABLE IF NOT EXISTS samples (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ts        REAL NOT NULL,
    ok        INTEGER NOT NULL,
    rtt_ms    REAL
);
CREATE INDEX IF NOT EXISTS samples_device_ts ON samples(device_id, ts);
CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts);
CREATE TABLE IF NOT EXISTS daily (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    day       TEXT NOT NULL,
    total     INTEGER NOT NULL,
    ok        INTEGER NOT NULL,
    rtt_sum   REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, day)
);
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ts        REAL NOT NULL,
    old       TEXT NOT NULL,
    new       TEXT NOT NULL,
    detail    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_device ON events(device_id, ts);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


class MonitorError(Exception):
    """Message is safe to show an operator."""


def db_path(ctx) -> str:
    return os.path.join(ctx.var_dir, "monitor.db")


def connect(ctx) -> sqlite3.Connection:
    """A new short-lived connection (one per request / sweep). Foreign keys are enforced on every connection."""
    if os.geteuid() == 0 and not system.simulated():
        raise MonitorError("The monitor database is never opened as root (it would become root-owned and unwritable "
                           "for the web UI and the sweep). Use: sudo -u uapp uappctl run ping-monitor <command>")
    path = db_path(ctx)
    d = os.path.dirname(path)
    if os.path.islink(d) or os.path.islink(path):
        raise MonitorError(f"{path} (or its directory) is a symbolic link; refusing to use it.")
    os.makedirs(d, exist_ok=True)
    new = not os.path.exists(path)
    try:
        conn = sqlite3.connect(path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(SCHEMA)
        conn.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
    except sqlite3.Error as exc:
        raise MonitorError(f"Cannot open the monitor database {path}: {exc}") from exc
    if new:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return conn


def now() -> float:
    return time.time()


# ------------------------------------------------------------------ meta

def meta_get(conn, key: str, default=None):
    r = conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
    return r["v"] if r else default


def meta_set(conn, key: str, value) -> None:
    conn.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(value)))


# ------------------------------------------------------------------ devices

def _row(r) -> dict:
    d = dict(r)
    d["enabled"] = bool(d["enabled"])
    return d


def get_device(conn, device_id: int):
    r = conn.execute("SELECT * FROM devices WHERE id=?", (int(device_id),)).fetchone()
    return _row(r) if r else None


def find_by_name(conn, name: str):
    r = conn.execute("SELECT * FROM devices WHERE name=?", (name,)).fetchone()
    return _row(r) if r else None


def count_devices(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]


def _parent_chain_has(conn, start_id, target_id) -> bool:
    """Walk up from start_id; True if target_id is met (adding that parent edge would make a cycle)."""
    seen, cur = set(), start_id
    while cur is not None and cur not in seen:
        if cur == target_id:
            return True
        seen.add(cur)
        r = conn.execute("SELECT parent_id FROM devices WHERE id=?", (cur,)).fetchone()
        cur = r["parent_id"] if r else None
    return False


def _resolve_parent(conn, parent, device_id=None):
    """parent: None / '' / an id / a name -> parent id or None. Refuses unknown parents, itself and cycles."""
    if parent in (None, "", 0, "0"):
        return None
    if isinstance(parent, int) or str(parent).isdigit():
        p = get_device(conn, int(parent))
    else:
        p = find_by_name(conn, str(parent))
    if p is None:
        raise ValidationError(f"The parent device '{parent}' does not exist.")
    if device_id is not None and (p["id"] == device_id or _parent_chain_has(conn, p["id"], device_id)):
        raise ValidationError(f"'{p['name']}' cannot be the parent: that would make a loop of dependencies.")
    return p["id"]


def add_device(conn, *, name, host, check_type="ping", port=None, enabled=True, parent=None, down_after=None,
               notes="") -> int:
    name = validate.clean_name(name)
    host = validate.clean_host(host)
    check_type, port = validate.clean_check(check_type, port)
    down_after = validate.clean_down_after(down_after)
    notes = validate.clean_notes(notes)
    if count_devices(conn) >= validate.MAX_DEVICES:
        raise ValidationError(f"The limit of {validate.MAX_DEVICES} devices has been reached.")
    if find_by_name(conn, name):
        raise ValidationError(f"A device named '{name}' already exists.")
    parent_id = _resolve_parent(conn, parent)
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute("INSERT INTO devices (name, host, check_type, port, enabled, parent_id, down_after, notes, "
                           "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           (name, host, check_type, port, int(bool(enabled)), parent_id, down_after, notes, now()))
        conn.execute("INSERT INTO device_state (device_id) VALUES (?)", (cur.lastrowid,))
        conn.execute("COMMIT")
    except sqlite3.IntegrityError:
        conn.execute("ROLLBACK")
        raise ValidationError(f"A device named '{name}' already exists.") from None
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return cur.lastrowid


def _reset_state(conn, device_id: int) -> None:
    """Forget what we knew (the device was repointed or paused): no stale DOWN, no pending alert."""
    conn.execute("UPDATE device_state SET state='unknown', since=NULL, last_check=NULL, last_ok=NULL, "
                 "last_rtt_ms=NULL, fail_streak=0, ok_streak=0, last_error='', alerted_down=0, pending=NULL, "
                 "pending_since=NULL, pending_note='', next_try=NULL WHERE device_id=?", (device_id,))


def update_device(conn, device_id: int, *, name, host, check_type="ping", port=None, enabled=True, parent=None,
                  down_after=None, notes="") -> None:
    old = get_device(conn, device_id)
    if old is None:
        raise ValidationError("That device no longer exists.")
    name = validate.clean_name(name)
    host = validate.clean_host(host)
    check_type, port = validate.clean_check(check_type, port)
    down_after = validate.clean_down_after(down_after)
    notes = validate.clean_notes(notes)
    other = find_by_name(conn, name)
    if other and other["id"] != device_id:
        raise ValidationError(f"A device named '{name}' already exists.")
    parent_id = _resolve_parent(conn, parent, device_id)
    changed_target = (host, check_type, port) != (old["host"], old["check_type"], old["port"])
    paused = old["enabled"] and not enabled
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("UPDATE devices SET name=?, host=?, check_type=?, port=?, enabled=?, parent_id=?, down_after=?, "
                     "notes=? WHERE id=?", (name, host, check_type, port, int(bool(enabled)), parent_id, down_after,
                                            notes, device_id))
        if changed_target or paused:
            _reset_state(conn, device_id)
        conn.execute("COMMIT")
    except sqlite3.IntegrityError:
        conn.execute("ROLLBACK")
        raise ValidationError(f"A device named '{name}' already exists.") from None
    except Exception:
        conn.execute("ROLLBACK")
        raise


def set_enabled(conn, device_id: int, enabled: bool) -> None:
    old = get_device(conn, device_id)
    if old is None:
        raise ValidationError("That device no longer exists.")
    conn.execute("UPDATE devices SET enabled=? WHERE id=?", (int(bool(enabled)), device_id))
    if old["enabled"] and not enabled:
        _reset_state(conn, device_id)


def delete_device(conn, device_id: int) -> bool:
    return conn.execute("DELETE FROM devices WHERE id=?", (int(device_id),)).rowcount > 0


def add_many(conn, rows: list) -> list:
    """Add parsed bulk rows (see validate.parse_bulk) in ONE transaction: all of them or none. Parents may be
    named anywhere in the list or already exist. Returns the new ids; raises ValidationError (nothing added)."""
    if count_devices(conn) + len(rows) > validate.MAX_DEVICES:
        raise ValidationError(f"That would go over the limit of {validate.MAX_DEVICES} devices.")
    ids = {}
    conn.execute("BEGIN IMMEDIATE")
    try:
        for r in rows:
            if find_by_name(conn, r["name"]):
                raise ValidationError(f"A device named '{r['name']}' already exists.")
            cur = conn.execute("INSERT INTO devices (name, host, check_type, port, enabled, created_at) "
                               "VALUES (?, ?, ?, ?, 1, ?)", (r["name"], r["host"], r["check_type"], r["port"], now()))
            conn.execute("INSERT INTO device_state (device_id) VALUES (?)", (cur.lastrowid,))
            ids[r["name"].lower()] = cur.lastrowid
        for r in rows:
            if r.get("parent"):
                pid = ids.get(r["parent"].lower())
                if pid is None:
                    p = find_by_name(conn, r["parent"])
                    pid = p["id"] if p else None
                if pid is None:
                    raise ValidationError(f"'{r['name']}': the parent '{r['parent']}' does not exist.")
                me = ids[r["name"].lower()]
                if pid == me or _parent_chain_has(conn, pid, me):
                    raise ValidationError(f"'{r['name']}': the parent '{r['parent']}' would make a loop of dependencies.")
                conn.execute("UPDATE devices SET parent_id=? WHERE id=?", (pid, me))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return list(ids.values())


# ------------------------------------------------------------------ reading

_JOIN = ("SELECT d.*, s.state, s.since, s.last_check, s.last_ok, s.last_rtt_ms, s.fail_streak, s.ok_streak, "
         "s.last_error, s.alerted_down, s.pending, s.pending_since, s.pending_note, s.next_try, "
         "p.name AS parent_name "
         "FROM devices d JOIN device_state s ON s.device_id = d.id LEFT JOIN devices p ON p.id = d.parent_id")


def list_devices(conn) -> list:
    return [_row(r) for r in conn.execute(_JOIN + " ORDER BY d.name COLLATE NOCASE").fetchall()]


def device_with_state(conn, device_id: int):
    r = conn.execute(_JOIN + " WHERE d.id=?", (int(device_id),)).fetchone()
    return _row(r) if r else None


def counts(conn) -> dict:
    """{'total', 'enabled', 'up', 'down', 'unreachable', 'unknown', 'paused'} over all devices."""
    out = {"total": 0, "enabled": 0, "up": 0, "down": 0, "unreachable": 0, "unknown": 0, "paused": 0}
    for r in conn.execute("SELECT d.enabled AS en, s.state AS st, COUNT(*) AS n FROM devices d "
                          "JOIN device_state s ON s.device_id = d.id GROUP BY d.enabled, s.state"):
        out["total"] += r["n"]
        if not r["en"]:
            out["paused"] += r["n"]
        else:
            out["enabled"] += r["n"]
            out[r["st"]] = out.get(r["st"], 0) + r["n"]
    return out


def down_names(conn, limit: int = 5) -> list:
    return [r["name"] for r in conn.execute(
        "SELECT d.name FROM devices d JOIN device_state s ON s.device_id=d.id WHERE d.enabled=1 AND s.state='down' "
        "ORDER BY s.since LIMIT ?", (limit,))]


def recent_events(conn, device_id: int = None, limit: int = 50) -> list:
    sql = ("SELECT e.*, d.name AS device_name FROM events e JOIN devices d ON d.id = e.device_id"
           + (" WHERE e.device_id = ?" if device_id is not None else "") + " ORDER BY e.id DESC LIMIT ?")
    args = ([int(device_id)] if device_id is not None else []) + [max(1, min(int(limit), 500))]
    return [dict(r) for r in conn.execute(sql, args)]


def uptime_24h(conn, device_id: int, at: float = None):
    """Percent of checks in the last 24 hours that were good, or None if there are none."""
    at = at if at is not None else now()
    r = conn.execute("SELECT COUNT(*) AS n, COALESCE(SUM(ok), 0) AS ok FROM samples WHERE device_id=? AND ts>=?",
                     (device_id, at - 86400)).fetchone()
    return round(100.0 * r["ok"] / r["n"], 2) if r["n"] else None


def uptime_days(conn, device_id: int, days: int = 30, at: float = None):
    """Percent good over the last `days` calendar days (UTC, today included), from the daily totals."""
    at = at if at is not None else now()
    first = time.strftime("%Y-%m-%d", time.gmtime(at - (days - 1) * 86400))
    r = conn.execute("SELECT COALESCE(SUM(total), 0) AS n, COALESCE(SUM(ok), 0) AS ok FROM daily "
                     "WHERE device_id=? AND day>=?", (device_id, first)).fetchone()
    return round(100.0 * r["ok"] / r["n"], 3) if r["n"] else None


def strip(conn, device_id: int, at: float = None, buckets: int = 96, bucket_s: int = 900) -> list:
    """The last buckets*bucket_s seconds as a list of {'t', 'ratio'} oldest first; ratio is None when there is no
    data in that bucket, else the share of good checks (1.0 all good, 0.0 all failed)."""
    at = at if at is not None else now()
    start = at - buckets * bucket_s
    rows = conn.execute("SELECT ts, ok FROM samples WHERE device_id=? AND ts>=? ORDER BY ts", (device_id, start)).fetchall()
    tot, good = [0] * buckets, [0] * buckets
    for r in rows:
        i = min(buckets - 1, int((r["ts"] - start) // bucket_s))
        tot[i] += 1
        good[i] += r["ok"]
    return [{"t": start + i * bucket_s, "ratio": (good[i] / tot[i]) if tot[i] else None} for i in range(buckets)]


def overview_stats(conn, at: float = None, buckets: int = 48, bucket_s: int = 1800) -> dict:
    """{device_id: {'strip': [...], 'uptime24': pct|None}} for EVERY device from one aggregate query (not one per
    device), covering the last buckets*bucket_s seconds. A strip entry is {'ratio': 0..1 or None}."""
    at = at if at is not None else now()
    start = at - buckets * bucket_s
    agg = {}
    for r in conn.execute("SELECT device_id, CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(*) AS n, SUM(ok) AS g "
                          "FROM samples WHERE ts >= ? GROUP BY device_id, b", (start, bucket_s, start)):
        agg.setdefault(r["device_id"], {})[min(buckets - 1, r["b"])] = (r["n"], r["g"])
    out = {}
    day_start = at - 86400
    for did, per in agg.items():
        strip = [{"ratio": (per[i][1] / per[i][0]) if i in per else None} for i in range(buckets)]
        out[did] = {"strip": strip, "uptime24": None}
    for r in conn.execute("SELECT device_id, COUNT(*) AS n, SUM(ok) AS g FROM samples WHERE ts >= ? GROUP BY device_id",
                          (day_start,)):
        out.setdefault(r["device_id"], {"strip": [{"ratio": None}] * buckets})["uptime24"] = round(100.0 * r["g"] / r["n"], 2)
    return out


def signature(conn) -> str:
    """Changes whenever a device is added, edited, paused or changes state; NOT on every routine check."""
    import hashlib
    h = hashlib.sha1()
    for r in conn.execute("SELECT d.id, d.name, d.host, d.enabled, d.parent_id, s.state FROM devices d "
                          "JOIN device_state s ON s.device_id = d.id ORDER BY d.id"):
        h.update(repr(tuple(r)).encode())
    return h.hexdigest()[:16]
