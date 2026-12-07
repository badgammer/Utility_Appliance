"""
The relay's queue: a SQLite database in the plugin's private directory (/var/lib/uapp/plugins/smtp-relay/relay.db).

STORE AND FORWARD. A message is acknowledged to the client (SMTP "250") only AFTER every copy of it has been committed
here, so a crash, a restart or Microsoft 365 being unreachable can never lose mail the client was told was accepted. A
separate loop (delivery.py) takes items out and sends them.

One ITEM is one Graph request: normally one per message, plus one extra per blind-copied recipient (see mime.py).

    queued -> sending -> sent
                      -> queued   (try again later: backoff, throttling, Microsoft 365 trouble)
                      -> failed   (cannot be delivered; kept so an operator can look at it and retry it)

ROOT NEVER OPENS THIS DATABASE (see uapp.core.jobs for the story): connect() refuses to run as root, `uappctl run
smtp-relay ...` drops to the service account first (manifest run_as: service), and the plugin's install()/upgrade()
hooks, which do run as root, never touch it. It is created lazily by the service account.

A message body is dropped as soon as it is sent. Failed items keep theirs until `keep_days` so they can be retried.
"""
import json
import os
import sqlite3
import time

from uapp.core import system

SCHEMA_VERSION = 1
MAX_QUEUE_ITEMS = 5000
MAX_QUEUE_BYTES = 512 * 1024 * 1024
STALE_SENDING_SECONDS = 600
STATES = ("queued", "sending", "sent", "failed")

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id        TEXT NOT NULL,
    created       REAL NOT NULL,
    state         TEXT NOT NULL,
    mailbox       TEXT NOT NULL,
    envelope_from TEXT NOT NULL DEFAULT '',
    peer          TEXT NOT NULL DEFAULT '',
    rcpts         TEXT NOT NULL,
    subject       TEXT NOT NULL DEFAULT '',
    size          INTEGER NOT NULL,
    mime          BLOB,
    attempts      INTEGER NOT NULL DEFAULT 0,
    next_try      REAL NOT NULL,
    deadline      REAL NOT NULL,
    claimed_at    REAL,
    finished_at   REAL,
    last_error    TEXT NOT NULL DEFAULT '',
    last_code     INTEGER,
    alerted       INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS items_state_next ON items(state, next_try);
CREATE INDEX IF NOT EXISTS items_created ON items(created);
CREATE INDEX IF NOT EXISTS items_msg ON items(msg_id);
CREATE INDEX IF NOT EXISTS items_finished ON items(finished_at);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


class SpoolError(Exception):
    """Message is safe to show an operator."""


def db_path(ctx) -> str:
    return os.path.join(ctx.var_dir, "relay.db")


def connect(ctx) -> sqlite3.Connection:
    if os.geteuid() == 0 and not system.simulated():
        raise SpoolError("The relay database is never opened as root (it would become root-owned and unwritable for "
                         "the relay and the web UI). Use: sudo uappctl run smtp-relay <command>")
    path = db_path(ctx)
    d = os.path.dirname(path)
    if os.path.islink(d) or os.path.islink(path):
        raise SpoolError(f"{path} (or its directory) is a symbolic link; refusing to use it.")
    os.makedirs(d, exist_ok=True)
    new = not os.path.exists(path)
    try:
        conn = sqlite3.connect(path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        if new:
            conn.execute("PRAGMA auto_vacuum = INCREMENTAL")      # only settable before the first table exists
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")                 # the 250 reply is a promise: it must survive power loss
        conn.executescript(SCHEMA)
        conn.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
    except sqlite3.Error as exc:
        raise SpoolError(f"Cannot open the relay database {path}: {exc}") from exc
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


# ------------------------------------------------------------------ the daemon's heartbeat (read by the web UI and health)

def write_heartbeat(conn, info: dict) -> None:
    meta_set(conn, "daemon", json.dumps(info))


def read_heartbeat(conn):
    """The daemon's last heartbeat as a dict (with 'age' in seconds), or None if it never wrote one or it is unreadable."""
    raw = meta_get(conn, "daemon")
    if not raw:
        return None
    try:
        d = json.loads(raw)
        d["age"] = time.time() - float(d["ts"])
        return d
    except (ValueError, KeyError, TypeError):
        return None


# ------------------------------------------------------------------ writing

def room(conn, max_items: int = MAX_QUEUE_ITEMS, max_bytes: int = MAX_QUEUE_BYTES, incoming: int = 0) -> bool:
    """Is there space for another message? Backpressure: when the queue is full the relay answers 452 and the client
    retries later, instead of the appliance filling its disk."""
    r = conn.execute("SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS b FROM items "
                     "WHERE state IN ('queued', 'sending')").fetchone()
    return r["n"] < max_items and r["b"] + incoming <= max_bytes


def enqueue(conn, prepared, envelope_from: str, peer: str, retry_hours: float, at: float = None) -> list:
    """Commit every copy of a prepared message in ONE transaction. Returns the new item ids. Raises SpoolError."""
    at = now() if at is None else at
    ids = []
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            for c in prepared.copies:
                cur = conn.execute(
                    "INSERT INTO items (msg_id, created, state, mailbox, envelope_from, peer, rcpts, subject, size, mime, "
                    "next_try, deadline) VALUES (?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (prepared.message_id, at, prepared.mailbox, (envelope_from or "")[:320], (peer or "")[:80],
                     json.dumps(c.to), prepared.subject, len(c.mime), c.mime, at, at + retry_hours * 3600))
                ids.append(cur.lastrowid)
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    except sqlite3.Error as exc:
        raise SpoolError(f"Could not save the message: {exc}") from exc
    return ids


# ------------------------------------------------------------------ the delivery loop's side

def _item(r) -> dict:
    d = dict(r)
    try:
        d["rcpts"] = json.loads(d.get("rcpts") or "[]")
    except ValueError:
        d["rcpts"] = []
    return d


def recover(conn, at: float = None, stale: float = STALE_SENDING_SECONDS) -> int:
    """Items left 'sending' by a delivery loop that died are queued again. (Rarely, that means one message is sent
    twice: if Microsoft accepted it but the relay died before recording that. At-least-once is the right side to err on.)"""
    at = now() if at is None else at
    return conn.execute("UPDATE items SET state='queued', next_try=? WHERE state='sending' AND claimed_at < ?",
                        (at, at - stale)).rowcount


def recover_all(conn, at: float = None) -> int:
    """At daemon start nothing can legitimately be 'sending': a previous run was cut off."""
    at = now() if at is None else at
    return conn.execute("UPDATE items SET state='queued', next_try=? WHERE state='sending'", (at,)).rowcount


def claim_due(conn, at: float, limit: int = 5) -> list:
    """Atomically take up to `limit` queued items whose time has come, oldest first, marking them 'sending'."""
    out = []
    conn.execute("BEGIN IMMEDIATE")
    try:
        rows = conn.execute("SELECT * FROM items WHERE state='queued' AND next_try <= ? ORDER BY next_try, id LIMIT ?",
                            (at, int(limit))).fetchall()
        for r in rows:
            conn.execute("UPDATE items SET state='sending', claimed_at=?, attempts=attempts+1 WHERE id=?", (at, r["id"]))
            d = _item(r)
            d["attempts"] += 1
            out.append(d)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return out


def mark_sent(conn, item_id: int, at: float) -> None:
    conn.execute("UPDATE items SET state='sent', mime=NULL, finished_at=?, last_error='', last_code=NULL, alerted=1 "
                 "WHERE id=?", (at, item_id))


def mark_retry(conn, item_id: int, next_try: float, error: str, code=None, count_attempt: bool = True) -> None:
    """Back to the queue for a later try. count_attempt=False (Microsoft rejecting OUR credentials, or throttling us)
    gives the attempt back: that is not this message's fault and must not use up its tries."""
    conn.execute("UPDATE items SET state='queued', next_try=?, last_error=?, last_code=?, claimed_at=NULL, "
                 "attempts = CASE WHEN ? THEN attempts ELSE MAX(attempts - 1, 0) END WHERE id=?",
                 (next_try, error[:500], code, int(count_attempt), item_id))


def mark_failed(conn, item_id: int, error: str, code, at: float) -> None:
    conn.execute("UPDATE items SET state='failed', finished_at=?, last_error=?, last_code=?, claimed_at=NULL, alerted=0 "
                 "WHERE id=?", (at, error[:500], code, item_id))


def unreported_failures(conn, limit: int = 50) -> list:
    return [_item(r) for r in conn.execute("SELECT * FROM items WHERE state='failed' AND alerted=0 ORDER BY id LIMIT ?",
                                           (limit,))]


def count_unreported(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM items WHERE state='failed' AND alerted=0").fetchone()[0]


def mark_alerted(conn, ids) -> None:
    conn.executemany("UPDATE items SET alerted=1 WHERE id=?", [(i,) for i in ids])


# ------------------------------------------------------------------ the operator's side

def get(conn, item_id: int):
    r = conn.execute("SELECT * FROM items WHERE id=?", (int(item_id),)).fetchone()
    return _item(r) if r else None


def list_items(conn, state: str = None, limit: int = 100, offset: int = 0) -> list:
    """Newest first. The message body is not loaded."""
    cols = ("id, msg_id, created, state, mailbox, envelope_from, peer, rcpts, subject, size, attempts, next_try, "
            "deadline, finished_at, last_error, last_code, alerted")
    sql = f"SELECT {cols} FROM items" + (" WHERE state = ?" if state else "") + " ORDER BY id DESC LIMIT ? OFFSET ?"
    args = ([state] if state else []) + [max(1, min(int(limit), 500)), max(0, int(offset))]
    return [_item(r) for r in conn.execute(sql, args)]


def retry_failed(conn, item_id: int = None, retry_hours: float = 48, at: float = None) -> int:
    """Queue failed items again (one, or all). Items whose body was already dropped cannot be retried."""
    at = now() if at is None else at
    sql = ("UPDATE items SET state='queued', next_try=?, deadline=?, attempts=0, alerted=1, finished_at=NULL, "
           "last_error='' WHERE state='failed' AND mime IS NOT NULL")
    args = [at, at + retry_hours * 3600]
    if item_id is not None:
        sql += " AND id=?"
        args.append(int(item_id))
    return conn.execute(sql, args).rowcount


def retry_now(conn, item_id: int, at: float = None) -> bool:
    """Skip the wait: try a queued item at the next opportunity."""
    at = now() if at is None else at
    return conn.execute("UPDATE items SET next_try=? WHERE id=? AND state='queued'", (at, int(item_id))).rowcount > 0


def make_due(conn, at: float = None) -> int:
    """Skip every wait: queued items are tried at the next opportunity. Used when the Microsoft 365 credentials change,
    so mail that was being held for a bad secret does not sit out the rest of its retry interval."""
    at = now() if at is None else at
    return conn.execute("UPDATE items SET next_try=? WHERE state='queued' AND next_try > ?", (at, at)).rowcount


def delete(conn, item_id: int) -> bool:
    """Remove an item that is not being sent right now."""
    return conn.execute("DELETE FROM items WHERE id=? AND state != 'sending'", (int(item_id),)).rowcount > 0


def prune(conn, keep_days: float, at: float = None) -> int:
    """Delete sent and failed items older than keep_days. Returns how many."""
    at = now() if at is None else at
    n = conn.execute("DELETE FROM items WHERE state IN ('sent', 'failed') AND finished_at < ?",
                     (at - keep_days * 86400,)).rowcount
    if n:
        try:
            conn.execute("PRAGMA incremental_vacuum")
        except sqlite3.Error:
            pass
    return n


def stats(conn, at: float = None) -> dict:
    at = now() if at is None else at
    by = {s: 0 for s in STATES}
    for r in conn.execute("SELECT state, COUNT(*) AS n FROM items GROUP BY state"):
        by[r["state"]] = r["n"]
    oldest = conn.execute("SELECT MIN(created) FROM items WHERE state IN ('queued', 'sending')").fetchone()[0]
    day = at - 86400
    r = conn.execute("SELECT COALESCE(SUM(state='sent'), 0) AS ok, COALESCE(SUM(state='failed'), 0) AS bad "
                     "FROM items WHERE finished_at >= ?", (day,)).fetchone()
    queued_bytes = conn.execute("SELECT COALESCE(SUM(size), 0) FROM items WHERE state IN ('queued', 'sending')").fetchone()[0]
    return {**by, "oldest_age": (at - oldest) if oldest is not None else None, "sent_24h": r["ok"],
            "failed_24h": r["bad"], "queued_bytes": queued_bytes,
            "waiting": by["queued"] + by["sending"]}


def signature(conn) -> str:
    """Changes when something about the queue changes (not on every heartbeat); drives the page's auto-refresh."""
    r = conn.execute("SELECT COALESCE(MAX(id), 0), COUNT(*), COALESCE(MAX(finished_at), 0), "
                     "COALESCE(SUM(state='queued'), 0), COALESCE(SUM(state='sending'), 0) FROM items").fetchone()
    return ":".join(str(x) for x in tuple(r))
