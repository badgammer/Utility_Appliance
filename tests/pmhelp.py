"""Small builders shared by the ping-monitor tests."""
from uapp.plugins.ping_monitor import db
from uapp.plugins.ping_monitor.probes import Result

CFG = {"probe_timeout": 0.5, "probe_attempts": 1, "down_after": 3, "up_after": 2, "samples_hours": 48}


def add(conn, name, host="10.0.0.1", **kw):
    return db.add_device(conn, name=name, host=host, **kw)


def ok(rtt=1.5):
    return Result.good(rtt)


def bad(why="timed out"):
    return Result.failed(why)


def err(why="not permitted"):
    return Result.broken(why)


def state(conn, name):
    d = db.find_by_name(conn, name)
    return db.device_with_state(conn, d["id"])


def fresh(**over):
    """A device_state row for engine.step()."""
    row = {"state": "unknown", "since": None, "last_check": None, "last_ok": None, "last_rtt_ms": None,
           "fail_streak": 0, "ok_streak": 0, "last_error": "", "alerted_down": 0, "pending": None,
           "pending_since": None, "pending_note": "", "next_try": None}
    row.update(over)
    return row
