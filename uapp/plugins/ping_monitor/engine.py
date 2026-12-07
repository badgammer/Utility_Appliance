"""
The decision logic: what a batch of check results means for each device, and which emails are owed.

STATES
  unknown      never checked yet, or only a few failures so far (fewer than "failed checks before DOWN")
  up           answering
  down         failed `down_after` checks in a row. This is the state that raises an alert.
  unreachable  failing, but its PARENT device is down, so the failure is explained and nothing is sent about it.

A device goes DOWN only after several failed sweeps in a row (one lost packet must not page anybody) and is declared
recovered only after `up_after` good sweeps in a row. A device whose parent is DOWN becomes "unreachable" instead of
"down": with a firewall parent and twenty hosts behind it, one outage is one email, not twenty-one.

ALERTS ARE OWED, NOT FIRED. A transition does not send mail directly; it sets `pending` on the device's state row,
and deliver_alerts() sends it. If the mail system is down the alert is retried every few minutes until it gets out
(or is 24 hours old), instead of being lost because it happened to occur while mail was broken. A recovery email is
only owed if the DOWN email was actually delivered.
"""
import time

from uapp.plugins.ping_monitor import db

RETRY_SECONDS = 300
EXPIRE_SECONDS = 86400
MAINTENANCE_EVERY = 6 * 3600
EVENT_KEEP_DAYS = 400
EVENT_DOWN, EVENT_UP = "device_down", "device_up"


def fmt_time(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) if ts is not None else "-"


def fmt_duration(seconds: float) -> str:
    s = int(max(0, seconds))
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m, sec = divmod(rem, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {sec}s" if m < 5 else f"{m}m"
    return f"{sec}s"


def check_text(d: dict) -> str:
    return f"TCP port {d['port']}" if d["check_type"] == "tcp" else "ping (ICMP echo)"


# ------------------------------------------------------------------ the state machine (pure)

def step(prev: dict, ok: bool, rtt_ms, error: str, at: float, down_after: int, up_after: int,
         parent_down: bool) -> tuple:
    """
    One check result applied to one device's state. `prev` is the device_state row (a dict). Returns
    (new_state_row, transition) where transition is None or 'old->new'. Pure: no database, no clock.
    """
    new = dict(prev)
    new["last_check"] = at
    old_state = prev["state"]
    if ok:
        new.update(fail_streak=0, ok_streak=prev["ok_streak"] + 1, last_ok=at, last_rtt_ms=rtt_ms, last_error="")
        if old_state == "unknown":
            new.update(state="up", since=at)
        elif old_state in ("down", "unreachable") and new["ok_streak"] >= up_after:
            new.update(state="up", since=at)
            if old_state == "down":
                if prev["alerted_down"]:
                    # They were told it was down, so they are owed the recovery.
                    new.update(pending=EVENT_UP, pending_since=at, next_try=None, alerted_down=0,
                               pending_note=f"It was down for {fmt_duration(at - (prev['since'] or at))} "
                                            f"(since {fmt_time(prev['since'])} UTC).")
                else:
                    # The DOWN email never went out: do not announce a recovery from something nobody was told about.
                    new.update(pending=None, pending_since=None, next_try=None, alerted_down=0, pending_note="")
    else:
        new.update(ok_streak=0, fail_streak=prev["fail_streak"] + 1, last_error=error, last_rtt_ms=None)
        if old_state in ("unknown", "up"):
            if new["fail_streak"] >= down_after:
                new.update(state="unreachable" if parent_down else "down", since=at)
        elif old_state == "unreachable" and not parent_down:
            new.update(state="down", since=at)               # the parent is fine now, so this one really is down
        if new["state"] == "down" and old_state != "down":
            new.update(pending=EVENT_DOWN, pending_since=at, next_try=None, alerted_down=0, pending_note="")
    transition = f"{old_state}->{new['state']}" if new["state"] != old_state else None
    return new, transition


# ------------------------------------------------------------------ applying a sweep

def _parents_first(devs: dict) -> list:
    """Device ids ordered so a parent always precedes its children (loops, which cannot be saved, are tolerated)."""
    done, order = set(), []

    def visit(i, trail):
        if i in done or i in trail:
            return
        p = devs[i]["parent_id"]
        if p in devs:
            visit(p, trail | {i})
        done.add(i)
        order.append(i)
    for i in devs:
        visit(i, frozenset())
    return order


def _parent_is_down(devs: dict, d: dict) -> bool:
    p = devs.get(d["parent_id"])
    return bool(p and p["enabled"] and p["state"] in ("down", "unreachable"))


def apply_results(conn, results: dict, cfg: dict, at: float) -> list:
    """
    Apply {device_id: Result} (only ok/fail results; monitor errors are the caller's business) in ONE transaction:
    update each device's state, store the sample and the daily total, record state changes. Devices deleted or paused
    since the sweep began are skipped. Returns [(device_id, name, old_state, new_state)].
    """
    transitions = []
    day = time.strftime("%Y-%m-%d", time.gmtime(at))
    conn.execute("BEGIN IMMEDIATE")
    try:
        devs = {d["id"]: d for d in db.list_devices(conn)}
        for did in _parents_first(devs):
            res = results.get(did)
            d = devs[did]
            if res is None or not d["enabled"]:
                continue
            down_after = d["down_after"] or cfg["down_after"]
            new, transition = step(d, res.ok, res.rtt_ms, res.error, at, down_after, cfg["up_after"],
                                   _parent_is_down(devs, d))
            conn.execute(
                "UPDATE device_state SET state=?, since=?, last_check=?, last_ok=?, last_rtt_ms=?, fail_streak=?, "
                "ok_streak=?, last_error=?, alerted_down=?, pending=?, pending_since=?, pending_note=?, next_try=? "
                "WHERE device_id=?",
                (new["state"], new["since"], new["last_check"], new["last_ok"], new["last_rtt_ms"],
                 new["fail_streak"], new["ok_streak"], new["last_error"], new["alerted_down"], new["pending"],
                 new["pending_since"], new["pending_note"], new["next_try"], did))
            conn.execute("INSERT INTO samples (device_id, ts, ok, rtt_ms) VALUES (?, ?, ?, ?)",
                         (did, at, int(res.ok), res.rtt_ms))
            conn.execute("INSERT INTO daily (device_id, day, total, ok, rtt_sum) VALUES (?, ?, 1, ?, ?) "
                         "ON CONFLICT(device_id, day) DO UPDATE SET total = total + 1, ok = ok + excluded.ok, "
                         "rtt_sum = rtt_sum + excluded.rtt_sum", (did, day, int(res.ok), res.rtt_ms or 0.0))
            if transition:
                old_s, new_s = transition.split("->")
                detail = (new["last_error"] if new_s in ("down", "unreachable")
                          else "answering again" if new_s == "up" else "")
                if new_s == "unreachable":
                    detail = f"parent '{d['parent_name']}' is down" + (f" ({detail})" if detail else "")
                conn.execute("INSERT INTO events (device_id, ts, old, new, detail) VALUES (?, ?, ?, ?, ?)",
                             (did, at, old_s, new_s, detail[:300]))
                transitions.append((did, d["name"], old_s, new_s))
            devs[did].update(new)                  # children processed later see this parent's NEW state
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return transitions


# ------------------------------------------------------------------ owed emails

def _alert_text(d: dict) -> tuple:
    """(event, detail) for the device's pending alert."""
    head = f"Host: {d['host']}\nCheck: {check_text(d)}"
    if d["pending"] == EVENT_DOWN:
        extra = f"\nParent: {d['parent_name']}" if d.get("parent_name") else ""
        return EVENT_DOWN, (f"{head}\nLast error: {d['last_error'] or '-'}\nDown since: {fmt_time(d['since'])} UTC"
                            f"{extra}\nFailed checks in a row: {d['fail_streak']}")
    return EVENT_UP, f"{head}\n{d['pending_note']}".strip()


def deliver_alerts(conn, notify, at: float, *, budget_s: float = 30.0, clock=time.monotonic,
                   retry_s: int = RETRY_SECONDS, expire_s: int = EXPIRE_SECONDS) -> list:
    """
    Send the emails that are owed. `notify(event, key, detail) -> bool` is ctx.notify (True means it was sent; False
    covers disabled, rate-limited and failed). A sent alert is cleared; an unsent one is retried after retry_s. An
    alert older than expire_s is dropped (it is no longer news). Stops when budget_s of wall time is used, so slow
    mail cannot make a sweep overrun; the rest wait for the next one. Returns [(name, event, 'sent'|'retry'|'expired')].
    """
    out = []
    started = clock()
    rows = [d for d in db.list_devices(conn) if d["enabled"] and d["pending"] and (d["next_try"] or 0) <= at]
    rows.sort(key=lambda d: (d["pending"] != EVENT_DOWN, d["name"].lower()))      # outages before recoveries
    for d in rows:
        if at - (d["pending_since"] or at) > expire_s:
            conn.execute("UPDATE device_state SET pending=NULL, pending_since=NULL, pending_note='', next_try=NULL "
                         "WHERE device_id=?", (d["id"],))
            out.append((d["name"], d["pending"], "expired"))
            continue
        if clock() - started > budget_s:
            break
        event, detail = _alert_text(d)
        try:
            sent = bool(notify(event, d["name"], detail))
        except Exception:  # noqa: BLE001 - mail must never break a sweep
            sent = False
        if sent:
            conn.execute("UPDATE device_state SET pending=NULL, pending_since=NULL, pending_note='', next_try=NULL, "
                         "alerted_down = CASE WHEN ? = 'device_down' THEN 1 ELSE alerted_down END WHERE device_id=?",
                         (event, d["id"]))
            out.append((d["name"], event, "sent"))
        else:
            conn.execute("UPDATE device_state SET next_try=? WHERE device_id=?", (at + retry_s, d["id"]))
            out.append((d["name"], event, "retry"))
    return out


# ------------------------------------------------------------------ housekeeping

def maintenance(conn, cfg: dict, at: float, force: bool = False) -> bool:
    """Delete old samples, daily totals and events. Runs at most every few hours. Returns True if it ran."""
    last = float(db.meta_get(conn, "maintenance_at", 0) or 0)
    if not force and at - last < MAINTENANCE_EVERY:
        return False
    conn.execute("DELETE FROM samples WHERE ts < ?", (at - cfg["samples_hours"] * 3600,))
    conn.execute("DELETE FROM events WHERE ts < ?", (at - EVENT_KEEP_DAYS * 86400,))
    conn.execute("DELETE FROM daily WHERE day < ?", (time.strftime("%Y-%m-%d", time.gmtime(at - EVENT_KEEP_DAYS * 86400)),))
    db.meta_set(conn, "maintenance_at", at)
    return True
