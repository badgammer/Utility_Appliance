"""ping-monitor decision logic: the state machine (pure), applying a sweep, owed alerts, housekeeping."""
import time

import pytest

from uapp.plugins.ping_monitor import db, engine
from pmhelp import CFG, add, bad, err, fresh, ok, state

STEP = dict(down_after=3, up_after=2, parent_down=False)


def step(prev, good, at=1000.0, error="timed out", rtt=1.5, **over):
    kw = {**STEP, **over}
    return engine.step(prev, good, rtt if good else None, "" if good else error, at, **kw)


def run(prev, results, at0=1000.0, **over):
    """Feed a list of True/False results one minute apart; returns (final row, [transitions])."""
    row, ts = prev, []
    for i, good in enumerate(results):
        row, t = step(row, good, at0 + 60 * i, **over)
        if t:
            ts.append(t)
    return row, ts


# ------------------------------------------------------------------ the state machine

def test_first_good_check_means_up_with_no_alert():
    row, t = step(fresh(), True)
    assert (row["state"], t, row["pending"], row["since"]) == ("up", "unknown->up", None, 1000.0)
    assert row["last_rtt_ms"] == 1.5 and row["last_error"] == "" and row["last_ok"] == 1000.0


def test_a_few_failures_are_not_down_yet():
    row, ts = run(fresh(), [False, False])
    assert (row["state"], row["fail_streak"], ts, row["pending"]) == ("unknown", 2, [], None)
    row, ts = run(fresh(state="up", since=1.0), [False, False])
    assert (row["state"], row["fail_streak"], ts) == ("up", 2, [])


def test_down_only_after_the_threshold_and_it_owes_a_down_alert():
    row, ts = run(fresh(state="up", since=1.0), [False, False, False])
    assert row["state"] == "down" and ts == ["up->down"]
    assert (row["pending"], row["alerted_down"], row["since"]) == ("device_down", 0, 1120.0)
    assert row["last_error"] == "timed out" and row["last_rtt_ms"] is None


@pytest.mark.parametrize("n", [1, 2, 5])
def test_threshold_is_configurable(n):
    row, ts = run(fresh(state="up", since=1.0), [False] * n, down_after=n)
    assert row["state"] == "down" and len(ts) == 1
    row, ts = run(fresh(state="up", since=1.0), [False] * (n - 1), down_after=n) if n > 1 else (None, [])
    if row:
        assert row["state"] == "up"


def test_one_good_check_resets_the_failure_count():
    row, ts = run(fresh(state="up", since=1.0), [False, False, True, False, False])
    assert (row["state"], row["fail_streak"], ts) == ("up", 2, [])                # flapping packets never page anybody


def test_down_device_does_not_realert_while_it_stays_down():
    row, _ = run(fresh(state="up", since=1.0), [False] * 3)
    row["pending"], row["alerted_down"] = None, 1                                # the DOWN mail went out
    row, ts = run(row, [False] * 10, at0=5000.0)
    assert (row["state"], row["pending"], ts) == ("down", None, [])


def test_undelivered_down_alert_is_kept_while_still_down():
    row, _ = run(fresh(state="up", since=1.0), [False] * 3)
    row, _ = run(row, [False] * 3, at0=5000.0)
    assert row["pending"] == "device_down" and row["pending_since"] == 1120.0     # still owed, still dated from the start


def test_recovery_needs_up_after_good_checks_in_a_row():
    down = fresh(state="down", since=1000.0, alerted_down=1, fail_streak=5)
    row, ts = run(down, [True], at0=2000.0)
    assert (row["state"], row["ok_streak"], ts, row["pending"]) == ("down", 1, [], None)
    row, ts = run(row, [False, True], at0=2060.0)                                # a failure in between restarts the count
    assert row["state"] == "down" and row["ok_streak"] == 1
    row, ts = run(row, [True], at0=2180.0)
    assert (row["state"], ts) == ("up", ["down->up"])


def test_recovery_owes_an_up_alert_only_if_the_down_alert_was_delivered():
    delivered = fresh(state="down", since=1000.0, alerted_down=1)
    row, _ = run(delivered, [True, True], at0=1000.0 + 754)
    assert row["state"] == "up" and row["pending"] == "device_up" and row["alerted_down"] == 0
    assert "It was down for 13m" in row["pending_note"] and "1970-01-01 00:16:40 UTC" in row["pending_note"]
    undelivered = fresh(state="down", since=1000.0, alerted_down=0, pending="device_down", pending_since=1000.0)
    row, _ = run(undelivered, [True, True], at0=1100.0)
    assert (row["state"], row["pending"], row["pending_note"]) == ("up", None, "")   # nobody was told it was down: say nothing


def test_up_after_one_recovers_immediately():
    row, ts = run(fresh(state="down", since=1.0, alerted_down=1), [True], up_after=1)
    assert row["state"] == "up" and ts == ["down->up"]


def test_failures_behind_a_down_parent_are_unreachable_not_down():
    row, ts = run(fresh(state="up", since=1.0), [False] * 3, parent_down=True)
    assert (row["state"], ts, row["pending"]) == ("unreachable", ["up->unreachable"], None)
    row, ts = run(row, [False] * 5, at0=9000.0, parent_down=True)
    assert row["state"] == "unreachable" and ts == []                            # stays quiet for as long as the parent is down


def test_unreachable_becomes_down_when_the_parent_recovers_but_the_device_still_fails():
    unreachable = fresh(state="unreachable", since=1000.0, fail_streak=4)
    row, ts = step(unreachable, False, 5000.0, parent_down=False)
    assert (row["state"], ts, row["pending"], row["since"]) == ("down", "unreachable->down", "device_down", 5000.0)


def test_unreachable_that_answers_again_is_up_with_no_alert():
    row, ts = run(fresh(state="unreachable", since=1.0), [True, True])
    assert (row["state"], ts, row["pending"]) == ("up", ["unreachable->up"], None)


def test_a_device_already_down_stays_down_when_its_parent_goes_down_too():
    row, ts = run(fresh(state="down", since=1.0, alerted_down=1), [False] * 3, parent_down=True)
    assert (row["state"], ts) == ("down", [])


def test_error_text_and_rtt_track_the_latest_check():
    row, _ = step(fresh(state="up", since=1.0), False, error="connection refused on port 22")
    assert row["last_error"] == "connection refused on port 22" and row["last_rtt_ms"] is None
    row, _ = step(row, True, rtt=2.25)
    assert row["last_error"] == "" and row["last_rtt_ms"] == 2.25


def test_step_does_not_modify_its_input():
    prev = fresh(state="up", since=1.0)
    snapshot = dict(prev)
    step(prev, False)
    assert prev == snapshot


# ------------------------------------------------------------------ formatting

@pytest.mark.parametrize("secs,text", [(0, "0s"), (45, "45s"), (61, "1m 1s"), (299, "4m 59s"), (300, "5m"), (3599, "59m"),
                                        (3600, "1h 0m"), (7384, "2h 3m"), (86400, "1d 0h"), (200000, "2d 7h"), (-5, "0s")])
def test_fmt_duration(secs, text):
    assert engine.fmt_duration(secs) == text


def test_fmt_time_and_check_text():
    assert engine.fmt_time(0) == "1970-01-01 00:00:00" and engine.fmt_time(None) == "-"
    assert engine.check_text({"check_type": "tcp", "port": 443}) == "TCP port 443"
    assert engine.check_text({"check_type": "ping", "port": None}) == "ping (ICMP echo)"


# ------------------------------------------------------------------ applying a sweep

def apply(conn, results, at=1000.0, cfg=None):
    by_name = {n: db.find_by_name(conn, n)["id"] for n in results}
    return engine.apply_results(conn, {by_name[n]: r for n, r in results.items()}, cfg or CFG, at)


def test_apply_updates_state_sample_daily_and_events(pm_conn):
    add(pm_conn, "a")
    ts = apply(pm_conn, {"a": ok(2.0)}, at=86400 * 3 + 10)
    assert ts == [(1, "a", "unknown", "up")]
    s = state(pm_conn, "a")
    assert (s["state"], s["last_rtt_ms"], s["since"]) == ("up", 2.0, 86400 * 3 + 10)
    assert pm_conn.execute("SELECT COUNT(*), SUM(ok) FROM samples").fetchone()[:] == (1, 1)
    d = pm_conn.execute("SELECT * FROM daily").fetchone()
    assert (d["day"], d["total"], d["ok"], d["rtt_sum"]) == ("1970-01-04", 1, 1, 2.0)
    e = pm_conn.execute("SELECT old, new, detail FROM events").fetchone()
    assert tuple(e) == ("unknown", "up", "answering again")


def test_daily_totals_accumulate_through_the_day(pm_conn):
    add(pm_conn, "a")
    for i, r in enumerate([ok(1.0), bad(), ok(3.0), ok(2.0)]):
        apply(pm_conn, {"a": r}, at=100.0 + i)
    d = pm_conn.execute("SELECT total, ok, rtt_sum FROM daily").fetchone()
    assert tuple(d) == (4, 3, 6.0) and pm_conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 4
    assert db.uptime_24h(pm_conn, 1, at=200.0) == 75.0 and db.uptime_days(pm_conn, 1, 30, at=200.0) == 75.0


def test_events_only_on_state_changes(pm_conn):
    add(pm_conn, "a")
    for i in range(6):
        apply(pm_conn, {"a": bad()}, at=1000.0 + i * 60)
    rows = [tuple(r) for r in pm_conn.execute("SELECT old, new, detail FROM events")]
    assert rows == [("unknown", "down", "timed out")]


def test_per_device_threshold_overrides_the_setting(pm_conn):
    add(pm_conn, "quick", down_after=1)
    add(pm_conn, "slow")
    for i in range(2):
        apply(pm_conn, {"quick": bad(), "slow": bad()}, at=1000.0 + i * 60)
    assert state(pm_conn, "quick")["state"] == "down" and state(pm_conn, "slow")["state"] == "unknown"


def test_parent_is_judged_first_so_one_outage_is_one_down(pm_conn):
    # The children sort BEFORE their parent by name, so a name-ordered pass would judge them first and call them DOWN.
    add(pm_conn, "zzz-fw")
    add(pm_conn, "aaa-child", parent="zzz-fw")
    add(pm_conn, "mid", parent="zzz-fw")
    for i in range(3):
        ts = apply(pm_conn, {"aaa-child": bad(), "zzz-fw": bad(), "mid": bad()}, at=1000.0 + i * 60)
    states = {n: state(pm_conn, n)["state"] for n in ("aaa-child", "zzz-fw", "mid")}
    assert states == {"zzz-fw": "down", "aaa-child": "unreachable", "mid": "unreachable"}
    assert sorted((n, w) for _i, n, _o, w in ts) == [("aaa-child", "unreachable"), ("mid", "unreachable"), ("zzz-fw", "down")]
    assert [r[0] for r in pm_conn.execute("SELECT pending FROM device_state WHERE pending IS NOT NULL")] == ["device_down"]
    assert "parent 'zzz-fw' is down" in pm_conn.execute(
        "SELECT detail FROM events WHERE new='unreachable' LIMIT 1").fetchone()[0]


def test_grandchildren_chain_through_unreachable(pm_conn):
    add(pm_conn, "core")
    add(pm_conn, "dist", parent="core")
    add(pm_conn, "access", parent="dist")
    for i in range(3):
        apply(pm_conn, {n: bad() for n in ("core", "dist", "access")}, at=1000.0 + i * 60)
    assert [state(pm_conn, n)["state"] for n in ("core", "dist", "access")] == ["down", "unreachable", "unreachable"]


def test_child_recovers_normally_after_the_parent_does(pm_conn):
    add(pm_conn, "fw")
    add(pm_conn, "web", parent="fw")
    for i in range(3):
        apply(pm_conn, {"fw": bad(), "web": bad()}, at=1000.0 + i * 60)
    for i in range(2):
        apply(pm_conn, {"fw": ok(), "web": ok()}, at=2000.0 + i * 60)
    assert state(pm_conn, "fw")["state"] == "up" and state(pm_conn, "web")["state"] == "up"


def test_child_whose_parent_recovered_but_still_fails_goes_down(pm_conn):
    add(pm_conn, "fw")
    add(pm_conn, "web", parent="fw")
    for i in range(3):
        apply(pm_conn, {"fw": bad(), "web": bad()}, at=1000.0 + i * 60)
    for i in range(2):
        apply(pm_conn, {"fw": ok(), "web": bad()}, at=2000.0 + i * 60)
    assert state(pm_conn, "web")["state"] == "down" and state(pm_conn, "web")["pending"] == "device_down"


def test_paused_deleted_and_unknown_devices_are_skipped(pm_conn):
    a, b = add(pm_conn, "paused", enabled=False), add(pm_conn, "gone")
    add(pm_conn, "live")
    db.delete_device(pm_conn, b)
    ts = engine.apply_results(pm_conn, {a: ok(), b: ok(), 999: ok(), db.find_by_name(pm_conn, "live")["id"]: ok()}, CFG, 1000.0)
    assert [n for _i, n, _o, _w in ts] == ["live"]
    assert state(pm_conn, "paused")["state"] == "unknown" and pm_conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 1


def test_a_failure_part_way_through_rolls_everything_back(pm_conn, monkeypatch):
    add(pm_conn, "a")
    add(pm_conn, "b")
    calls = {"n": 0}
    real = engine.step

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("boom")
        return real(*a, **k)
    monkeypatch.setattr(engine, "step", flaky)
    with pytest.raises(RuntimeError):
        apply(pm_conn, {"a": ok(), "b": ok()})
    assert state(pm_conn, "a")["state"] == "unknown"                              # no half-applied sweep
    assert pm_conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0
    assert not pm_conn.in_transaction
    add(pm_conn, "c")                                                              # and the connection is still usable


# ------------------------------------------------------------------ owed alerts

class Mail:
    def __init__(self, deliver=True):
        self.deliver, self.sent = deliver, []

    def __call__(self, event, key, detail):
        self.sent.append((event, key, detail))
        if isinstance(self.deliver, Exception):
            raise self.deliver
        return self.deliver


def go_down(conn, name="fw", host="10.0.0.1", **kw):
    add(conn, name, host, **kw)
    for i in range(3):
        apply(conn, {name: bad("connection refused on port 22")}, at=1000.0 + i * 60)


def test_delivery_sends_down_clears_pending_and_marks_alerted(pm_conn):
    go_down(pm_conn, "fw", "10.0.0.1")
    mail = Mail()
    out = engine.deliver_alerts(pm_conn, mail, 1200.0)
    assert out == [("fw", "device_down", "sent")]
    event, key, detail = mail.sent[0]
    assert (event, key) == ("device_down", "fw")
    assert "Host: 10.0.0.1" in detail and "Check: ping (ICMP echo)" in detail
    assert "Last error: connection refused on port 22" in detail and "Down since: 1970-01-01 00:18:40 UTC" in detail
    assert "Failed checks in a row: 3" in detail
    s = state(pm_conn, "fw")
    assert (s["pending"], s["alerted_down"], s["next_try"]) == (None, 1, None)
    assert engine.deliver_alerts(pm_conn, mail, 1300.0) == [] and len(mail.sent) == 1     # not sent twice


def test_down_alert_names_the_parent_and_the_check(pm_conn):
    add(pm_conn, "core")
    go_down(pm_conn, "web", "10.0.0.9", check_type="tcp", port=443, parent="core")
    mail = Mail()
    engine.deliver_alerts(pm_conn, mail, 1200.0)
    assert "Check: TCP port 443" in mail.sent[0][2] and "Parent: core" in mail.sent[0][2]


def test_failed_delivery_is_retried_later_not_every_sweep(pm_conn):
    go_down(pm_conn)
    mail = Mail(deliver=False)
    assert engine.deliver_alerts(pm_conn, mail, 1200.0) == [("fw", "device_down", "retry")]
    s = state(pm_conn, "fw")
    assert (s["pending"], s["alerted_down"], s["next_try"]) == ("device_down", 0, 1200.0 + engine.RETRY_SECONDS)
    assert engine.deliver_alerts(pm_conn, mail, 1260.0) == [] and len(mail.sent) == 1     # backing off
    mail.deliver = True
    assert engine.deliver_alerts(pm_conn, mail, 1200.0 + engine.RETRY_SECONDS) == [("fw", "device_down", "sent")]


def test_a_notifier_that_raises_is_treated_as_not_delivered(pm_conn):
    go_down(pm_conn)
    assert engine.deliver_alerts(pm_conn, Mail(RuntimeError("smtp exploded")), 1200.0) == [("fw", "device_down", "retry")]
    assert state(pm_conn, "fw")["pending"] == "device_down"


def test_old_alerts_are_dropped_as_no_longer_news(pm_conn):
    go_down(pm_conn)
    mail = Mail()
    out = engine.deliver_alerts(pm_conn, mail, 1120.0 + engine.EXPIRE_SECONDS + 1)
    assert out == [("fw", "device_down", "expired")] and mail.sent == [] and state(pm_conn, "fw")["pending"] is None


def test_full_cycle_down_alert_then_recovery_alert(pm_conn):
    go_down(pm_conn)
    mail = Mail()
    engine.deliver_alerts(pm_conn, mail, 1200.0)
    for i in range(2):
        apply(pm_conn, {"fw": ok()}, at=2000.0 + i * 60)
    out = engine.deliver_alerts(pm_conn, mail, 2200.0)
    assert out == [("fw", "device_up", "sent")] and mail.sent[1][0] == "device_up"
    assert "It was down for" in mail.sent[1][2] and "Host: 10.0.0.1" in mail.sent[1][2]
    s = state(pm_conn, "fw")
    assert (s["state"], s["pending"], s["alerted_down"]) == ("up", None, 0)


def test_mail_broken_during_the_whole_outage_means_no_recovery_email_either(pm_conn):
    go_down(pm_conn)
    mail = Mail(deliver=False)
    engine.deliver_alerts(pm_conn, mail, 1200.0)                                   # the DOWN mail could not go out
    for i in range(2):
        apply(pm_conn, {"fw": ok()}, at=2000.0 + i * 60)
    mail.deliver = True
    assert engine.deliver_alerts(pm_conn, mail, 2200.0) == []                      # nothing owed: nobody was told it was down


def test_outages_are_sent_before_recoveries_and_in_name_order(pm_conn):
    go_down(pm_conn, "b-down")
    go_down(pm_conn, "a-down")
    add(pm_conn, "recovered")
    for i in range(3):
        apply(pm_conn, {"recovered": bad()}, at=1000.0 + i * 60)
    pm_conn.execute("UPDATE device_state SET alerted_down=1, pending=NULL WHERE device_id=?",
                    (db.find_by_name(pm_conn, "recovered")["id"],))
    for i in range(2):
        apply(pm_conn, {"recovered": ok()}, at=2000.0 + i * 60)
    mail = Mail()
    engine.deliver_alerts(pm_conn, mail, 2200.0)
    assert [(e, k) for e, k, _d in mail.sent] == [("device_down", "a-down"), ("device_down", "b-down"), ("device_up", "recovered")]


def test_alert_budget_leaves_the_rest_for_the_next_sweep(pm_conn):
    for n in ("a", "b", "c"):
        go_down(pm_conn, n)
    t = {"now": 0.0}

    def slow_mail(event, key, detail):
        t["now"] += 20.0                                    # each send "takes" 20s
        return True
    out = engine.deliver_alerts(pm_conn, slow_mail, 1200.0, budget_s=30.0, clock=lambda: t["now"])
    assert [o[2] for o in out] == ["sent", "sent"]          # the third would exceed the budget
    assert state(pm_conn, "c")["pending"] == "device_down"
    assert engine.deliver_alerts(pm_conn, lambda *a: True, 1260.0) == [("c", "device_down", "sent")]


def test_paused_devices_owe_nothing(pm_conn):
    go_down(pm_conn)
    db.set_enabled(pm_conn, db.find_by_name(pm_conn, "fw")["id"], False)
    assert engine.deliver_alerts(pm_conn, Mail(), 1200.0) == []


# ------------------------------------------------------------------ housekeeping

def test_maintenance_prunes_old_data_and_rate_limits_itself(pm_conn):
    add(pm_conn, "a")
    now = 400 * 86400 * 2.0
    apply(pm_conn, {"a": ok()}, at=now - 100 * 3600)        # older than 48h samples
    apply(pm_conn, {"a": ok()}, at=now - 3600)
    pm_conn.execute("INSERT INTO daily (device_id, day, total, ok) VALUES (1, '1971-01-01', 5, 5)")
    pm_conn.execute("INSERT INTO events (device_id, ts, old, new) VALUES (1, 1.0, 'up', 'down')")
    assert engine.maintenance(pm_conn, CFG, now) is True
    assert pm_conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 1
    assert pm_conn.execute("SELECT COUNT(*) FROM daily WHERE day='1971-01-01'").fetchone()[0] == 0
    assert pm_conn.execute("SELECT COUNT(*) FROM events WHERE ts=1.0").fetchone()[0] == 0
    assert engine.maintenance(pm_conn, CFG, now + 60) is False                       # not again for hours
    assert engine.maintenance(pm_conn, CFG, now + engine.MAINTENANCE_EVERY + 1) is True
    assert engine.maintenance(pm_conn, CFG, now + 61, force=True) is True


def test_retention_follows_the_samples_hours_setting(pm_conn):
    add(pm_conn, "a")
    now = 10 * 86400.0
    apply(pm_conn, {"a": ok()}, at=now - 10 * 3600)
    engine.maintenance(pm_conn, {**CFG, "samples_hours": 6}, now, force=True)
    assert pm_conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0
