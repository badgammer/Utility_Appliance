"""ping-monitor database: safety (never root, never through a link), devices, parents, bulk add, reporting queries."""
import os
import sqlite3
import time

import pytest

from uapp.core import plugin_manager as pm, system
from uapp.plugins.ping_monitor import db, validate
from uapp.plugins.ping_monitor.validate import ValidationError
from pmhelp import CFG, add, bad, ok, state
from uapp.plugins.ping_monitor import engine


# ------------------------------------------------------------------ safety

def test_database_is_private_and_created_lazily(pm_ctx):
    assert not os.path.exists(db.db_path(pm_ctx))
    db.connect(pm_ctx).close()
    assert oct(os.stat(db.db_path(pm_ctx)).st_mode & 0o777) == "0o600"


def test_root_never_opens_the_database(pm_ctx, monkeypatch):
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(db.MonitorError, match="never opened as root"):
        db.connect(pm_ctx)
    assert not os.path.exists(db.db_path(pm_ctx))                  # and nothing was created


def test_links_are_refused(pm_ctx, tmp_path):
    os.makedirs(os.path.dirname(db.db_path(pm_ctx)))
    real = tmp_path / "elsewhere.db"
    real.write_bytes(b"")
    os.symlink(real, db.db_path(pm_ctx))
    with pytest.raises(db.MonitorError, match="symbolic link"):
        db.connect(pm_ctx)


def test_enable_as_root_does_not_create_the_database(monkeypatch):
    """install()/upgrade() run as root: a root-owned monitor.db would break the web UI and every later sweep."""
    pm.enable("ping-monitor", progress=lambda m: None)
    ctx = pm.context("ping-monitor")
    assert os.path.isdir(ctx.var_dir) and not os.path.exists(db.db_path(ctx))
    pm.upgrade("ping-monitor", progress=lambda m: None)
    assert not os.path.exists(db.db_path(ctx))


def test_schema_is_idempotent_and_foreign_keys_are_on(pm_ctx):
    db.connect(pm_ctx).close()
    c = db.connect(pm_ctx)
    assert c.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert db.meta_get(c, "schema_version") == str(db.SCHEMA_VERSION)
    names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"devices", "device_state", "samples", "daily", "events", "meta"} <= names


def test_corrupt_database_is_a_clear_error(pm_ctx):
    os.makedirs(os.path.dirname(db.db_path(pm_ctx)))
    open(db.db_path(pm_ctx), "wb").write(b"this is not a sqlite database" * 50)
    with pytest.raises(db.MonitorError, match="Cannot open the monitor database"):
        db.connect(pm_ctx)


# ------------------------------------------------------------------ devices

def test_add_get_and_normalisation(pm_conn):
    did = add(pm_conn, "  Core   Switch ", " 10.0.0.1 ", notes=" the core ")
    d = db.get_device(pm_conn, did)
    assert (d["name"], d["host"], d["check_type"], d["port"], d["enabled"], d["notes"]) == \
        ("Core Switch", "10.0.0.1", "ping", None, True, "the core")
    assert pm_conn.execute("SELECT state FROM device_state WHERE device_id=?", (did,)).fetchone()[0] == "unknown"


def test_names_are_unique_ignoring_case(pm_conn):
    add(pm_conn, "Router")
    with pytest.raises(ValidationError, match="already exists"):
        add(pm_conn, "ROUTER", "10.0.0.2")
    assert db.count_devices(pm_conn) == 1


def test_invalid_input_is_refused_and_nothing_is_stored(pm_conn):
    for kw in ({"name": "", "host": "1.1.1.1"}, {"name": "x", "host": "http://x"}, {"name": "x", "host": "1.1.1.1", "check_type": "tcp"},
               {"name": "x", "host": "1.1.1.1", "down_after": 99}, {"name": "x", "host": "1.1.1.1", "parent": "nobody"}):
        with pytest.raises(ValidationError):
            db.add_device(pm_conn, **kw)
    assert db.count_devices(pm_conn) == 0


def test_device_limit(pm_conn, monkeypatch):
    monkeypatch.setattr(validate, "MAX_DEVICES", 2)
    add(pm_conn, "a")
    add(pm_conn, "b")
    with pytest.raises(ValidationError, match="limit of 2"):
        add(pm_conn, "c")


def test_update_changes_fields_and_resets_state_only_when_the_target_changes(pm_conn):
    did = add(pm_conn, "a", "10.0.0.1")
    engine.apply_results(pm_conn, {did: ok()}, CFG, 1000.0)
    db.update_device(pm_conn, did, name="a-renamed", host="10.0.0.1", notes="renamed only")
    assert state(pm_conn, "a-renamed")["state"] == "up"                                     # a rename keeps the history
    db.update_device(pm_conn, did, name="a-renamed", host="10.0.0.2")
    s = state(pm_conn, "a-renamed")
    assert (s["state"], s["since"], s["last_check"], s["fail_streak"]) == ("unknown", None, None, 0)
    db.update_device(pm_conn, did, name="a-renamed", host="10.0.0.2", check_type="tcp", port=22)
    assert db.get_device(pm_conn, did)["check_type"] == "tcp"


def test_pausing_forgets_a_down_state_and_pending_alert(pm_conn):
    did = add(pm_conn, "a")
    for i in range(3):
        engine.apply_results(pm_conn, {did: bad()}, CFG, 1000.0 + i)
    assert state(pm_conn, "a")["pending"] == "device_down"
    db.set_enabled(pm_conn, did, False)
    s = state(pm_conn, "a")
    assert (s["state"], s["pending"], s["alerted_down"]) == ("unknown", None, 0)
    db.update_device(pm_conn, did, name="a", host="10.0.0.1", enabled=True)
    assert db.get_device(pm_conn, did)["enabled"] is True


def test_update_name_collision_and_missing_device(pm_conn):
    a, b = add(pm_conn, "a"), add(pm_conn, "b", "10.0.0.2")
    with pytest.raises(ValidationError, match="already exists"):
        db.update_device(pm_conn, b, name="A", host="10.0.0.2")
    db.update_device(pm_conn, b, name="B", host="10.0.0.2")                                   # its own name, other case: fine
    with pytest.raises(ValidationError, match="no longer exists"):
        db.update_device(pm_conn, 999, name="x", host="1.1.1.1")
    with pytest.raises(ValidationError, match="no longer exists"):
        db.set_enabled(pm_conn, 999, True)


def test_delete_cascades_to_everything_about_the_device(pm_conn):
    did = add(pm_conn, "a")
    for i in range(3):
        engine.apply_results(pm_conn, {did: bad()}, CFG, 1000.0 + i)
    assert pm_conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 3
    assert db.delete_device(pm_conn, did) is True and db.delete_device(pm_conn, did) is False
    for table in ("device_state", "samples", "daily", "events"):
        assert pm_conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0, table


# ------------------------------------------------------------------ parents

def test_parent_by_name_or_id_and_deleting_it_orphans_children_safely(pm_conn):
    p = add(pm_conn, "fw")
    c1 = add(pm_conn, "web", "10.0.0.2", parent="fw")
    c2 = add(pm_conn, "db", "10.0.0.3", parent=p)
    assert db.get_device(pm_conn, c1)["parent_id"] == p == db.get_device(pm_conn, c2)["parent_id"]
    db.delete_device(pm_conn, p)
    assert db.get_device(pm_conn, c1)["parent_id"] is None


def test_parent_loops_are_refused(pm_conn):
    a = add(pm_conn, "a")
    b = add(pm_conn, "b", "10.0.0.2", parent="a")
    c = add(pm_conn, "c", "10.0.0.3", parent="b")
    for victim, parent in ((a, "a"), (a, "b"), (a, "c"), (b, "c")):
        with pytest.raises(ValidationError, match="loop of dependencies"):
            db.update_device(pm_conn, victim, name=db.get_device(pm_conn, victim)["name"], host="10.0.0.9", parent=parent)
    db.update_device(pm_conn, c, name="c", host="10.0.0.3", parent="a")                        # a legal re-parent works
    assert db.get_device(pm_conn, c)["parent_id"] == a


def test_unknown_parent_is_refused(pm_conn):
    with pytest.raises(ValidationError, match="does not exist"):
        add(pm_conn, "x", parent="ghost")


# ------------------------------------------------------------------ bulk add

def bulk(conn, text):
    rows, errs = validate.parse_bulk(text)
    assert errs == []
    return db.add_many(conn, rows)


def test_bulk_add_with_parents_in_any_order(pm_conn):
    ids = bulk(pm_conn, "web, 10.0.0.9, tcp:443, fw\nfw, 10.0.0.1\ndb, 10.0.0.2, ping, web")
    assert len(ids) == 3
    web, fw, dbs = (db.find_by_name(pm_conn, n) for n in ("web", "fw", "db"))
    assert web["parent_id"] == fw["id"] and dbs["parent_id"] == web["id"] and web["check_type"] == "tcp"


def test_bulk_add_can_use_an_existing_device_as_parent(pm_conn):
    add(pm_conn, "core")
    bulk(pm_conn, "edge, 10.0.0.5, ping, core")
    assert db.find_by_name(pm_conn, "edge")["parent_id"] == db.find_by_name(pm_conn, "core")["id"]


def test_bulk_add_is_all_or_nothing(pm_conn):
    add(pm_conn, "exists")
    rows, _ = validate.parse_bulk("new1, 10.0.0.1\nexists, 10.0.0.2")
    with pytest.raises(ValidationError, match="already exists"):
        db.add_many(pm_conn, rows)
    rows, _ = validate.parse_bulk("new1, 10.0.0.1\nnew2, 10.0.0.2, ping, nobody")
    with pytest.raises(ValidationError, match="parent 'nobody' does not exist"):
        db.add_many(pm_conn, rows)
    rows, _ = validate.parse_bulk("x, 10.0.0.1, ping, y\ny, 10.0.0.2, ping, x")
    with pytest.raises(ValidationError, match="loop of dependencies"):
        db.add_many(pm_conn, rows)
    rows, _ = validate.parse_bulk("self, 10.0.0.1, ping, self")
    with pytest.raises(ValidationError, match="loop of dependencies"):
        db.add_many(pm_conn, rows)
    assert db.count_devices(pm_conn) == 1 and not pm_conn.in_transaction                      # only "exists"; nothing leaked


def test_bulk_add_respects_the_device_limit(pm_conn, monkeypatch):
    monkeypatch.setattr(validate, "MAX_DEVICES", 3)
    add(pm_conn, "a")
    rows, _ = validate.parse_bulk("b, 10.0.0.1\nc, 10.0.0.2\nd, 10.0.0.3")
    with pytest.raises(ValidationError, match="over the limit"):
        db.add_many(pm_conn, rows)
    assert db.count_devices(pm_conn) == 1


# ------------------------------------------------------------------ reporting queries

def test_counts_and_down_names(pm_conn):
    a, b, c, d = (add(pm_conn, n, f"10.0.0.{i}") for i, n in enumerate("abcd", 1))
    add(pm_conn, "paused", "10.0.0.9", enabled=False)
    for i in range(3):
        engine.apply_results(pm_conn, {a: ok(), b: bad(), c: bad(), d: ok()}, CFG, 1000.0 + i * 60)
    pm_conn.execute("UPDATE device_state SET state='unreachable' WHERE device_id=?", (c,))
    n = db.counts(pm_conn)
    assert n == {"total": 5, "enabled": 4, "up": 2, "down": 1, "unreachable": 1, "unknown": 0, "paused": 1}
    assert db.down_names(pm_conn) == ["b"] and db.down_names(pm_conn, 0) == []


def test_uptime_windows(pm_conn):
    did = add(pm_conn, "a")
    now = 100 * 86400.0 + 7200                     # 02:00 UTC: the last hour of samples is still "today"
    for i in range(10):
        engine.apply_results(pm_conn, {did: ok() if i < 9 else bad()}, CFG, now - 3600 + i)
    engine.apply_results(pm_conn, {did: bad()}, CFG, now - 2 * 86400)                            # outside 24h, inside 30d
    assert db.uptime_24h(pm_conn, did, now) == 90.0
    assert db.uptime_days(pm_conn, did, 30, now) == round(100 * 9 / 11, 3)
    assert db.uptime_days(pm_conn, did, 1, now) == 90.0
    other = add(pm_conn, "b", "10.0.0.2")
    assert db.uptime_24h(pm_conn, other, now) is None and db.uptime_days(pm_conn, other, 30, now) is None


def test_strip_and_overview_stats_agree(pm_conn):
    did = add(pm_conn, "a")
    now = 50 * 86400.0
    for i in range(4):                                       # 4 good then 1 bad inside the same 15-minute bucket
        engine.apply_results(pm_conn, {did: ok()}, CFG, now - 600 + i)
    engine.apply_results(pm_conn, {did: bad()}, CFG, now - 590)
    engine.apply_results(pm_conn, {did: ok()}, CFG, now - 7200)
    s = db.strip(pm_conn, did, now)
    assert len(s) == 96 and sum(1 for b in s if b["ratio"] is not None) == 2
    assert s[-1]["ratio"] == pytest.approx(0.8) and s[-8]["ratio"] == 1.0 and s[0]["ratio"] is None
    o = db.overview_stats(pm_conn, now)[did]
    assert len(o["strip"]) == 48 and o["uptime24"] == pytest.approx(83.33, abs=0.01)
    assert o["strip"][-1]["ratio"] == pytest.approx(0.8) and sum(1 for b in o["strip"] if b["ratio"] is not None) == 2


def test_overview_stats_is_one_query_not_one_per_device(pm_conn):
    for i in range(40):
        add(pm_conn, f"d{i}", f"10.0.1.{i + 1}")
    statements = []
    pm_conn.set_trace_callback(statements.append)
    db.overview_stats(pm_conn, time.time())
    assert len([s for s in statements if s.lstrip().upper().startswith("SELECT")]) <= 2


def test_signature_changes_on_state_or_edits_but_not_on_routine_checks(pm_conn):
    did = add(pm_conn, "a")
    s0 = db.signature(pm_conn)
    engine.apply_results(pm_conn, {did: ok()}, CFG, 1000.0)                  # unknown -> up
    s1 = db.signature(pm_conn)
    assert s1 != s0
    for i in range(5):
        engine.apply_results(pm_conn, {did: ok(rtt=i + 1.0)}, CFG, 1100.0 + i * 60)   # routine: same state, new times and rtt
    assert db.signature(pm_conn) == s1
    db.update_device(pm_conn, did, name="a", host="10.0.0.1", notes="edit")        # notes are not shown on the list
    db.update_device(pm_conn, did, name="renamed", host="10.0.0.1")
    assert db.signature(pm_conn) != s1


def test_recent_events_newest_first_and_per_device(pm_conn):
    a, b = add(pm_conn, "a"), add(pm_conn, "b", "10.0.0.2")
    engine.apply_results(pm_conn, {a: ok(), b: ok()}, CFG, 1000.0)
    for i in range(3):
        engine.apply_results(pm_conn, {a: bad()}, CFG, 2000.0 + i * 60)
    ev = db.recent_events(pm_conn)
    assert [(e["device_name"], e["new"]) for e in ev] == [("a", "down"), ("b", "up"), ("a", "up")]
    assert [e["new"] for e in db.recent_events(pm_conn, a)] == ["down", "up"]
    assert len(db.recent_events(pm_conn, limit=1)) == 1
