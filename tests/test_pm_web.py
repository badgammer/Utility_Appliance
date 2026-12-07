"""ping-monitor web UI: login and CSRF on every route, forms and their errors, escaping, and the failure pages."""
import os
import re
import time

import pytest

from uapp.core import jobs, plugin_manager as pm
from uapp.core.web import create_app
from uapp.plugins.ping_monitor import config, db, engine, probes
from uapp.plugins.ping_monitor.probes import Result
from pmhelp import CFG, add

PW = "correct-horse-battery"
BASE = "/p/ping-monitor"
XSS = '"><script>alert(1)</script>'


@pytest.fixture
def ui():
    pm.enable("ping-monitor", progress=lambda m: None)
    app = create_app()
    c = app.test_client()
    assert c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW}).status_code == 302
    assert c.post("/login", data={"username": "admin", "password": PW}).status_code == 302
    return c


@pytest.fixture
def conn(ui):
    c = db.connect(pm.context("ping-monitor"))
    yield c
    c.close()


def tok(c):
    c.get("/account")
    with c.session_transaction() as s:
        return s["csrf_token"]


def post(c, path, **data):
    return c.post(BASE + path, data={"csrf_token": tok(c), **data}, follow_redirects=True)


def page(c, path):
    r = c.get(BASE + path)
    assert r.status_code == 200, (path, r.status_code)
    return r.data.decode()


def go_down(conn, name, host="10.0.0.1", **kw):
    did = add(conn, name, host, **kw)
    for i in range(3):
        engine.apply_results(conn, {did: Result.failed("timed out")}, CFG, time.time() - 300 + i * 60)
    return did


# ------------------------------------------------------------------ access control

def test_every_route_needs_login_and_posts_need_csrf(ui, conn):
    did = add(conn, "a")
    anon = create_app().test_client()
    for path in ("/", "/status.json", "/devices/new", "/bulk", "/settings", f"/devices/{did}", f"/devices/{did}/edit"):
        r = anon.get(BASE + path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path
    for path in ("/sweep-now", "/devices/new", f"/devices/{did}/edit", f"/devices/{did}/delete", f"/devices/{did}/toggle",
                 "/bulk", "/settings"):
        assert anon.post(BASE + path, data={}).status_code == 302, path               # login first
        assert ui.post(BASE + path, data={"name": "x"}).status_code == 400, path      # and then CSRF
    assert db.count_devices(conn) == 1


def test_nav_entry_and_dashboard_widget(ui, conn):
    add(conn, "a")
    home = ui.get("/").data.decode()
    assert 'href="/p/ping-monitor/"' in home and "Monitored" in home and "Open monitor" in home


# ------------------------------------------------------------------ overview

def test_empty_overview_points_at_the_next_step(ui):
    p = page(ui, "/")
    assert "No devices yet" in p and f'href="{BASE}/devices/new"' in p and f'href="{BASE}/bulk"' in p
    assert "Last sweep: never" in p


def test_overview_orders_problems_first_and_shows_states(ui, conn):
    up = add(conn, "alpha-up", "10.0.0.1")
    engine.apply_results(conn, {up: Result.good(1.0)}, CFG, time.time() - 30)
    go_down(conn, "bravo-down", "10.0.0.2")
    add(conn, "charlie-new", "10.0.0.3")
    add(conn, "delta-paused", "10.0.0.4", enabled=False)
    p = page(ui, "/")
    order = [p.index(n) for n in ("bravo-down", "charlie-new", "alpha-up", "delta-paused")]
    assert order == sorted(order)                                                    # down, checking, up, paused
    assert "DOWN" in p and "timed out" in p and "paused" in p and "checking" in p
    assert re.search(r'stat-value"[^>]*>\s*1</div><div class="stat-label">down', p)


def test_overview_shows_missed_checks_and_uptime_and_strip(ui, conn):
    did = add(conn, "a", "10.0.0.1")
    for i, r in enumerate([Result.good(2.0), Result.good(2.0), Result.failed("x")]):
        engine.apply_results(conn, {did: r}, CFG, time.time() - 200 + i * 60)
    p = page(ui, "/")
    assert "up (1 missed)" in p and "66.67%" in p and 'class="pm-strip"' in p
    assert p.count("<rect") == 48


def test_overview_shows_parent_and_unreachable(ui, conn):
    go_down(conn, "fw", "10.0.0.1")
    child = add(conn, "web", "10.0.0.2", parent="fw")
    for i in range(3):
        engine.apply_results(conn, {db.find_by_name(conn, "fw")["id"]: Result.failed("x"), child: Result.failed("x")},
                             CFG, time.time() - 100 + i)
    p = page(ui, "/")
    assert "behind fw" in p and "unreachable" in p and "no email of its own" in p


def test_health_banner_for_a_monitor_problem(ui, conn, monkeypatch):
    add(conn, "a")
    monkeypatch.setattr(probes, "icmp_permitted", lambda: (False, "ICMP is not permitted: run sysctl -w x"))
    p = page(ui, "/")
    assert "The monitor is not working properly" in p and "ICMP is not permitted: run sysctl -w x" in p


def test_status_json_signature_tracks_state_not_routine_checks(ui, conn):
    did = add(conn, "a")
    s0 = ui.get(BASE + "/status.json").get_json()
    assert s0["last_sweep_age"] is None and s0["counts"]["total"] == 1
    engine.apply_results(conn, {did: Result.good(1.0)}, CFG, time.time())
    db.meta_set(conn, "last_sweep_at", time.time() - 12)
    s1 = ui.get(BASE + "/status.json").get_json()
    assert s1["signature"] != s0["signature"] and 11 < s1["last_sweep_age"] < 20
    engine.apply_results(conn, {did: Result.good(9.0)}, CFG, time.time() + 60)
    assert ui.get(BASE + "/status.json").get_json()["signature"] == s1["signature"]


def test_run_a_sweep_now_queues_one_job_and_refuses_a_second(ui):
    r = post(ui, "/sweep-now")
    assert b"A sweep was queued" in r.data
    (j,) = jobs.list_jobs()
    assert (j["plugin"], j["command"], j["key"], j["source"], j["requested_by"], j["routine"], j["timeout_s"]) == \
        ("ping-monitor", "sweep", "sweep", "web", "admin", True, 300)
    r = post(ui, "/sweep-now")
    assert b"Not queued" in r.data and b"already queued or running" in r.data and len(jobs.list_jobs()) == 1


# ------------------------------------------------------------------ add / edit / delete

def test_add_device_flow(ui, conn):
    assert "Add device" in page(ui, "/devices/new")
    r = post(ui, "/devices/new", name="core-sw", host="10.0.0.1", check_type="ping", port="", parent="", down_after="",
             notes="the core", enabled="on")
    assert b"Added core-sw" in r.data and b"core-sw" in r.data
    d = db.find_by_name(conn, "core-sw")
    assert (d["host"], d["check_type"], d["enabled"], d["notes"]) == ("10.0.0.1", "ping", True, "the core")


def test_add_tcp_device_with_a_parent_and_its_own_threshold(ui, conn):
    add(conn, "fw", "10.0.0.1")
    post(ui, "/devices/new", name="web", host="10.0.0.9", check_type="tcp", port="443", parent=str(db.find_by_name(conn, "fw")["id"]),
         down_after="5", enabled="on")
    d = db.find_by_name(conn, "web")
    assert (d["check_type"], d["port"], d["down_after"], d["parent_id"]) == ("tcp", 443, 5, db.find_by_name(conn, "fw")["id"])


@pytest.mark.parametrize("fields,message", [
    ({"name": "x", "host": "http://10.0.0.1"}, "not a valid IP address or host name"),
    ({"name": "", "host": "10.0.0.1"}, "A device name is required"),
    ({"name": "x", "host": "10.0.0.1", "check_type": "tcp", "port": ""}, "needs a port number"),
    ({"name": "x", "host": "10.0.0.1", "check_type": "tcp", "port": "70000"}, "between 1 and 65535"),
    ({"name": "x", "host": "10.0.0.1", "down_after": "99"}, "between 1 and 20"),
    ({"name": "x", "host": "10.0.0.1", "parent": "999"}, "does not exist"),
])
def test_add_device_errors_keep_what_you_typed_and_store_nothing(ui, conn, fields, message):
    r = post(ui, "/devices/new", **{"check_type": "ping", "enabled": "on", **fields})
    html = r.data.decode()
    assert message in html and r.status_code == 200 and db.count_devices(conn) == 0
    if fields.get("host"):
        assert f'value="{fields["host"]}"'.replace("&", "&amp;") in html or "http://" in html      # form is re-shown filled in


def test_add_duplicate_name_is_refused(ui, conn):
    add(conn, "Router")
    assert b"already exists" in post(ui, "/devices/new", name="router", host="10.0.0.2", check_type="ping", enabled="on").data
    assert db.count_devices(conn) == 1


def test_device_page_shows_history(ui, conn):
    did = go_down(conn, "fw", "10.0.0.1", notes="line one\nline two")
    p = page(ui, f"/devices/{did}")
    assert "DOWN" in p and "Last error: timed out" in p and "unknown &rarr; <strong>down</strong>" in p
    assert "line one" in p and "Uptime:" in p and p.count("<rect") == 96
    assert 'action="/p/ping-monitor/devices/1/delete"' in p and "Pause" in p


def test_unknown_device_is_404_on_every_device_route(ui):
    for path in ("/devices/999", "/devices/999/edit"):
        assert ui.get(BASE + path).status_code == 404
    for path in ("/devices/999/edit", "/devices/999/delete", "/devices/999/toggle"):
        assert ui.post(BASE + path, data={"csrf_token": tok(ui), "name": "x", "host": "1.1.1.1"}).status_code == 404
    assert ui.get(BASE + "/devices/abc").status_code == 404


def test_edit_device(ui, conn):
    did = add(conn, "old", "10.0.0.1")
    other = add(conn, "other", "10.0.0.2")
    p = page(ui, f"/devices/{did}/edit")
    assert 'value="old"' in p and 'value="10.0.0.1"' in p and f'<option value="{other}"' in p and f'<option value="{did}"' not in p
    r = post(ui, f"/devices/{did}/edit", name="new", host="10.0.0.5", check_type="tcp", port="22", parent=str(other), enabled="on")
    assert b"Saved." in r.data
    d = db.get_device(conn, did)
    assert (d["name"], d["host"], d["check_type"], d["port"], d["parent_id"]) == ("new", "10.0.0.5", "tcp", 22, other)


def test_edit_errors_name_collision_and_parent_loop(ui, conn):
    a, b = add(conn, "a", "10.0.0.1"), add(conn, "b", "10.0.0.2", parent="a")
    r = post(ui, f"/devices/{a}/edit", name="B", host="10.0.0.1", check_type="ping", enabled="on")
    assert b"already exists" in r.data
    r = post(ui, f"/devices/{a}/edit", name="a", host="10.0.0.1", check_type="ping", parent=str(b), enabled="on")
    assert b"loop of dependencies" in r.data and db.get_device(conn, a)["parent_id"] is None


def test_unchecking_monitor_in_the_edit_form_pauses_the_device(ui, conn):
    did = add(conn, "a")
    post(ui, f"/devices/{did}/edit", name="a", host="10.0.0.1", check_type="ping")          # no "enabled" key
    assert db.get_device(conn, did)["enabled"] is False


def test_toggle_and_delete(ui, conn):
    did = add(conn, "a")
    assert b"a paused." in post(ui, f"/devices/{did}/toggle").data and db.get_device(conn, did)["enabled"] is False
    assert b"a resumed." in post(ui, f"/devices/{did}/toggle").data and db.get_device(conn, did)["enabled"] is True
    assert b"Deleted a." in post(ui, f"/devices/{did}/delete").data and db.get_device(conn, did) is None


# ------------------------------------------------------------------ bulk / settings

def test_bulk_add_success(ui, conn):
    assert "Bulk add devices" in page(ui, "/bulk")
    r = post(ui, "/bulk", devices="sw1, 10.0.0.1\nweb, 10.0.0.9, tcp:443, sw1\n10.0.0.50\n")
    assert b"Added 3 device(s)" in r.data
    assert db.find_by_name(conn, "web")["parent_id"] == db.find_by_name(conn, "sw1")["id"] and db.find_by_name(conn, "10.0.0.50")


def test_bulk_add_reports_every_problem_and_adds_nothing(ui, conn):
    r = post(ui, "/bulk", devices="ok, 10.0.0.1\nbad, http://x\nworse, 10.0.0.2, tcp:abc")
    html = r.data.decode()
    assert "Nothing was added" in html and "line 2" in html and "line 3" in html
    assert "ok, 10.0.0.1" in html and db.count_devices(conn) == 0                           # their text is kept for fixing
    assert "Nothing to add" in post(ui, "/bulk", devices="  \n# just a comment").data.decode()
    add(conn, "exists")
    assert "already exists" in post(ui, "/bulk", devices="fresh, 10.0.0.7\nexists, 10.0.0.8").data.decode()
    assert db.count_devices(conn) == 1


def test_settings_save_and_apply(ui):
    p = page(ui, "/settings")
    assert 'name="down_after"' in p and 'value="3"' in p
    r = post(ui, "/settings", probe_timeout="3.5", probe_attempts="3", down_after="5", up_after="4", samples_hours="72")
    assert b"Settings saved" in r.data
    assert config.load(pm.context("ping-monitor")) == {"probe_timeout": 3.5, "probe_attempts": 3, "down_after": 5,
                                                         "up_after": 4, "samples_hours": 72}


def test_settings_errors_save_nothing(ui):
    r = post(ui, "/settings", probe_timeout="abc", probe_attempts="9", down_after="0", up_after="2", samples_hours="48")
    html = r.data.decode()
    assert "Reply timeout (seconds): enter a number." in html and "Tries per check: must be between 1 and 5." in html
    assert "Failed checks before DOWN: must be between 1 and 20." in html
    assert config.load(pm.context("ping-monitor")) == config.DEFAULTS


# ------------------------------------------------------------------ safety

def test_everything_user_supplied_is_escaped_everywhere(ui, conn):
    did = go_down(conn, XSS, "10.0.0.1", notes=XSS)
    pages = [page(ui, "/"), page(ui, f"/devices/{did}"), page(ui, f"/devices/{did}/edit")]
    pages.append(post(ui, "/bulk", devices=f"{XSS}, http://x").data.decode())
    pages.append(post(ui, f"/devices/{did}/delete").data.decode())
    for html in pages:
        assert "<script>alert(1)</script>" not in html, html[:200]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in pages[0] and "&lt;script&gt;alert(1)&lt;/script&gt;" in pages[1]


def test_an_unusable_database_is_a_clear_503_not_a_crash(ui, conn):
    ctx = pm.context("ping-monitor")
    conn.close()
    for ext in ("", "-wal", "-shm"):
        if os.path.exists(db.db_path(ctx) + ext):
            os.unlink(db.db_path(ctx) + ext)
    open(db.db_path(ctx), "wb").write(b"junk" * 100)
    for path in ("/", "/devices/new", "/bulk", "/settings"):
        r = ui.get(BASE + path)
        assert r.status_code == (200 if path in ("/bulk", "/settings") else 503), path      # pages that need no database still work
    r = ui.get(BASE + "/")
    assert r.status_code == 503 and b"The monitor's database could not be used" in r.data and b"Cannot open the monitor database" in r.data
    assert ui.get("/").status_code == 200                                              # the rest of the appliance still works
