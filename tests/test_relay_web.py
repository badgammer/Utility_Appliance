"""smtp-relay web UI, plugin health and widget, and the console commands."""
import os
import time

import pytest

from uapp import cli
from uapp.core import notifications as n, plugin_manager as pm, system
from uapp.core.web import create_app
from uapp.plugins.smtp_relay import config, daemon, spool
from uapp.plugins.smtp_relay.plugin import Plugin
from relayhelp import prep, raw, save_m365

PW = "correct-horse-battery"
BASE = "/p/smtp-relay"
UNIT = "uapp-plugin-smtp-relay-daemon.service"
XSS = '"><script>alert(1)</script>'


@pytest.fixture
def running(monkeypatch):
    state = {"active": True}
    real = system.unit_active
    monkeypatch.setattr(system, "unit_active", lambda name: state["active"] if name == UNIT else real(name))
    return state


@pytest.fixture
def ui(running):
    pm.enable("smtp-relay", progress=lambda m: None)
    c = create_app().test_client()
    assert c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW}).status_code == 302
    assert c.post("/login", data={"username": "admin", "password": PW}).status_code == 302
    return c


@pytest.fixture
def ctx(ui):
    return pm.context("smtp-relay")


@pytest.fixture
def conn(ctx):
    c = spool.connect(ctx)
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


def beat(conn, **over):
    info = {"ts": time.time(), "pid": 99, "started": time.time() - 60, "port": 25, "bind": "0.0.0.0", "tls": True, "ready": True,
            "problem": "", "auth_error": "", "paused": False, "host": "uapp", "counters": {"accepted": 3, "refused": {"network not allowed": 2},
                                                                                          "started": 0, "last_accepted": 0, "last_refused": 0}}
    info.update(over)
    daemon.write_heartbeat(conn, info)


def put(conn, n_hidden=0, **kw):
    p = prep(raw(subject=kw.pop("subject", "Scan")), rcpts=["bob@example.org"] + [f"h{i}@example.org" for i in range(n_hidden)], mail_from=kw.pop("frm", "scan@contoso.com"))
    return spool.enqueue(conn, p, "scan@contoso.com", kw.pop("peer", "10.0.0.5"), 48, kw.pop("at", time.time()))


# ------------------------------------------------------------------ access control

def test_every_route_needs_login_and_posts_need_csrf(ui, conn):
    (i,) = put(conn)
    anon = create_app().test_client()
    for path in ("/", "/status.json", "/queue", "/settings"):
        r = anon.get(BASE + path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path
    posts = ["/test", f"/queue/{i}/retry", f"/queue/{i}/delete", "/queue/retry-failed", "/settings"]
    for path in posts:
        assert anon.post(BASE + path, data={}).status_code == 302, path
        assert ui.post(BASE + path, data={"recipient": "a@b.co"}).status_code == 400, path
    assert len(spool.list_items(conn)) == 1


def test_nav_entry_dashboard_card_and_plugins_page_service_line(ui, conn, running):
    home = ui.get("/").data.decode()
    assert 'href="/p/smtp-relay/"' in home and "Mail relay" in home and "Waiting" in home and "Open the relay" in home
    assert "Runs continuously" in ui.get("/plugins").data.decode() and "running" in ui.get("/plugins").data.decode()
    running["active"] = False
    assert "not running" in ui.get("/plugins").data.decode()


# ------------------------------------------------------------------ overview

def test_overview_before_anything_is_configured_says_what_to_do(ui, running):
    running["active"] = False
    p = page(ui, "/")
    assert "not running" in p and f"sudo systemctl start {UNIT}" in p and "No networks are allowed" in p or "every client is refused" in p
    assert "No messages yet." in p and "The relay is not working properly" in p


def test_overview_with_a_working_relay(ui, ctx, conn):
    save_m365()
    config.save(ctx, {**config.DEFAULTS, "allowed_networks": ["10.0.0.0/8"]})
    beat(conn)
    ids = [put(conn, subject=f"Doc {i}")[0] for i in range(3)]
    spool.claim_due(conn, time.time() + 1, 1)
    spool.mark_sent(conn, ids[0], time.time())
    p = page(ui, "/")
    assert "listening on" in p and "0.0.0.0:25" in p and "STARTTLS available" in p and "10.0.0.0/8" in p and "relay@contoso.com" in p
    assert "3 accepted, 2 refused" in p and "Doc 1" in p and "Doc 2" in p and "not working properly" not in p


def test_a_credentials_problem_is_the_banner(ui, conn):
    beat(conn, auth_error="Microsoft sign-in rejected the app credentials: AADSTS7000215: Invalid client secret provided.")
    p = page(ui, "/")
    assert "rejected the relay's credentials" in p and "held, not lost" in p and "AADSTS7000215" in p and 'href="/notifications"' in p


def test_overview_counts_and_oldest_age(ui, conn):
    beat(conn)
    put(conn, at=time.time() - 7200)
    p = page(ui, "/")
    assert ">1<" in p and "waiting" in p and "2h" in p


def test_status_json_signature_tracks_the_queue_not_the_heartbeat(ui, conn):
    s0 = ui.get(BASE + "/status.json").get_json()
    assert s0["heartbeat_age"] is None
    beat(conn)
    s1 = ui.get(BASE + "/status.json").get_json()
    assert s1["signature"] == s0["signature"] and s1["heartbeat_age"] < 5
    put(conn)
    assert ui.get(BASE + "/status.json").get_json()["signature"] != s0["signature"]


# ------------------------------------------------------------------ the test message

def test_a_test_message_is_queued_as_the_relay_mailbox(ui, ctx, conn):
    save_m365()
    r = post(ui, "/test", recipient=" Me@Example.org ")
    assert b"Test message queued" in r.data and b"relay@contoso.com" in r.data
    (it,) = spool.list_items(conn)
    assert (it["mailbox"], it["rcpts"], it["peer"], it["state"]) == ("relay@contoso.com", ["me@example.org"], "console", "queued")
    assert spool.get(conn, it["id"])["mime"].count(b"Subject: Test message from the appliance SMTP relay") == 1


def test_a_test_message_needs_a_valid_recipient_and_a_sender(ui, conn):
    save_m365()
    assert b"Enter one recipient" in post(ui, "/test", recipient="nope").data
    n.save_settings(n.default_settings())                                                      # no sender mailbox anywhere
    assert b"no sender mailbox" in post(ui, "/test", recipient="a@example.org").data
    assert spool.list_items(conn) == []


def test_the_test_message_ignores_the_recipient_domain_restriction_and_network_rules(ui, ctx, conn):
    save_m365()
    config.save(ctx, {**config.DEFAULTS, "allowed_recipient_domains": ["corp.example.com"], "allowed_networks": []})
    assert b"Test message queued" in post(ui, "/test", recipient="me@elsewhere.org").data


# ------------------------------------------------------------------ queue

def test_queue_lists_filters_and_pages(ui, conn):
    ids = [put(conn, subject=f"s{i}")[0] for i in range(60)]
    spool.claim_due(conn, time.time() + 1, 2)
    spool.mark_failed(conn, ids[0], "The mailbox x was not found", 404, time.time())
    p = page(ui, "/queue")
    assert "s59" in p and "s10" in p and "s9<" not in p and "older" in p
    assert "s9" in page(ui, "/queue?page=1")
    failed = page(ui, "/queue?state=failed")
    assert "s0" in failed and "was not found" in failed and "s59" not in failed and "Retry all 1 failed" in failed
    assert ui.get(BASE + "/queue?state=bogus").status_code == 400
    assert page(ui, "/queue?page=junk")


def test_retry_a_failed_message_and_try_a_queued_one_now(ui, conn):
    a, b = put(conn)[0], put(conn)[0]
    spool.claim_due(conn, time.time() + 1, 2)
    spool.mark_failed(conn, a, "boom", 400, time.time())
    spool.mark_retry(conn, b, time.time() + 9999, "later", 503)
    assert b"will be tried again now" in post(ui, f"/queue/{a}/retry").data and spool.get(conn, a)["state"] == "queued"
    assert b"will be tried again now" in post(ui, f"/queue/{b}/retry").data and spool.get(conn, b)["next_try"] <= time.time() + 1
    assert post(ui, "/queue/9999/retry").status_code == 404
    spool.claim_due(conn, time.time() + 1, 2)
    assert b"cannot be retried" in post(ui, f"/queue/{a}/retry").data                         # it is sending now


def test_retry_refuses_a_failed_message_whose_body_is_gone(ui, conn):
    (a,) = put(conn)
    spool.claim_due(conn, time.time() + 1, 1)
    spool.mark_failed(conn, a, "x", 400, time.time())
    conn.execute("UPDATE items SET mime=NULL WHERE id=?", (a,))
    assert b"cannot be retried" in post(ui, f"/queue/{a}/retry").data and spool.get(conn, a)["state"] == "failed"


def test_delete(ui, conn):
    a, b = put(conn)[0], put(conn)[0]
    spool.claim_due(conn, time.time() + 1, 1)                                                  # a is sending
    assert b"being sent right now" in post(ui, f"/queue/{a}/delete").data and spool.get(conn, a)
    assert b"Deleted" in post(ui, f"/queue/{b}/delete").data and spool.get(conn, b) is None
    assert post(ui, "/queue/9999/delete").status_code == 404


def test_retry_all_failed(ui, conn):
    ids = [put(conn)[0] for _ in range(3)]
    spool.claim_due(conn, time.time() + 1, 3)
    for i in ids:
        spool.mark_failed(conn, i, "x", 400, time.time())
    assert b"Queued 3 failed message(s) again" in post(ui, "/queue/retry-failed").data
    assert b"no failed messages" in post(ui, "/queue/retry-failed").data


# ------------------------------------------------------------------ settings

def test_settings_page_shows_the_current_values_and_the_core_mailbox(ui, ctx):
    save_m365()
    config.save(ctx, {**config.DEFAULTS, "allowed_networks": ["10.0.5.0/24", "192.168.1.20/32"], "allowed_senders": ["@contoso.com"], "sender_policy": "rewrite"})
    p = page(ui, "/settings")
    assert "10.0.5.0/24\n192.168.1.20/32" in p and "@contoso.com" in p and "relay@contoso.com" in p
    assert '<option value="rewrite" selected>' in p and "not set yet" not in p


def test_settings_warn_when_the_microsoft_365_app_is_not_set(ui):
    assert "not set yet" in page(ui, "/settings")


def test_settings_save_and_apply(ui, ctx):
    r = post(ui, "/settings", allowed_networks="10.0.5.0/24\n192.168.1.20", allowed_senders="Scan@Example.com", allowed_recipient_domains="",
             sender_policy="rewrite", default_sender="relay@example.com", require_tls="on", max_message_mb="5", max_recipients="10",
             rate_per_minute="12", retry_hours="24", keep_days="7")
    assert b"Settings saved" in r.data
    c = config.load(ctx)
    assert c["allowed_networks"] == ["10.0.5.0/24", "192.168.1.20/32"] and c["allowed_senders"] == ["scan@example.com"]
    assert (c["sender_policy"], c["require_tls"], c["max_message_mb"], c["rate_per_minute"], c["keep_days"]) == ("rewrite", True, 5, 12, 7)


def test_settings_errors_save_nothing_and_keep_what_was_typed(ui, ctx):
    r = post(ui, "/settings", allowed_networks="0.0.0.0/0", allowed_senders="not an address", sender_policy="reject", default_sender="",
             max_message_mb="10", max_recipients="50", rate_per_minute="99", retry_hours="48", keep_days="14")
    html = r.data.decode()
    assert "entire Internet" in html and "Allowed senders" in html and "between 1 and 30" in html
    assert "0.0.0.0/0" in html and "not an address" in html                                     # exactly what they typed is still in the form
    assert 'value="99"' in html and '<option value="reject" selected>' in html
    assert config.load(ctx) == config.DEFAULTS


# ------------------------------------------------------------------ safety

def test_everything_user_controlled_is_escaped(ui, conn):
    (i,) = put(conn, subject=XSS)
    spool.claim_due(conn, time.time() + 1, 1)
    spool.mark_failed(conn, i, XSS, 400, time.time())
    conn.execute("UPDATE items SET peer=?", (XSS,))
    beat(conn, auth_error=XSS, problem=XSS)
    for path in ("/", "/queue", "/queue?state=failed"):
        html = page(ui, path)
        assert "<script>alert(1)</script>" not in html, path
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page(ui, "/queue?state=failed")


def test_an_unusable_database_is_a_clear_503(ui, ctx, conn):
    conn.close()
    for ext in ("", "-wal", "-shm"):
        if os.path.exists(spool.db_path(ctx) + ext):
            os.unlink(spool.db_path(ctx) + ext)
    open(spool.db_path(ctx), "wb").write(b"junk" * 100)
    for path in ("/", "/queue", "/status.json"):
        r = ui.get(BASE + path)
        assert r.status_code == 503 and b"The relay's database could not be used" in r.data and b"Cannot open the relay database" in r.data, path
    assert page(ui, "/settings") and ui.get("/").status_code == 200                           # pages that need no queue, and the rest of the appliance


# ------------------------------------------------------------------ plugin health and the widget

def health(ctx):
    return Plugin().health(ctx)


def test_health_progression(ctx, conn, running):
    running["active"] = False
    h = health(ctx)
    assert h["status"] == "fail" and f"sudo systemctl start {UNIT}" in h["detail"]
    running["active"] = True
    assert health(ctx)["status"] == "warn" and "just started" in health(ctx)["detail"]
    beat(conn, ts=time.time() - 120)
    h = health(ctx)
    assert h["status"] == "fail" and "has not reported for 12" in h["detail"]
    beat(conn, auth_error="Microsoft sign-in rejected the app credentials")
    h = health(ctx)
    assert h["status"] == "fail" and "being held" in h["detail"]
    beat(conn, ready=False, problem="The Microsoft 365 app credentials are not set on the Notifications page.")
    assert health(ctx)["status"] == "warn" and "Not accepting mail yet" in health(ctx)["detail"]
    beat(conn)
    assert health(ctx)["status"] == "warn" and "No networks are allowed" in health(ctx)["detail"]
    config.save(ctx, {**config.DEFAULTS, "allowed_networks": ["10.0.0.0/8"]})
    h = health(ctx)
    assert h["status"] == "ok" and "Accepting mail on port 25" in h["detail"]


def test_health_reports_failed_and_stale_queue_entries(ctx, conn, running):
    config.save(ctx, {**config.DEFAULTS, "allowed_networks": ["10.0.0.0/8"]})
    beat(conn)
    (a,) = put(conn, at=time.time() - 7200)
    h = health(ctx)
    assert h["status"] == "warn" and "waiting" in h["detail"] and "120 minutes" in h["detail"]
    spool.claim_due(conn, time.time() + 1, 1)
    spool.mark_failed(conn, a, "x", 400, time.time())
    assert health(ctx)["status"] == "warn" and "1 message(s) could not be delivered" in health(ctx)["detail"]


def test_health_and_widget_survive_an_unusable_database(ctx, running):
    open(spool.db_path(ctx), "wb").write(b"junk" * 100)
    assert health(ctx)["status"] == "fail"
    w = Plugin().widget(ctx)
    assert w["stats"] == [] and "Cannot open the relay database" in w["note"]


def test_widget(ctx, conn):
    w = Plugin().widget(ctx)
    assert {s["label"]: s["value"] for s in w["stats"]} == {"Waiting": 0, "Sent (24h)": 0, "Failed": 0}
    assert "No networks are allowed yet" in w["note"] and w["link"] == "smtp_relay.overview"
    config.save(ctx, {**config.DEFAULTS, "allowed_networks": ["10.0.0.0/8"]})
    put(conn)
    assert Plugin().widget(ctx)["note"] == "" and {s["label"]: s["value"] for s in Plugin().widget(ctx)["stats"]}["Waiting"] == 1


# ------------------------------------------------------------------ console commands

def run(*args):
    return cli.main(["run", "smtp-relay", *args])


def test_console_status(ctx, conn, running, capsys):
    config.save(ctx, {**config.DEFAULTS, "allowed_networks": ["10.0.0.0/8"], "allowed_senders": ["@contoso.com"]})
    beat(conn, auth_error="creds rejected")
    put(conn)
    assert run("status") == 0
    out = capsys.readouterr().out
    assert "Daemon:   running" in out and "listening on 0.0.0.0:25, STARTTLS available" in out and "creds rejected" in out
    assert "1 queued" in out and "Allowed networks: 10.0.0.0/8" in out and "3 accepted, 2 refused (network not allowed: 2)" in out


def test_console_status_with_nothing_set_up(ctx, running, capsys):
    running["active"] = False
    assert run("status") == 0
    out = capsys.readouterr().out
    assert "NOT RUNNING" in out and "no heartbeat yet" in out and "NONE (every client is refused" in out


def test_console_queue_retry_delete(ctx, conn, capsys):
    a = put(conn, subject="first")[0]
    put(conn, subject="second")
    spool.claim_due(conn, time.time() + 1, 2)
    spool.mark_failed(conn, a, "The mailbox was not found", 404, time.time())
    assert run("queue") == 0
    out = capsys.readouterr().out
    assert "first" in out and "second" in out and "was not found" in out
    assert run("queue", "--state", "failed") == 0 and "second" not in capsys.readouterr().out
    assert run("queue", "--state", "sent") == 0 and "No sent messages" in capsys.readouterr().out
    assert run("retry", str(a)) == 0 and "Queued 1 message(s) again" in capsys.readouterr().out
    assert run("retry") == 2 and run("retry", "999") == 1
    assert run("delete", str(a)) == 0 and spool.get(conn, a) is None
    assert run("delete", str(a)) == 1 and "No message" in capsys.readouterr().out


def test_console_send_test(ctx, conn, capsys):
    save_m365()
    assert run("send-test", "me@example.org") == 0 and "Test message queued" in capsys.readouterr().out
    assert run("send-test", "nope") == 1 and "Enter one recipient" in capsys.readouterr().err
    assert len(spool.list_items(conn)) == 1


def test_console_commands_refuse_root_and_say_when_the_queue_is_unusable(ctx, monkeypatch, capsys):
    """`uappctl` drops to the service account first, so this is the second line of defence for a command run directly."""
    from uapp.plugins.smtp_relay import cli as relay_cli
    real = os.geteuid
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    for fn, argv in ((relay_cli.status, []), (relay_cli.queue, []), (relay_cli.retry, ["1"]), (relay_cli.delete, ["1"]),
                     (relay_cli.send_test, ["a@b.co"])):
        assert fn(ctx, argv) == 2
    assert "sudo uappctl run smtp-relay" in capsys.readouterr().err
    monkeypatch.setattr(os, "geteuid", real)
    monkeypatch.setenv("UAPP_FAKE_SYSTEM", "1")
    open(spool.db_path(ctx), "wb").write(b"junk" * 100)
    assert run("status") == 1 and "Cannot open the relay database" in capsys.readouterr().err


def test_the_commands_run_as_the_service_account_even_under_sudo(monkeypatch):
    from uapp.core import jobs
    calls = []
    monkeypatch.setattr(jobs, "drop_privileges", lambda: calls.append("drop") or False)
    run("status")
    cli.main(["serve", "smtp-relay", "nope"])
    assert calls == ["drop", "drop"]
