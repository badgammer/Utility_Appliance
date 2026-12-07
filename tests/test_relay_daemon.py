"""
smtp-relay end to end: the daemon exactly as `uapp-plugin-smtp-relay-daemon.service` starts it (`python -m uapp serve
smtp-relay daemon`), in its own process, taking real SMTP and delivering through the fake Microsoft Graph over real HTTP.
"""
import os
import shutil
import signal
import smtplib
import socket
import subprocess
import sys
import time

import pytest

from uapp.core import notifications as n, paths, webcert
from uapp.plugins.smtp_relay import config, daemon, spool
from certs import make_pair
from fakegraph import FakeGraph
from relayhelp import raw, save_m365

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Daemon:
    def __init__(self, ctx, fg, port=None, extra=()):
        self.ctx, self.fg, self.port = ctx, fg, port or free_port()
        env = dict(os.environ, PYTHONPATH=ROOT, UAPP_GRAPH_URL=fg.url, UAPP_LOGIN_URL=fg.url)
        self.proc = subprocess.Popen([sys.executable, "-m", "uapp", "serve", "smtp-relay", "daemon", "--port", str(self.port),
                                      "--bind", "127.0.0.1", *extra], env=env, cwd="/", stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True)

    def wait_listening(self, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            if self.proc.poll() is not None:
                raise AssertionError("the daemon exited early:\n" + (self.proc.stdout.read() or ""))
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.5).close()
                return self
            except OSError:
                time.sleep(0.1)
        raise AssertionError("the daemon never started listening")

    def client(self):
        return smtplib.SMTP("127.0.0.1", self.port, timeout=10)

    def stop(self, sig=signal.SIGTERM, timeout=20):
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise

    def output(self):
        return self.proc.stdout.read() if self.proc.poll() is not None else ""

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(5)


def until(fn, timeout=15, step=0.1, what="the condition"):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    raise AssertionError(f"{what} did not happen within {timeout}s")


def items(ctx, **kw):
    c = spool.connect(ctx)
    try:
        return spool.list_items(c, limit=200, **kw)
    finally:
        c.close()


def heartbeat(ctx):
    c = spool.connect(ctx)
    try:
        return daemon.read_heartbeat(c)
    finally:
        c.close()


@pytest.fixture
def fg():
    g = FakeGraph()
    yield g
    g.close()


@pytest.fixture
def rig(fg, rl_ctx):
    save_m365()
    config.save(rl_ctx, {**config.DEFAULTS, "allowed_networks": ["127.0.0.0/8"], "allowed_senders": ["@contoso.com"]})
    made = []

    def start(**kw):
        d = Daemon(rl_ctx, fg, **kw).wait_listening()
        made.append(d)
        return d
    yield start, fg, rl_ctx
    for d in made:
        d.kill()


# ------------------------------------------------------------------ the whole path

def test_a_message_goes_from_smtp_to_microsoft_graph_exactly(rig):
    start, fg, ctx = rig
    d = start()
    with d.client() as c:
        c.sendmail("scan@contoso.com", ["bob@example.org", "hidden@example.org"],
                   raw(frm="Front Desk <scan@contoso.com>", to="bob@example.org", subject="Scan 7", body="page one\r\n"))
    until(lambda: len(fg.sent) == 2, what="both copies reaching Graph")
    shared, solo = sorted(fg.sent, key=lambda s: b"hidden" in s.mime)
    assert shared.mailbox == solo.mailbox == "scan@contoso.com" and shared.headers["Content-Type"] == "text/plain"
    assert b"To: bob@example.org" in shared.mime and b"hidden@example.org" not in shared.mime
    assert b"To: hidden@example.org" in solo.mime and b"bob@example.org" not in solo.mime
    assert shared.mime.endswith(b"\r\n\r\npage one\r\n") and b"Subject: Scan 7" in shared.mime and b"Received: from" in shared.mime
    rows = until(lambda: (r := items(ctx)) and all(i["state"] == "sent" for i in r) and r, what="items marked sent")
    c2 = spool.connect(ctx)
    assert len(rows) == 2 and all(spool.get(c2, i["id"])["mime"] is None for i in rows)           # bodies dropped once sent
    assert len(fg.token_requests) == 1                                                               # one sign-in served both


def test_the_heartbeat_reports_the_listener_and_counters(rig):
    start, fg, ctx = rig
    d = start()
    with d.client() as c:
        c.sendmail("scan@contoso.com", ["bob@example.org"], raw())
    hb = until(lambda: (h := heartbeat(ctx)) and h["counters"]["accepted"] == 1 and h, what="a heartbeat with the counters")
    assert (hb["pid"], hb["port"], hb["bind"], hb["ready"], hb["tls"]) == (d.proc.pid, d.port, "127.0.0.1", True, False)
    assert hb["age"] < 15 and hb["auth_error"] == "" and hb["problem"] == ""


def test_stopping_with_sigterm_is_clean_and_prompt(rig):
    start, fg, ctx = rig
    d = start()
    t0 = time.time()
    assert d.stop() == 0 and time.time() - t0 < 10
    assert "stopped" in open(paths.plugin_log("smtp-relay")).read()
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", d.port), timeout=1)


# ------------------------------------------------------------------ live changes

def test_allowed_networks_changed_while_it_runs_apply_without_a_restart(rig):
    start, fg, ctx = rig
    d = start()
    with d.client() as c:
        c.sendmail("scan@contoso.com", ["bob@example.org"], raw())
    config.save(ctx, {**config.DEFAULTS, "allowed_networks": ["10.0.0.0/8"], "allowed_senders": ["@contoso.com"]})

    def refused():
        try:
            with d.client() as c:
                c.sendmail("scan@contoso.com", ["bob@example.org"], raw())
        except (smtplib.SMTPSenderRefused, smtplib.SMTPRecipientsRefused, smtplib.SMTPDataError) as exc:
            # The new list can land between MAIL FROM and DATA of one conversation, so the refusal can come at any of those steps.
            code = getattr(exc, "smtp_code", None) or (list(exc.recipients.values())[0][0] if getattr(exc, "recipients", None) else None)
            return code == 554
        return False
    until(refused, timeout=10, what="the new network list taking effect")
    # The setting is live the moment the daemon swaps it in; the log line is written a moment later, so wait for it.
    until(lambda: "settings reloaded" in open(paths.plugin_log("smtp-relay")).read(), what="the reload being logged")
    assert d.proc.poll() is None


def test_a_wrong_secret_holds_the_mail_and_fixing_it_delivers_without_a_restart(rig):
    start, fg, ctx = rig
    save_m365(secret="wrong-secret")
    d = start()
    with d.client() as c:
        c.sendmail("scan@contoso.com", ["bob@example.org"], raw())                          # accepted: the device is not blocked
    hb = until(lambda: (h := heartbeat(ctx)) and h["auth_error"] and h, what="the credentials problem being reported")
    assert "AADSTS7000215" in hb["auth_error"] and fg.sent == []
    (it,) = items(ctx)
    assert it["state"] == "queued" and it["attempts"] == 0                                     # the message was NOT failed for it
    save_m365(secret="s3cret")                                                                 # the operator fixes the Notifications page
    t0 = time.time()
    until(lambda: len(fg.sent) == 1, timeout=20, what="the held message being delivered after the secret was fixed")
    assert time.time() - t0 < 15                                                               # not the 2-minute auth retry interval
    until(lambda: heartbeat(ctx)["auth_error"] == "", what="the problem clearing")


def test_unconfigured_credentials_answer_clients_with_a_temporary_failure(rig):
    start, fg, ctx = rig
    n.save_settings(n.default_settings())                                                      # nothing on the Notifications page
    d = start()
    with d.client() as c:
        with pytest.raises(smtplib.SMTPSenderRefused) as e:
            c.sendmail("scan@contoso.com", ["bob@example.org"], raw())
    assert e.value.smtp_code == 451 and items(ctx) == []
    until(lambda: (h := heartbeat(ctx)) and "Notifications page" in h["problem"], what="the heartbeat explaining why")


# ------------------------------------------------------------------ durability

def test_mail_survives_a_restart(rig):
    """Accepted while Microsoft cannot be reached, daemon stopped, daemon started again: still delivered."""
    start, fg, ctx = rig
    save_m365(secret="wrong-secret")
    d = start()
    with d.client() as c:
        for i in range(3):
            c.sendmail("scan@contoso.com", ["bob@example.org"], raw(subject=f"m{i}"))
    assert d.stop() == 0 and len(items(ctx)) == 3 and fg.sent == []
    save_m365(secret="s3cret")
    start()
    until(lambda: len(fg.sent) == 3, timeout=30, what="the queued mail being delivered by the new daemon")
    assert sorted(s.mime.split(b"Subject: ")[1].split(b"\r\n")[0] for s in fg.sent) == [b"m0", b"m1", b"m2"]


def test_a_daemon_killed_hard_leaves_its_in_flight_item_to_be_picked_up(rig):
    start, fg, ctx = rig
    save_m365(secret="wrong-secret")
    d = start()
    with d.client() as c:
        c.sendmail("scan@contoso.com", ["bob@example.org"], raw())
    c2 = spool.connect(ctx)
    c2.execute("UPDATE items SET state='sending', claimed_at=?", (time.time(),))            # as if it died mid-send
    d.kill()
    save_m365(secret="s3cret")
    start()
    until(lambda: len(fg.sent) == 1, timeout=30, what="the item being recovered and delivered")


# ------------------------------------------------------------------ the web certificate

def test_starttls_uses_the_appliance_web_certificate_and_follows_its_renewal(rig):
    start, fg, ctx = rig
    os.makedirs(webcert.tls_dir(), exist_ok=True)
    a_crt, a_key = make_pair(ctx.etc_dir + "/a", cn="a.example.test")
    shutil.copy(a_crt, webcert.cert_path())
    shutil.copy(a_key, webcert.key_path())
    d = start()
    with d.client() as c:
        c.ehlo()
        assert "starttls" in c.esmtp_features
    b_crt, b_key = make_pair(ctx.etc_dir + "/b", cn="b.example.test")
    shutil.copy(b_crt, webcert.cert_path())                                                    # the web cert is renewed
    shutil.copy(b_key, webcert.key_path())
    until(lambda: "STARTTLS now uses the new one" in open(paths.plugin_log("smtp-relay")).read(), what="the certificate reload")


# ------------------------------------------------------------------ starting badly

def test_a_port_that_is_already_taken_is_a_clear_error_and_exit_code_1(rig, fg, rl_ctx):
    start, *_ = rig
    first = start()
    second = Daemon(rl_ctx, fg, port=first.port)
    assert second.proc.wait(timeout=20) == 1
    assert "cannot listen on 127.0.0.1" in open(paths.plugin_log("smtp-relay")).read()
    assert "Another program" in open(paths.plugin_log("smtp-relay")).read()


def test_an_unusable_queue_stops_the_daemon_with_a_message(fg, rl_ctx):
    open(spool.db_path(rl_ctx), "wb").write(b"junk" * 100)
    d = Daemon(rl_ctx, fg)
    assert d.proc.wait(timeout=20) == 1 and "Cannot open the relay database" in open(paths.plugin_log("smtp-relay")).read()


def test_the_daemon_refuses_to_run_as_root(rl_ctx, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert daemon.serve(rl_ctx, ["--port", "1"]) == 1 and "must not run as root" in capsys.readouterr().err


def test_the_serve_command_reports_unknown_services(capsys):
    from uapp import cli
    assert cli.main(["serve", "smtp-relay", "nope"]) == 1 and "has no service 'nope'" in capsys.readouterr().err
    assert cli.main(["serve", "nope", "x"]) == 1
