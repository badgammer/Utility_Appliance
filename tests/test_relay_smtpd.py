"""smtp-relay listener, with the real aiosmtpd server and the standard smtplib client over real sockets."""
import logging
import smtplib
import socket
import ssl
import threading

import pytest

from uapp.plugins.smtp_relay import smtpd, spool
from certs import make_pair
from relayhelp import cfg, raw


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Rig:
    def __init__(self, ctx, tls=None):
        self.ctx = ctx
        self.rt = smtpd.Runtime(cfg=cfg(), own_mailbox="relay@contoso.com", ready=True)
        self.counters = smtpd.Counters()
        self.handler = smtpd.RelayHandler(ctx, lambda: self.rt, self.counters, hostname="uapp.test")
        self.port = free_port()
        self.ctrl = smtpd.start(self.handler, "127.0.0.1", self.port, tls)

    def set(self, ready=True, own="relay@contoso.com", **over):
        self.rt = smtpd.Runtime(cfg=cfg(**over), own_mailbox=own, ready=ready, problem="" if ready else "not configured")

    def client(self):
        return smtplib.SMTP("127.0.0.1", self.port, timeout=10)

    def items(self):
        c = spool.connect(self.ctx)
        try:
            return spool.list_items(c, limit=500)
        finally:
            c.close()

    def close(self):
        self.ctrl.stop()
        self.handler.close()


@pytest.fixture
def rig(rl_ctx):
    r = Rig(rl_ctx)
    yield r
    r.close()


def send(c, frm="scan@contoso.com", rcpts=("bob@example.org",), data=None):
    return c.sendmail(frm, list(rcpts), data if data is not None else raw(frm=frm, to=rcpts[0]))


# ------------------------------------------------------------------ the happy path

def test_an_allowed_client_is_accepted_and_the_message_is_on_disk_before_the_250(rig):
    with rig.client() as c:
        assert c.ehlo()[0] == 250
        send(c)
        # No sleep, no polling: the queue already holds it, because the 250 was only sent after the commit.
        (item,) = rig.items()
    assert (item["state"], item["mailbox"], item["rcpts"], item["peer"], item["envelope_from"]) == \
        ("queued", "scan@contoso.com", ["bob@example.org"], "127.0.0.1", "scan@contoso.com")
    assert rig.counters.accepted == 1


def test_the_reply_names_the_queue_id(rig):
    with rig.client() as c:
        c.ehlo()
        c.mail("scan@contoso.com")
        c.rcpt("bob@example.org")
        code, msg = c.data(raw())
    assert code == 250 and msg.decode().startswith("2.0.0 OK queued as ") and len(msg.decode().split()[-1]) == 12


def test_a_blind_copy_becomes_its_own_queue_item(rig):
    with rig.client() as c:
        send(c, rcpts=("bob@example.org", "hidden@example.org"), data=raw(to="bob@example.org"))
    items = sorted(rig.items(), key=lambda i: i["id"])
    assert [i["rcpts"] for i in items] == [["bob@example.org"], ["hidden@example.org"]] and len({i["msg_id"] for i in items}) == 1


def test_8bit_and_binary_content_survives(rig):
    body = "caf\u00e9 \u2603 na\u00efve\r\n".encode("utf-8") + bytes(range(1, 31)) + b"\r\n"
    data = raw(extra="MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit", body="x").split(b"\r\n\r\n")[0] + b"\r\n\r\n" + body
    with rig.client() as c:
        c.sendmail("scan@contoso.com", ["bob@example.org"], data)
    c2 = spool.connect(rig.ctx)
    mime = spool.get(c2, rig.items()[0]["id"])["mime"]
    assert mime.endswith(body)


def test_many_clients_at_once_lose_nothing(rig):
    errors = []

    def worker(n):
        try:
            with rig.client() as c:
                for k in range(5):
                    send(c, data=raw(subject=f"w{n}-{k}"))
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
    ts = [threading.Thread(target=worker, args=(n,)) for n in range(10)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    assert errors == [] and len(rig.items()) == 50 and len({i["subject"] for i in rig.items()}) == 50


# ------------------------------------------------------------------ who may connect

def test_a_client_outside_the_allowed_networks_is_refused_at_MAIL_FROM(rig):
    rig.set(allowed_networks=["10.0.0.0/8"])
    with rig.client() as c:
        with pytest.raises(smtplib.SMTPSenderRefused) as e:
            send(c)
    assert e.value.smtp_code == 554 and b"Relay access denied" in e.value.smtp_error and rig.items() == []
    assert rig.counters.refused == {"network not allowed": 1}


def test_with_no_networks_listed_nobody_can_relay(rig):
    rig.set(allowed_networks=[])
    with rig.client() as c:
        with pytest.raises(smtplib.SMTPSenderRefused) as e:
            send(c)
    assert e.value.smtp_code == 554 and rig.items() == []


def test_a_refused_client_can_still_say_hello_so_monitoring_sees_the_listener(rig):
    rig.set(allowed_networks=[])
    with rig.client() as c:
        assert c.ehlo()[0] == 250 and c.noop()[0] == 250 and c.rset()[0] == 250


def test_a_change_to_the_allowed_networks_applies_to_the_next_message_without_a_restart(rig):
    with rig.client() as c:
        send(c)
        rig.set(allowed_networks=["10.0.0.0/8"])               # as if saved in the web UI
        with pytest.raises(smtplib.SMTPSenderRefused):
            send(c)
        rig.set(allowed_networks=["127.0.0.0/8"])
        send(c)
    assert len(rig.items()) == 2


def test_a_settings_change_between_MAIL_FROM_and_DATA_refuses_at_DATA_and_queues_nothing(rig):
    """The settings are read on every command, so a change can land in the middle of one conversation. The message must then be refused at
    DATA (the last step), never accepted under the old rule."""
    with rig.client() as c:
        c.ehlo()
        assert c.mail("scan@contoso.com")[0] == 250
        assert c.rcpt("bob@example.org")[0] == 250
        rig.set(allowed_networks=["10.0.0.0/8"])                      # the operator saves new settings now
        code, msg = c.data(raw())
    assert code == 554 and b"Relay access denied" in msg and rig.items() == []


def test_refusals_are_counted_always_but_logged_once_per_client_and_reason(rig, caplog):
    rig.set(allowed_networks=[])
    with caplog.at_level(logging.WARNING, logger="smtp-relay"):
        for _ in range(4):
            with rig.client() as c:
                with pytest.raises(smtplib.SMTPSenderRefused):
                    send(c)
    assert rig.counters.refused["network not allowed"] == 4
    assert len([r for r in caplog.records if "network not allowed" in r.getMessage()]) == 1


def test_refusal_log_forgets_after_its_interval_and_stays_bounded():
    now = {"t": 0.0}
    log = smtpd.RefusalLog(every=60, limit=3, clock=lambda: now["t"])
    assert log.should_log("1.1.1.1", "a") and not log.should_log("1.1.1.1", "a")
    assert log.should_log("1.1.1.1", "b") and log.should_log("2.2.2.2", "a")
    now["t"] = 61
    assert log.should_log("1.1.1.1", "a")
    for i in range(50):
        log.should_log(f"9.9.9.{i}", "x")
    assert len(log._seen) <= 3


# ------------------------------------------------------------------ not ready, TLS, size, recipients

def test_when_the_relay_is_not_configured_it_asks_clients_to_try_later_instead_of_taking_mail(rig):
    rig.set(ready=False)
    with rig.client() as c:
        with pytest.raises(smtplib.SMTPSenderRefused) as e:
            send(c)
    assert e.value.smtp_code == 451 and rig.items() == []                               # a 4xx: the device keeps the mail and retries


def test_require_tls_refuses_mail_before_starttls_and_accepts_it_after(rl_ctx, tmp_path):
    crt, key = make_pair(tmp_path / "tls", cn="uapp.test")
    ctx = smtpd.make_tls_context(crt, key)
    assert ctx is not None
    r = Rig(rl_ctx, tls=ctx)
    try:
        r.set(require_tls=True)
        with r.client() as c:
            c.ehlo()
            assert "starttls" in c.esmtp_features
            with pytest.raises(smtplib.SMTPSenderRefused) as e:
                send(c)
            assert e.value.smtp_code == 530
            c.starttls(context=ssl._create_unverified_context())
            send(c)
        (item,) = r.items()
        c2 = spool.connect(rl_ctx)
        assert b"with ESMTPS id" in spool.get(c2, item["id"])["mime"]                   # the Received header records TLS
    finally:
        r.close()


def test_starttls_is_not_offered_without_a_certificate(rig):
    with rig.client() as c:
        c.ehlo()
        assert "starttls" not in c.esmtp_features


def test_an_oversize_declared_size_is_refused_before_the_data_is_sent(rig):
    rig.set(max_message_mb=1)
    with rig.client() as c:
        c.ehlo()
        code, msg = c.docmd("MAIL FROM:<scan@contoso.com> SIZE=5000000")
    assert code == 552 and b"1 MB" in msg and rig.items() == []


def test_an_oversize_message_is_refused_even_if_it_lied_about_its_size(rig):
    rig.set(max_message_mb=1)
    with rig.client() as c:
        c.ehlo()
        assert c.docmd("MAIL FROM:<scan@contoso.com>")[0] == 250             # no SIZE= given, so nothing to refuse yet
        assert c.rcpt("bob@example.org")[0] == 250
        code, msg = c.data(raw(body=("x" * 78 + "\r\n") * 27000))             # ~2 MB in ordinary-length lines
    assert code == 552 and b"1 MB" in msg and rig.items() == []


def test_too_many_recipients_is_a_temporary_failure_at_RCPT(rig):
    rig.set(max_recipients=3)
    with rig.client() as c:
        c.ehlo()
        c.mail("scan@contoso.com")
        for i in range(3):
            assert c.rcpt(f"u{i}@example.org")[0] == 250
        code, _ = c.rcpt("u9@example.org")
    assert code == 452


def test_an_invalid_recipient_address_is_refused(rig):
    with rig.client() as c:
        c.ehlo()
        c.mail("scan@contoso.com")
        for bad in ("not-an-address", "a@b", "x@@y.com"):
            assert c.rcpt(bad)[0] in (501, 553), bad
        assert c.rcpt("fine@example.org")[0] == 250


def test_recipients_outside_the_allowed_domains_are_refused_at_RCPT(rig):
    rig.set(allowed_recipient_domains=["example.org"])
    with rig.client() as c:
        c.ehlo()
        c.mail("scan@contoso.com")
        assert c.rcpt("ok@example.org")[0] == 250
        code, msg = c.rcpt("x@evil.com")
    assert code == 550 and b"evil.com" in msg and rig.counters.refused["recipient domain not allowed"] == 1


# ------------------------------------------------------------------ the sender policy, end to end

def test_a_sender_that_is_not_allowed_is_refused_after_DATA_with_550(rig):
    rig.set(allowed_senders=["@printers.contoso.com"])
    with rig.client() as c:
        with pytest.raises(smtplib.SMTPDataError) as e:
            send(c, frm="ceo@contoso.com")
    assert e.value.smtp_code == 550 and b"ceo@contoso.com" in e.value.smtp_error and rig.items() == []


def test_the_rewrite_policy_queues_the_message_as_the_relay_mailbox(rig):
    rig.set(sender_policy="rewrite")
    with rig.client() as c:
        send(c, frm="scanner@corp.local")
    (item,) = rig.items()
    assert item["mailbox"] == "relay@contoso.com" and item["envelope_from"] == "scanner@corp.local"
    mime = spool.get(spool.connect(rig.ctx), item["id"])["mime"]
    assert b"Reply-To: scanner@corp.local" in mime and b"From: scanner <relay@contoso.com>" in mime
    assert b"\r\nFrom: scanner@corp.local" not in mime and b"X-Original-From: scanner@corp.local" in mime


# ------------------------------------------------------------------ the queue's promises

def test_a_full_queue_is_a_temporary_failure_not_an_accept(rig, monkeypatch):
    monkeypatch.setattr(spool, "room", lambda conn, **k: False)
    with rig.client() as c:
        with pytest.raises(smtplib.SMTPSenderRefused) as e:
            send(c)
    assert e.value.smtp_code == 452 and rig.counters.refused == {"queue full": 1}


def test_a_message_that_could_not_be_saved_is_never_acknowledged(rig, monkeypatch):
    def boom(*a, **k):
        raise spool.SpoolError("disk full")
    monkeypatch.setattr(spool, "enqueue", boom)
    with rig.client() as c:
        with pytest.raises(smtplib.SMTPDataError) as e:
            send(c)
    assert e.value.smtp_code == 451 and rig.counters.accepted == 0 and rig.items() == []


def test_a_message_refused_after_data_leaves_nothing_behind(rig):
    rig.set(allowed_recipient_domains=[], max_recipients=50, allowed_senders=[])         # only the relay mailbox may send
    with rig.client() as c:
        with pytest.raises(smtplib.SMTPDataError):
            send(c, frm="scan@contoso.com")
    assert rig.items() == []


# ------------------------------------------------------------------ the listener itself

def test_the_banner_and_hostname(rig):
    with socket.create_connection(("127.0.0.1", rig.port), timeout=5) as s:
        banner = s.recv(200).decode()
    assert banner.startswith("220 uapp.test ") and smtpd.IDENT in banner


def test_listening_on_a_port_that_is_taken_is_an_oserror_with_a_message(rig):
    with pytest.raises(OSError):
        smtpd.start(smtpd.RelayHandler(rig.ctx, lambda: rig.rt), "127.0.0.1", rig.port)


def test_tls_context_helpers(tmp_path):
    crt, key = make_pair(tmp_path / "a", cn="a.test")
    crt2, key2 = make_pair(tmp_path / "b", cn="b.test")
    assert smtpd.make_tls_context(str(tmp_path / "nope.crt"), key) is None
    ctx = smtpd.make_tls_context(crt, key)
    assert smtpd.reload_tls(ctx, crt2, key2) is True and smtpd.reload_tls(ctx, crt, key2) is False     # a mismatched pair is refused
