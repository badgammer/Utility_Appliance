"""
Tests for the core email service (uapp.core.notifications): form handling, validation, SMTP and
Microsoft Graph transports, the plugin event registry, rate limiting and the never-raise guarantee.

No external network: SMTP talks to a tiny in-process server (plain, STARTTLS, implicit TLS, AUTH
PLAIN) and Microsoft Graph is faked.
"""
import json
import os
import socket

import pytest

from uapp.core import notifications as n
from fakes import FakeGraph, Form, _m365_settings, _smtp_settings, FakeSMTP

EVENTS = {
    "boom": {"label": "Something broke", "subject": "Boom", "default": True, "min_hours": 6},
    "ok": {"label": "Something fine", "subject": "Fine", "default": False},
}


@pytest.fixture
def registry():
    n.register_events("demo", EVENTS, plugin_name="Demo plugin")
    yield
    n.reset_registry()


@pytest.fixture
def smtpd(tmp_path):
    srv = FakeSMTP(tmp_path)
    yield srv
    srv.close()


# ------------------------------------------------------------------ registry

def test_registry_reads_plugin_manifests():
    ev = n.events()
    assert "pa-acme.renewal_failed" in ev and len(
        [k for k in ev if k.startswith("pa-acme.")]) == 6
    meta = ev["pa-acme.renewal_failed"]
    assert meta["subject"] == "Renewal FAILED" and meta["default"] is True and meta["min_hours"] == 6


def test_defaults_come_from_registry(registry):
    s = n.default_settings()
    assert s["events"]["demo.boom"] is True and s["events"]["demo.ok"] is False
    assert s["events"]["pa-acme.deploy_success"] is False      # success mails are opt-in


def test_ui_events_only_lists_enabled_plugins(registry):
    groups = {pid: evs for pid, _name, evs in n.ui_events()}
    assert "demo" in groups                                   # registered in-process counts as shown
    assert "pa-acme" not in groups                            # discovered but not enabled
    assert set(groups["demo"]) == {"demo.boom", "demo.ok"}


# ------------------------------------------------------------------ form / validation

def test_parse_recipients():
    ok, bad = n.parse_recipients("a@x.com, B@y.org;c@z.net\nA@X.com  not-an-email, d@@e.com")
    assert ok == ["a@x.com", "B@y.org", "c@z.net"]          # de-duplicated case-insensitively
    assert bad == ["not-an-email", "d@@e.com"]
    assert n.parse_recipients(["a@x.com", "a@x.com"]) == (["a@x.com"], [])
    assert n.parse_recipients("") == ([], [])


def test_settings_from_form_keeps_secrets_and_checkboxes(registry):
    existing = n.default_settings()
    existing["smtp"].update(host="old", password="s3cret")
    existing["m365"]["client_secret"] = "graph-secret"
    form = Form(enabled="on", transport="m365", from_address=" alerts@contoso.com ", recipients="a@x.com, b@y.com",
                m365_tenant_id="t", m365_client_id="c", m365_client_secret="",     # blank -> keep stored
                smtp_host="mail.x.com", smtp_port="99999", smtp_security="bogus", smtp_password="",
                event_demo_boom="on")
    form["event_demo.boom"] = form.pop("event_demo_boom")
    s = n.settings_from_form(form, existing)
    assert s["enabled"] is True and s["transport"] == "m365"
    assert s["from_address"] == "alerts@contoso.com"
    assert s["recipients"] == ["a@x.com", "b@y.com"]
    assert s["m365"]["client_secret"] == "graph-secret"          # preserved
    assert s["smtp"]["password"] == "s3cret"                     # preserved
    assert s["smtp"]["port"] == 65535 and s["smtp"]["security"] == "starttls"   # clamped / defaulted
    assert s["events"]["demo.boom"] is True and s["events"]["demo.ok"] is False  # ticked / unticked
    s2 = n.settings_from_form(Form(m365_client_secret="new", transport="m365"), existing)
    assert s2["m365"]["client_secret"] == "new"                  # a NEW secret replaces the stored one
    assert n.settings_from_form(Form(transport="inherit"), existing)["transport"] == "smtp"   # no MSP value any more


def test_events_of_plugins_not_shown_keep_their_saved_value():
    # pa-acme is discovered but not enabled, so its events are not on the page: saving the page must not flip them.
    existing = n.default_settings()
    existing["events"]["pa-acme.deploy_success"] = True
    s = n.settings_from_form(Form(), existing)
    assert s["events"]["pa-acme.deploy_success"] is True


def test_validate():
    s = n.default_settings()
    assert n.validate(s) == []                                   # disabled + empty is fine
    s["enabled"] = True
    errs = n.validate(s)
    assert any("recipient" in e for e in errs) and any("SMTP server" in e for e in errs)
    s.update(recipients=["a@x.com", "oops"], from_address="alerts@x.com")
    s["smtp"]["host"] = "mail"
    assert n.validate(s) == ["Not valid email addresses: oops"]
    s["recipients"] = ["a@x.com"]
    s["smtp"]["username"] = "u"
    assert any("password" in e for e in n.validate(s))
    s["transport"] = "m365"
    assert len([e for e in n.validate(s) if "required" in e]) == 3
    s["transport"] = "inherit"
    assert any("Unknown delivery method" in e for e in n.validate(s))


def test_settings_roundtrip_through_core_yaml(tmp_path):
    s = n.default_settings()
    s.update(enabled=True, recipients=["ops@x.com"], from_address="a@b.co")
    n.save_settings(s)
    assert oct(os.stat(os.path.join(os.environ["UAPP_ETC"], "core.yaml")).st_mode & 0o777) == "0o600"
    assert n.load_settings()["recipients"] == ["ops@x.com"]


# ------------------------------------------------------------------ SMTP

def test_smtp_plain_send_and_headers(smtpd):
    s = _smtp_settings(smtpd.port)
    n.send_message(s, "Hello\r\nBcc: evil@x.com", "body text")      # header injection attempt
    (rcpts, msg, authed), = smtpd.messages
    assert rcpts == ["ops@x.com", "oncall@x.com"] and not authed
    assert msg["Subject"] == "Hello Bcc: evil@x.com" and msg["Bcc"] is None
    assert "ACME" in msg["From"] and "alerts@appliance.test" in msg["From"]
    assert msg.get_payload().strip() == "body text"


def test_smtp_starttls_and_login(smtpd):
    s = _smtp_settings(smtpd.port, security="starttls", username="u", password="p")
    assert "authenticated" in n.test_connection(s)
    n.send_message(s, "s", "b")
    assert smtpd.messages[-1][2] is True and smtpd.logins


def test_smtp_bad_password_is_clear(smtpd):
    s = _smtp_settings(smtpd.port, security="starttls", username="u", password="WRONG")
    with pytest.raises(n.NotificationError, match="login rejected"):
        n.test_connection(s)


def test_smtp_tls_verification_is_enforced(smtpd):
    s = _smtp_settings(smtpd.port, security="starttls", verify_tls=True)   # self-signed cert must be rejected
    with pytest.raises(n.NotificationError, match="Could not connect"):
        n.test_connection(s)


def test_smtp_implicit_tls(tmp_path):
    srv = FakeSMTP(tmp_path, implicit_tls=True)
    try:
        n.send_message(_smtp_settings(srv.port, security="ssl"), "s", "b")
        assert len(srv.messages) == 1
    finally:
        srv.close()


def test_smtp_unreachable_is_clear():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(n.NotificationError, match="Could not connect to SMTP server"):
        n.test_connection(_smtp_settings(port))


# ------------------------------------------------------------------ Microsoft 365 / Graph

def test_graph_send_request_shape(monkeypatch):
    g = FakeGraph()
    monkeypatch.setattr(n.requests, "post", g.post)
    n.send_message(_m365_settings(), "Subj", "Body", ["ops@x.com", "b@y.com"])
    (turl, tdata, _, _), (surl, _, payload, headers) = g.calls
    assert turl == "https://login.microsoftonline.com/tenant-guid/oauth2/v2.0/token"
    assert tdata["grant_type"] == "client_credentials" and tdata["scope"] == "https://graph.microsoft.com/.default"
    assert surl == "https://graph.microsoft.com/v1.0/users/acme-alerts@contoso.com/sendMail"
    assert headers["Authorization"].startswith("Bearer ")
    assert payload["saveToSentItems"] is False
    msg = payload["message"]
    assert msg["subject"] == "Subj" and msg["body"] == {"contentType": "Text", "content": "Body"}
    assert [r["emailAddress"]["address"] for r in msg["toRecipients"]] == ["ops@x.com", "b@y.com"]


def test_graph_bad_secret_message(monkeypatch):
    monkeypatch.setattr(n.requests, "post", FakeGraph(token_status=401).post)
    with pytest.raises(n.NotificationError, match="Invalid client secret"):
        n.test_connection(_m365_settings())


@pytest.mark.parametrize("status,code,expect", [
    (403, "ErrorAccessDenied", "not allowed to send as this mailbox"),
    (404, "ErrorInvalidUser", "was not found"),
    (400, "BadRequest", "BadRequest"),
])
def test_graph_send_errors(monkeypatch, status, code, expect):
    g = FakeGraph(send_status=status, send_error={"error": {"code": code, "message": "nope"}})
    monkeypatch.setattr(n.requests, "post", g.post)
    with pytest.raises(n.NotificationError, match=expect):
        n.send_message(_m365_settings(), "s", "b", ["ops@x.com"])


def test_graph_role_check_is_advisory_not_blocking(monkeypatch):
    # RBAC-for-Applications setups have NO Mail.Send role in the token; that must not block sending.
    monkeypatch.setattr(n.requests, "post", FakeGraph(roles=()).post)
    msg = n.test_connection(_m365_settings())
    assert "RBAC for Applications" in msg
    n.send_message(_m365_settings(), "s", "b", ["ops@x.com"])            # still sends
    monkeypatch.setattr(n.requests, "post", FakeGraph(roles=("Mail.Send",)).post)
    assert "RBAC" not in n.test_connection(_m365_settings())


# ------------------------------------------------------------------ events, rate limiting, never-raise

@pytest.fixture
def sent(monkeypatch):
    box = []
    monkeypatch.setattr(n, "send_message", lambda s, subj, body, to=None: box.append((subj, body, list(to))))
    return box


def _enable(**over):
    s = n.default_settings()
    s.update(enabled=True, recipients=["ops@x.com"], subject_prefix="[UAPP]", from_address="a@b.co")
    s["smtp"]["host"] = "h"
    s.update(over)
    n.save_settings(s)


def test_notify_event_disabled_unknown_or_unconfigured_never_raises(registry, sent):
    assert n.notify_event("demo.boom", "a.com", "x") is False        # no core.yaml at all
    _enable(enabled=False)
    assert n.notify_event("demo.boom", "a.com") is False
    _enable()
    assert n.notify_event("not.an-event") is False
    assert sent == []


def test_notify_event_sends_and_rate_limits(registry, sent):
    _enable()
    assert n.notify_event("demo.boom", "a.example.com", "TXT add failed", label="site-1")
    subj, body, to = sent[0]
    assert subj == "[UAPP] site-1: Boom - a.example.com" and to == ["ops@x.com"]
    assert "TXT add failed" in body and "Item: a.example.com" in body
    assert n.notify_event("demo.boom", "a.example.com") is False       # within 6h -> suppressed
    assert n.notify_event("demo.boom", "b.example.com") is True        # a different key is separate
    assert n.notify_event("demo.ok", "a.example.com") is False         # event off by default
    state_file = n.paths.notify_state_file()
    st = json.load(open(state_file))
    st["demo.boom:a.example.com"] -= 7 * 3600                          # age it past the limit
    json.dump(st, open(state_file, "w"))
    assert n.notify_event("demo.boom", "a.example.com") is True


def test_failed_send_is_not_recorded_and_not_raised(registry, monkeypatch):
    _enable()
    monkeypatch.setattr(n, "send_message", lambda *a, **k: (_ for _ in ()).throw(n.NotificationError("boom")))
    assert n.notify_event("demo.boom", "a.com") is False
    box = []
    monkeypatch.setattr(n, "send_message", lambda s, subj, body, to=None: box.append(subj))
    assert n.notify_event("demo.boom", "a.com") is True               # the retry is NOT blocked by the failure
    assert box


def test_state_file_survives_unwritable_location(registry, sent, monkeypatch):
    _enable()
    monkeypatch.setenv("UAPP_NOTIFY_STATE", "/proc/definitely/not/writable/state.json")
    assert n.notify_event("demo.boom", "a.com") is True               # still sends; just not rate-limited


def test_context_notify_namespaces_the_event(registry, sent):
    from uapp.core import plugin_manager as pm
    _enable()
    ctx = pm.context("pa-acme")
    n.register_events("pa-acme", {"renewal_failed": {"label": "x", "subject": "Renewal FAILED", "default": True}})
    assert ctx.notify("renewal_failed", "vpn.example.com", "detail") is True
    assert sent[0][0] == "[UAPP] Renewal FAILED - vpn.example.com"
