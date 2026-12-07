"""smtp-relay Graph client, against a real HTTP server standing in for Microsoft sign-in and Graph."""
import base64
import time

import pytest

from uapp.plugins.smtp_relay import graph
from fakegraph import FakeGraph
from relayhelp import prep, raw

MIME = prep(raw()).copies[0].mime


@pytest.fixture
def fg():
    g = FakeGraph()
    yield g
    g.close()


def client(fg, creds=None, clock=time.time):
    return graph.GraphClient(lambda: creds if creds is not None else fg.credentials(), login_url=fg.url, graph_url=fg.url, clock=clock)


# ------------------------------------------------------------------ the request itself

def test_a_message_is_posted_as_base64_text_plain_to_the_mailbox_url(fg):
    out = client(fg).send("scan@contoso.com", MIME)
    assert out.ok and (out.kind, out.code) == ("sent", 202)
    (req,) = fg.requests
    assert req["mailbox"] == "scan@contoso.com" and req["content_type"] == "text/plain" and req["auth"] == "Bearer tok-1"
    assert base64.b64decode(req["raw"]) == MIME and fg.sent[0].mime == MIME
    form = fg.token_requests[0]
    assert (form["grant_type"], form["scope"], form["client_id"]) == ("client_credentials", "https://graph.microsoft.com/.default", "client-guid")


def test_the_mailbox_is_url_encoded_and_the_tenant_too(fg):
    fg.tenant = "ten ant"
    c = client(fg, {"tenant_id": "ten ant", "client_id": "client-guid", "client_secret": "s3cret"})
    assert c.send("odd+name@contoso.com", MIME).ok and fg.requests[0]["mailbox"] == "odd+name@contoso.com"


# ------------------------------------------------------------------ the token

def test_the_token_is_reused_until_it_is_about_to_expire(fg):
    t = {"now": 1000.0}
    c = client(fg, clock=lambda: t["now"])
    fg.token_ttl = 3600
    for _ in range(3):
        assert c.send("a@contoso.com", MIME).ok
    assert len(fg.token_requests) == 1                                       # one sign-in for three messages
    t["now"] += 3600 - graph.TOKEN_MARGIN - 1
    assert c.send("a@contoso.com", MIME).ok and len(fg.token_requests) == 1
    t["now"] += 5                                                            # now inside the safety margin
    assert c.send("a@contoso.com", MIME).ok and len(fg.token_requests) == 2


def test_changing_the_secret_takes_effect_without_a_restart(fg):
    creds = dict(fg.credentials())
    c = graph.GraphClient(lambda: creds, login_url=fg.url, graph_url=fg.url)
    assert c.send("a@contoso.com", MIME).ok
    creds["client_secret"] = "wrong"
    out = c.send("a@contoso.com", MIME)
    assert out.kind == "auth" and len(fg.token_requests) == 2               # the cached token was dropped, not reused
    creds["client_secret"] = "s3cret"
    assert c.send("a@contoso.com", MIME).ok


def test_a_revoked_token_is_replaced_once_and_the_send_succeeds(fg):
    c = client(fg)
    assert c.send("a@contoso.com", MIME).ok
    fg.issued.append("newer-token")                                         # the server now only honours a different token
    fg.issued.append("tok-2")
    assert c.send("a@contoso.com", MIME).ok and len(fg.token_requests) == 2


def test_a_token_that_keeps_being_refused_is_an_auth_problem_not_a_failed_message(fg):
    fg.script = [401, 401]
    out = client(fg).send("a@contoso.com", MIME)
    assert out.kind == "auth" and out.code == 401


@pytest.mark.parametrize("creds", [None, {}, {"tenant_id": "t", "client_id": "", "client_secret": "s"},
                                   {"tenant_id": "t", "client_id": "c", "client_secret": ""}])
def test_unset_credentials_are_an_auth_problem_with_instructions(fg, creds):
    out = graph.GraphClient(lambda: creds, login_url=fg.url, graph_url=fg.url).send("a@contoso.com", MIME)
    assert out.kind == "auth" and "Notifications page" in out.detail and fg.token_requests == []


def test_a_wrong_secret_is_an_auth_problem_with_microsofts_own_words(fg):
    fg.token_mode = "bad_secret"
    out = client(fg).send("a@contoso.com", MIME)
    assert out.kind == "auth" and out.code == 401 and "AADSTS7000215" in out.detail and "\r" not in out.detail
    assert "s3cret" not in out.detail                                        # the secret is never echoed


def test_sign_in_being_down_is_temporary_not_an_auth_problem(fg):
    fg.token_mode = "down"
    out = client(fg).send("a@contoso.com", MIME)
    assert out.kind == "retry" and out.code == 503 and fg.requests == []


def test_a_malformed_token_response_is_temporary(fg):
    class R:
        status_code = 200
        headers = {}
        text = "{}"
        def json(self):
            return {}
    c = graph.GraphClient(fg.credentials, http=type("H", (), {"post": staticmethod(lambda *a, **k: R())})())
    assert c.send("a@contoso.com", MIME).kind == "retry"


# ------------------------------------------------------------------ the answer to the send

@pytest.mark.parametrize("status,kind,needle", [
    (403, "permanent", "may not send as"), (404, "permanent", "was not found"), (400, "permanent", "ErrorInvalidRecipients"),
    (413, "permanent", "too large"), (429, "retry", "MailboxConcurrency"), (503, "retry", "ServiceUnavailable"),
])
def test_status_to_outcome(fg, status, kind, needle):
    fg.script = [status]
    out = client(fg).send("a@contoso.com", MIME)
    assert out.kind == kind and out.code == status and needle in out.detail


def test_retry_after_is_honoured(fg):
    fg.script = [429]
    fg.retry_after = "42"
    assert client(fg).send("a@contoso.com", MIME).retry_after == 42.0


@pytest.mark.parametrize("value,expected", [("7", 7.0), ("0", 1.0), ("99999", 3600.0), ("-5", 1.0), ("abc", None), (None, None), ("2.5", 2.5)])
def test_parse_retry_after(value, expected):
    assert graph.parse_retry_after(value) == expected


def test_retry_after_as_an_http_date():
    now = 1_700_000_000.0
    assert graph.parse_retry_after("Tue, 14 Nov 2023 22:14:00 GMT", now) == 40.0        # now is 22:13:20 UTC: 40 seconds on
    assert graph.parse_retry_after("Mon, 01 Jan 2001 00:00:00 GMT", now) == 1.0         # in the past: wait a second


def test_an_unreachable_graph_is_temporary(fg):
    c = client(fg)
    assert c.send("a@contoso.com", MIME).ok
    fg.close()
    out = c.send("a@contoso.com", MIME)
    assert out.kind == "retry" and out.code is None and "Could not reach Microsoft Graph" in out.detail


def test_mailbox_in_an_error_text_but_never_the_token(fg):
    fg.deny = {"ceo@contoso.com": 403}
    out = client(fg).send("ceo@contoso.com", MIME)
    assert "ceo@contoso.com" in out.detail and "tok-" not in out.detail


# ------------------------------------------------------------------ test hooks cannot be abused

def test_base_url_overrides_are_https_or_loopback_only(monkeypatch):
    monkeypatch.setenv("UAPP_GRAPH_URL", "http://evil.example.com")
    assert graph._base("UAPP_GRAPH_URL", graph.GRAPH_URL) == graph.GRAPH_URL
    monkeypatch.setenv("UAPP_GRAPH_URL", "http://127.0.0.1:9/")
    assert graph._base("UAPP_GRAPH_URL", graph.GRAPH_URL) == "http://127.0.0.1:9"
    monkeypatch.setenv("UAPP_GRAPH_URL", "https://graph.example.us")
    assert graph._base("UAPP_GRAPH_URL", graph.GRAPH_URL) == "https://graph.example.us"
    monkeypatch.delenv("UAPP_GRAPH_URL")
    assert graph._base("UAPP_GRAPH_URL", graph.GRAPH_URL) == graph.GRAPH_URL
