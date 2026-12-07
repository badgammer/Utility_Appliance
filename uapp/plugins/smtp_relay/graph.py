"""
Sending one prepared message through Microsoft Graph (POST /users/{mailbox}/sendMail, MIME format) and deciding what
the answer means. The credentials are the Microsoft 365 app registration entered once on the core Notifications page,
shared with the appliance's own alert emails.

EVERY outcome is one of four kinds, and the delivery loop does something different for each:

  sent       Microsoft accepted it (HTTP 202).
  retry      Not this message's fault and probably temporary: throttling (429), a Microsoft or network problem (5xx,
             timeouts, no connection). Try again later, honouring Retry-After.
  permanent  Microsoft refused THIS message and trying again will not change that: the mailbox does not exist, the app
             may not send as it, the message is malformed or too large. It is failed, kept, and reported.
  auth       Microsoft refused the app's own credentials (wrong or expired client secret, app deleted, no consent). That
             says nothing about any message, so messages are NOT failed for it: they wait, and one alert is raised. An
             expired client secret is the most likely way this relay stops working one day, so it gets its own alert.

Microsoft's mailbox limits matter here: one mailbox may send 30 messages a minute and 10,000 recipients a day, and Graph
allows 4 concurrent requests for one app and mailbox (https://learn.microsoft.com/graph/throttling-limits). The relay
therefore sends one message at a time and below a configurable rate.

The two base URLs can be overridden with UAPP_GRAPH_URL / UAPP_LOGIN_URL for tests (https, or http to loopback only).
"""
import os
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from urllib.parse import quote

import requests

from uapp.plugins.smtp_relay import mime

LOGIN_URL = "https://login.microsoftonline.com"
GRAPH_URL = "https://graph.microsoft.com"
TIMEOUT_TOKEN = (10, 20)
TIMEOUT_SEND = (10, 120)
TOKEN_MARGIN = 120            # refresh this many seconds before the token expires
MAX_RETRY_AFTER = 3600


@dataclass
class Outcome:
    kind: str                 # sent | retry | permanent | auth
    code: int = None          # HTTP status when there was one
    detail: str = ""
    retry_after: float = None  # seconds Microsoft asked us to wait, if it did

    @property
    def ok(self) -> bool:
        return self.kind == "sent"


def _base(env: str, default: str) -> str:
    v = (os.environ.get(env) or "").strip().rstrip("/")
    if v.startswith("https://") or v.startswith("http://127.0.0.1") or v.startswith("http://localhost"):
        return v
    return default


def parse_retry_after(value, now: float = None):
    """Seconds from a Retry-After header (a number of seconds or an HTTP date), clamped, or None."""
    if value is None:
        return None
    text = str(value).strip()
    try:
        secs = float(text)
    except ValueError:
        try:
            secs = parsedate_to_datetime(text).timestamp() - (time.time() if now is None else now)
        except (TypeError, ValueError):
            return None
    return max(1.0, min(secs, float(MAX_RETRY_AFTER)))


def _error_text(resp) -> str:
    """'ErrorAccessDenied: Access is denied.' from a Graph error body, else a short piece of the raw text."""
    try:
        err = resp.json().get("error", {})
        if isinstance(err, dict) and (err.get("code") or err.get("message")):
            return f"{err.get('code', '')}: {err.get('message', '')}".strip(": ")[:300]
        if isinstance(err, str):
            return (err + ": " + str(resp.json().get("error_description", "")).splitlines()[0])[:300]
    except (ValueError, AttributeError, IndexError):
        pass
    return (getattr(resp, "text", "") or "")[:200].strip()


class GraphClient:
    def __init__(self, credentials, *, http=None, clock=time.time, login_url: str = None, graph_url: str = None):
        """`credentials` is a function returning {'tenant_id', 'client_id', 'client_secret'} (or None), called for
        every token request so that a secret changed on the Notifications page is picked up without a restart."""
        self.credentials = credentials
        self.http = http or requests.Session()
        self.clock = clock
        self.login_url = (login_url or _base("UAPP_LOGIN_URL", LOGIN_URL)).rstrip("/")
        self.graph_url = (graph_url or _base("UAPP_GRAPH_URL", GRAPH_URL)).rstrip("/")
        self._token, self._expires = None, 0.0
        self._fingerprint = None

    # ------------------------------------------------------------------ token
    def _creds(self):
        c = self.credentials() or {}
        if not ((c.get("tenant_id") or "").strip() and (c.get("client_id") or "").strip() and c.get("client_secret")):
            return None
        return c

    def token(self, force: bool = False) -> tuple:
        """(token, None) or (None, Outcome) when no token can be had."""
        c = self._creds()
        if c is None:
            return None, Outcome("auth", None, "The Microsoft 365 app credentials are not set. Enter the tenant ID, "
                                 "client ID and client secret on the Notifications page.")
        fp = (c["tenant_id"], c["client_id"], c["client_secret"])
        if fp != self._fingerprint:
            self._token, self._expires, self._fingerprint = None, 0.0, fp          # credentials changed: forget the token
        if not force and self._token and self.clock() < self._expires:
            return self._token, None
        url = f"{self.login_url}/{quote(c['tenant_id'].strip(), safe='')}/oauth2/v2.0/token"
        try:
            r = self.http.post(url, data={"grant_type": "client_credentials", "client_id": c["client_id"].strip(),
                                          "client_secret": c["client_secret"],
                                          "scope": "https://graph.microsoft.com/.default"}, timeout=TIMEOUT_TOKEN)
        except requests.RequestException as exc:
            return None, Outcome("retry", None, f"Could not reach Microsoft sign-in: {type(exc).__name__}")
        if r.status_code == 200:
            try:
                body = r.json()
                token = body["access_token"]
                ttl = float(body.get("expires_in", 3600))
            except (ValueError, KeyError, TypeError):
                return None, Outcome("retry", 200, "Microsoft sign-in returned no access token.")
            self._token, self._expires = token, self.clock() + max(60.0, ttl - TOKEN_MARGIN)
            return token, None
        detail = _error_text(r)
        if r.status_code in (400, 401, 403):
            return None, Outcome("auth", r.status_code, f"Microsoft sign-in rejected the app credentials: {detail}")
        return None, Outcome("retry", r.status_code, f"Microsoft sign-in failed (HTTP {r.status_code}): {detail}",
                             parse_retry_after(r.headers.get("Retry-After"), self.clock()))

    # ------------------------------------------------------------------ sending
    def send(self, mailbox: str, mime_bytes: bytes) -> Outcome:
        for attempt in (1, 2):
            token, bad = self.token(force=attempt == 2)
            if bad is not None:
                return bad
            url = f"{self.graph_url}/v1.0/users/{quote(mailbox, safe='@')}/sendMail"
            try:
                r = self.http.post(url, data=mime.graph_body(mime_bytes), timeout=TIMEOUT_SEND,
                                   headers={"Authorization": f"Bearer {token}", "Content-Type": "text/plain"})
            except requests.RequestException as exc:
                return Outcome("retry", None, f"Could not reach Microsoft Graph: {type(exc).__name__}")
            code = r.status_code
            if code == 401 and attempt == 1:
                continue                                  # the cached token may have been revoked: get a fresh one, once
            return self._classify(r, mailbox)
        return Outcome("auth", 401, "Microsoft Graph rejected a freshly issued token.")      # not reached

    def _classify(self, r, mailbox: str) -> Outcome:
        code, detail = r.status_code, _error_text(r)
        if code == 202:
            return Outcome("sent", 202)
        if code == 401:
            return Outcome("auth", 401, f"Microsoft Graph rejected the app's token: {detail}")
        if code == 403:
            return Outcome("permanent", 403, f"The app may not send as {mailbox} ({detail}). Check the Microsoft 365 "
                           "permission or RBAC scope covers this mailbox.")
        if code == 404:
            return Outcome("permanent", 404, f"The mailbox {mailbox} was not found ({detail}). Check the sender address.")
        if code in (408, 429, 500, 502, 503, 504):
            return Outcome("retry", code, f"Microsoft Graph said HTTP {code}: {detail}",
                           parse_retry_after(r.headers.get("Retry-After"), self.clock()))
        return Outcome("permanent", code, f"Microsoft Graph refused the message (HTTP {code}): {detail}")
