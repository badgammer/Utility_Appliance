#!/usr/bin/env python3
"""
Email alerting service for the utility appliance. This is a CORE service: plugins do not talk to
SMTP or Microsoft Graph themselves, they declare events in their manifest and call

    ctx.notify("renewal_failed", key="vpn.example.com", detail="...")

which lands in notify_event() below. One sender configuration (Notifications page / core.yaml)
serves every plugin.

Two delivery methods:
  smtp    Plain SMTP: STARTTLS (587), implicit TLS (465) or none (25, for an internal relay),
          optional username/password.
  m365    Microsoft 365 / Exchange Online over OAuth 2.0 using Microsoft Graph "sendMail" with the
          app-only client-credentials flow (tenant id + client id + client secret). No user
          sign-in, no redirect URI, no token refresh to babysit. Use this for Microsoft 365
          because Exchange Online is retiring Basic auth for SMTP AUTH.
          NOTE: the Mail.Send *application* permission allows sending as ANY mailbox in the
          tenant unless it is scoped. Scope the app to the single alert mailbox (Exchange Online
          RBAC for Applications). The Notifications page explains how.

Events are namespaced "<plugin-id>.<event>" (for example "pa-acme.renewal_failed") and come from
plugin manifests (see uapp.core.plugin_manager). Each event has a label, a subject line, a default
on/off value, a minimum number of hours between repeats of the same (event, key) alert, and an
optional key_label naming what the key is ("Domain", "Device"; default "Item").

Where settings live: the top-level `notifications:` block of core.yaml (mode 0600).

notify_event() NEVER raises: alerting must not be able to break a renewal, a deploy or a probe.
"""
import base64
import contextlib
import fcntl
import json
import logging
import os
import re
import smtplib
import socket
import ssl
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr
from urllib.parse import quote

import requests

from uapp.core import paths, yamlstore

log = logging.getLogger("notifications")

TIMEOUT = 20
STATE_KEEP_DAYS = 60

EMAIL_RE = re.compile(r"^[^@\s,;<>\"']+@[^@\s,;<>\"']+\.[^@\s,;<>\"']+$")


class NotificationError(Exception):
    """Raised when a message cannot be sent or settings are unusable."""


# --------------------------------------------------------------------------- event registry

_EXTRA_EVENTS = {}      # registered programmatically (tests, in-process plugins)
_CACHE = None


def register_events(plugin_id: str, events: dict, plugin_name: str = "") -> None:
    """Add events at runtime. Normally events come from manifests; this is for tests and tools."""
    global _CACHE
    for name, meta in (events or {}).items():
        _EXTRA_EVENTS[f"{plugin_id}.{name}"] = _normalize_event(plugin_id, plugin_name or plugin_id, name, meta)
    _CACHE = None


def reset_registry() -> None:
    global _CACHE
    _CACHE = None
    _EXTRA_EVENTS.clear()


def _normalize_event(plugin_id, plugin_name, name, meta) -> dict:
    meta = dict(meta or {})
    label = meta.get("label") or name.replace("_", " ").capitalize()
    return {
        "plugin": plugin_id,
        "plugin_name": plugin_name,
        "name": name,
        "label": label,
        "subject": meta.get("subject") or label,
        "key_label": meta.get("key_label") or "Item",
        "default": bool(meta.get("default", False)),
        "min_hours": float(meta.get("min_hours", 0) or 0),
    }


def events() -> dict:
    """Every known event, keyed '<plugin-id>.<name>', from all discovered plugin manifests."""
    global _CACHE
    if _CACHE is None:
        from uapp.core import plugin_manager  # lazy: plugin_manager imports this module's helpers
        reg = {}
        for m in plugin_manager.discover().values():
            for name, meta in m.events.items():
                reg[f"{m.id}.{name}"] = _normalize_event(m.id, m.name, name, meta)
        reg.update(_EXTRA_EVENTS)
        _CACHE = reg
    return _CACHE


def ui_events(enabled_only: bool = True) -> list:
    """[(plugin_id, plugin_name, {event_key: meta})] for the Notifications page, grouped by plugin.

    Only enabled plugins are listed (events registered in-process, e.g. by tests, always count)."""
    from uapp.core import plugin_manager
    visible = set(plugin_manager.enabled_ids()) | {m["plugin"] for m in _EXTRA_EVENTS.values()}
    groups = {}
    for key, meta in events().items():
        if enabled_only and meta["plugin"] not in visible:
            continue
        groups.setdefault((meta["plugin"], meta["plugin_name"]), {})[key] = meta
    return [(pid, pname, evs) for (pid, pname), evs in sorted(groups.items())]


# --------------------------------------------------------------------------- defaults / form handling

def default_settings() -> dict:
    return {
        "enabled": False,
        "transport": "smtp",
        "from_address": "",
        "from_name": "Utility Appliance",
        "recipients": [],
        "subject_prefix": "[UAPP]",
        "events": {k: v["default"] for k, v in events().items()},
        "smtp": {"host": "", "port": 587, "security": "starttls", "username": "", "password": "", "verify_tls": True},
        "m365": {"tenant_id": "", "client_id": "", "client_secret": ""},
    }


def get_config(cfg: dict) -> dict:
    """The notifications block of a loaded core.yaml, merged over defaults."""
    return _merge(default_settings(), (cfg or {}).get("notifications") or {})


def load_settings(config_path: str = None) -> dict:
    return get_config(yamlstore.load(config_path or paths.core_config(), {}))


def save_settings(settings: dict, config_path: str = None) -> None:
    path = config_path or paths.core_config()
    cfg = yamlstore.load(path, {})
    cfg["notifications"] = settings
    yamlstore.save(path, cfg)


def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in (over or {}).items():
        if isinstance(out.get(k), dict) and isinstance(v, dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def parse_recipients(text):
    """'a@x.com, b@y.com;c@z.com' (or a list) -> (valid list, invalid list). De-duplicated, order kept."""
    if isinstance(text, (list, tuple)):
        parts = [str(p) for p in text]
    else:
        parts = re.split(r"[,;\s]+", text or "")
    valid, invalid, seen = [], [], set()
    for p in parts:
        p = p.strip()
        if not p:
            continue
        if not EMAIL_RE.match(p):
            invalid.append(p)
        elif p.lower() not in seen:
            seen.add(p.lower())
            valid.append(p)
    return valid, invalid


def _to_int(value, default, lo, hi):
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))




def settings_from_form(form, existing: dict) -> dict:
    """
    Build a notifications settings dict from a submitted form (anything with .get(), like Flask's
    request.form). A blank secret field keeps the stored value -- secrets are never sent back to
    the browser. Events of plugins that are not currently shown on the page keep their saved value.
    """
    base = _merge(default_settings(), existing or {})
    s = _merge(default_settings(), {})
    s["enabled"] = form.get("enabled") == "on"
    transport = (form.get("transport") or base["transport"]).strip()
    s["transport"] = transport if transport in ("smtp", "m365") else "smtp"
    s["from_address"] = (form.get("from_address") or "").strip()
    s["from_name"] = (form.get("from_name") or "").strip()
    s["subject_prefix"] = (form.get("subject_prefix") or "").strip()
    valid, invalid = parse_recipients(form.get("recipients") or "")
    # Keep invalid tokens visible so validate() can report them instead of silently dropping.
    s["recipients"] = valid + invalid
    shown = {k for _pid, _pn, evs in ui_events() for k in evs}
    s["events"] = {}
    for key, meta in events().items():
        if key in shown:
            s["events"][key] = form.get(f"event_{key}") == "on"
        else:
            s["events"][key] = bool(base["events"].get(key, meta["default"]))
    smtp_old, m365_old = base["smtp"], base["m365"]
    s["smtp"] = {
        "host": (form.get("smtp_host") or "").strip(),
        "port": _to_int(form.get("smtp_port"), smtp_old["port"], 1, 65535),
        "security": (form.get("smtp_security") or smtp_old["security"]).strip(),
        "username": (form.get("smtp_username") or "").strip(),
        "password": form.get("smtp_password") or smtp_old.get("password", ""),
        "verify_tls": form.get("smtp_verify_tls") == "on",
    }
    if s["smtp"]["security"] not in ("starttls", "ssl", "none"):
        s["smtp"]["security"] = "starttls"
    s["m365"] = {
        "tenant_id": (form.get("m365_tenant_id") or "").strip(),
        "client_id": (form.get("m365_client_id") or "").strip(),
        "client_secret": form.get("m365_client_secret") or m365_old.get("client_secret", ""),
    }
    return s


def validate(s: dict, sender_only: bool = False) -> list:
    """List of human-readable problems; empty means OK to save. Disabled configs may be incomplete."""
    errors = []
    if not sender_only:
        valid, invalid = parse_recipients(s.get("recipients") or [])
        if invalid:
            errors.append("Not valid email addresses: " + ", ".join(invalid))
        if s.get("enabled") and not valid:
            errors.append("Add at least one recipient before enabling notifications.")
    if not s.get("enabled") and not sender_only:
        return errors
    t = s.get("transport")
    if t == "smtp":
        smtp = s.get("smtp", {})
        if not smtp.get("host"):
            errors.append("SMTP server is required.")
        if not EMAIL_RE.match(s.get("from_address") or ""):
            errors.append("A valid From address is required.")
        if smtp.get("username") and not smtp.get("password"):
            errors.append("An SMTP username was given but no password.")
    elif t == "m365":
        m = s.get("m365", {})
        for key, label in (("tenant_id", "Tenant ID"), ("client_id", "Application (client) ID"),
                           ("client_secret", "Client secret")):
            if not m.get(key):
                errors.append(f"{label} is required for Microsoft 365.")
        if not EMAIL_RE.match(s.get("from_address") or ""):
            errors.append("The sender mailbox (From address) must be a valid address for Microsoft 365.")
    else:
        errors.append(f"Unknown delivery method '{t}'.")
    return errors


# --------------------------------------------------------------------------- transports

def _clean_header(text: str) -> str:
    return re.sub(r"[\r\n]+", " ", text or "").strip()


def _build_message(s: dict, subject: str, body: str, recipients: list) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = _clean_header(subject)
    msg["From"] = formataddr((_clean_header(s.get("from_name") or ""), s["from_address"]))
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)
    return msg


def _smtp_connect(smtp: dict):
    host, port = smtp["host"], int(smtp.get("port") or 587)
    ctx = ssl.create_default_context()
    if not smtp.get("verify_tls", True):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    security = smtp.get("security", "starttls")
    try:
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=ctx)
            server.ehlo()
        else:
            server = smtplib.SMTP(host, port, timeout=TIMEOUT)
            server.ehlo()
            if security == "starttls":
                server.starttls(context=ctx)
                server.ehlo()
        if smtp.get("username"):
            server.login(smtp["username"], smtp.get("password", ""))
        return server
    except smtplib.SMTPAuthenticationError as exc:
        raise NotificationError(f"SMTP login rejected ({exc.smtp_code}). Check the username/password "
                                "(and that this account may use SMTP AUTH).") from exc
    except (smtplib.SMTPException, ssl.SSLError, OSError) as exc:
        raise NotificationError(f"Could not connect to SMTP server {host}:{port} ({security}): {exc}") from exc


def _send_smtp(s: dict, subject, body, recipients) -> None:
    server = _smtp_connect(s["smtp"])
    try:
        server.send_message(_build_message(s, subject, body, recipients))
    except smtplib.SMTPRecipientsRefused as exc:
        raise NotificationError(f"SMTP server refused the recipient(s): {exc}") from exc
    except smtplib.SMTPException as exc:
        raise NotificationError(f"SMTP send failed: {exc}") from exc
    finally:
        with contextlib.suppress(Exception):
            server.quit()


def _graph_token(m: dict) -> str:
    url = f"https://login.microsoftonline.com/{quote(m['tenant_id'].strip(), safe='')}/oauth2/v2.0/token"
    try:
        r = requests.post(url, data={
            "grant_type": "client_credentials",
            "client_id": m["client_id"].strip(),
            "client_secret": m["client_secret"],
            "scope": "https://graph.microsoft.com/.default",
        }, timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise NotificationError(f"Could not reach Microsoft sign-in: {exc}") from exc
    if not r.ok:
        try:
            err = r.json()
            detail = (err.get("error_description") or err.get("error") or r.text).splitlines()[0]
        except ValueError:
            detail = r.text[:200]
        raise NotificationError(f"Microsoft sign-in rejected the app credentials: {detail}")
    token = r.json().get("access_token")
    if not token:
        raise NotificationError("Microsoft sign-in returned no access token.")
    return token


def _token_roles(token: str):
    """App roles in the (unverified) access token, or None if it can't be read. Used only for friendlier errors."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("roles") or []
    except Exception:  # noqa: BLE001
        return None


def _m365_check_token(m: dict):
    """Sign in. Returns (token, roles-or-None). The roles list is advisory only: with Exchange RBAC for
    Applications (the scoped, recommended setup) the Mail.Send grant lives in Exchange, NOT in the token."""
    token = _graph_token(m)
    return token, _token_roles(token)


def _send_m365(s: dict, subject, body, recipients) -> None:
    token, _roles = _m365_check_token(s["m365"])
    sender = s["from_address"].strip()
    payload = {
        "message": {
            "subject": _clean_header(subject),
            "body": {"contentType": "Text", "content": body},
            "toRecipients": [{"emailAddress": {"address": a}} for a in recipients],
        },
        "saveToSentItems": False,
    }
    url = f"https://graph.microsoft.com/v1.0/users/{quote(sender, safe='@')}/sendMail"
    try:
        r = requests.post(url, json=payload, timeout=TIMEOUT,
                          headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    except requests.RequestException as exc:
        raise NotificationError(f"Could not reach Microsoft Graph: {exc}") from exc
    if r.status_code == 202:
        return
    try:
        err = r.json().get("error", {})
        detail = f"{err.get('code', '')}: {err.get('message', '')}".strip(": ")
    except ValueError:
        detail = r.text[:200]
    hint = ""
    if r.status_code == 403:
        hint = (" -- the app is not allowed to send as this mailbox. Either grant Mail.Send (admin consent) or, "
                "if you use Exchange RBAC for Applications, make sure this mailbox is inside the scope.")
    elif r.status_code == 404:
        hint = f" -- mailbox '{sender}' was not found (check the sender address)."
    raise NotificationError(f"Microsoft Graph sendMail failed (HTTP {r.status_code}): {detail}{hint}")



def send_message(settings: dict, subject: str, body: str, recipients: list = None) -> None:
    """Send one message using the configured transport. Raises NotificationError."""
    to, invalid = parse_recipients(recipients if recipients is not None else settings.get("recipients", []))
    if invalid:
        raise NotificationError("Invalid recipient address(es): " + ", ".join(invalid))
    if not to:
        raise NotificationError("No recipients configured.")
    problems = validate({**settings, "enabled": True}, sender_only=True)
    if problems:
        raise NotificationError("; ".join(problems))
    if settings["transport"] == "m365":
        _send_m365(settings, subject, body, to)
    else:
        _send_smtp(settings, subject, body, to)


def test_connection(settings: dict) -> str:
    """Check credentials/connectivity WITHOUT sending a message. Returns a message; raises NotificationError."""
    problems = validate({**settings, "enabled": True}, sender_only=True)
    if problems:
        raise NotificationError("; ".join(problems))
    if settings["transport"] == "m365":
        _token, roles = _m365_check_token(settings["m365"])
        msg = "Microsoft 365 sign-in works. "
        if roles is not None and "Mail.Send" not in roles:
            msg += ("No tenant-wide Mail.Send grant was found in Entra ID. That is expected if you scoped the app "
                    "with Exchange RBAC for Applications; otherwise sending will fail. ")
        return msg + "Use 'Send test email' to confirm the sender mailbox can actually send."
    smtp = settings["smtp"]
    server = _smtp_connect(smtp)
    with contextlib.suppress(Exception):
        server.quit()
    auth = "authenticated" if smtp.get("username") else "no login"
    return f"Connected to {smtp['host']}:{smtp['port']} ({smtp['security']}, {auth})."


def footer(label: str = "") -> str:
    where = f"{label} on " if label else ""
    return f"\n--\nSent by the utility appliance ({where}{socket.gethostname()}) at {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}."


def send_test_email(settings: dict, label: str = "") -> str:
    to, _ = parse_recipients(settings.get("recipients", []))
    if not to:
        raise NotificationError("Add at least one recipient first.")
    prefix = settings.get("subject_prefix", "")
    subject = f"{prefix} {label + ': ' if label else ''}Test message".strip()
    body = ("This is a test message from the utility appliance. If you can read this, email "
            "alerting is working." + footer(label))
    send_message(settings, subject, body, to)
    return "Test email sent to " + ", ".join(to) + "."


# --------------------------------------------------------------------------- state / de-duplication

@contextlib.contextmanager
def state(state_path: str = None):
    """Locked read-modify-write of the dedupe state. Yields a dict; best effort if the dir isn't writable."""
    path = state_path or paths.notify_state_file()
    data, lock_f = {}, None
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        lock_f = open(path + ".lock", "w")
        fcntl.flock(lock_f, fcntl.LOCK_EX)
    except OSError:
        lock_f = None
    try:
        try:
            with open(path, "r") as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
        yield data
        cutoff = time.time() - STATE_KEEP_DAYS * 86400
        pruned = {k: v for k, v in data.items() if isinstance(v, (int, float)) and v >= cutoff}
        try:
            tmp = path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(pruned, f)
            os.replace(tmp, path)
        except OSError as exc:
            log.warning("Could not save notification state (%s): %s -- repeat alerts are not rate-limited", path, exc)
    finally:
        if lock_f:
            with contextlib.suppress(Exception):
                fcntl.flock(lock_f, fcntl.LOCK_UN)
                lock_f.close()


def due(st: dict, key: str, min_hours: float, now: float) -> bool:
    last = st.get(key)
    return not (isinstance(last, (int, float)) and now - last < min_hours * 3600)


def notify_event(event: str, key: str = "", detail: str = "", *, config_path: str = None,
                 label: str = None, state_path: str = None) -> bool:
    """
    Send an alert for `event` ("<plugin-id>.<name>") if notifications and that event are enabled
    and it is not a repeat within the event's rate limit. NEVER raises: any problem is logged and
    False returned, so calling this from a renewal / deploy / DNS hook can't make that hook fail.
    """
    try:
        meta = events().get(event)
        if meta is None:
            log.warning("notify_event: unknown event '%s'", event)
            return False
        s = load_settings(config_path)
        if not s["enabled"] or not s["events"].get(event):
            return False
        lbl = label or ""
        now = time.time()
        dedupe_key = f"{event}:{key}"
        with state(state_path) as st:
            if not due(st, dedupe_key, meta["min_hours"], now):
                log.info("Notification '%s' for %s suppressed (rate limit)", event, key or "-")
                return False
            subject = f"{s['subject_prefix']} {lbl + ': ' if lbl else ''}{meta['subject']}" \
                      f"{' - ' + key if key else ''}".strip()
            body = f"{meta['subject']}" + (f"\n{meta['key_label']}: {key}" if key else "") + \
                   (f"\n\nDetails:\n{detail.strip()}" if detail and detail.strip() else "") + footer(lbl)
            send_message(s, subject, body, s["recipients"])
            st[dedupe_key] = now
        log.info("Notification '%s' sent for %s", event, key or "-")
        return True
    except Exception as exc:  # noqa: BLE001 - must never break the caller
        log.error("Notification '%s' for %s failed: %s", event, key or "-", exc)
        return False

