"""
The relay's settings (config.yaml in the plugin's private directory). The mailbox credentials are NOT here: they are
the Microsoft 365 app registration on the core Notifications page, shared with the appliance's own alerts.

The defaults are the SAFE ones. With nothing configured the relay accepts connections but refuses to relay anything for
anybody: an SMTP relay that works out of the box is an open relay.
"""
import copy
import ipaddress
import re

DEFAULTS = {
    "allowed_networks": [],        # CIDR blocks (or single addresses) allowed to relay. Empty = nobody.
    "sender_policy": "reject",     # reject: only allowed_senders may send. rewrite: anything is sent as default_sender.
    "default_sender": "",          # the mailbox used by "rewrite"; blank = the Notifications page's sender mailbox
    "allowed_senders": [],         # addresses or @domains allowed with sender_policy=reject
    "allowed_recipient_domains": [],  # empty = any recipient; otherwise only these domains
    "require_tls": False,          # refuse to take mail before STARTTLS (legacy devices usually cannot)
    "max_message_mb": 10,
    "max_recipients": 50,
    "rate_per_minute": 20,         # Exchange Online allows one mailbox 30 messages a minute; alerts share the mailbox
    "retry_hours": 48,             # how long a message that cannot be delivered is retried before it is failed
    "keep_days": 14,               # how long sent/failed records are kept (message bodies are dropped much sooner)
}

LIMITS = {
    "max_message_mb": (1, 25, int),
    "max_recipients": (1, 200, int),
    "rate_per_minute": (1, 30, int),
    "retry_hours": (1, 168, int),
    "keep_days": (1, 90, int),
}

POLICIES = ("reject", "rewrite")
MAX_LIST = 200
_EMAIL_RE = re.compile(r"^[^@\s<>,;\"']+@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,63}$")
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


class ConfigError(ValueError):
    """Message is safe to show an operator."""


def split_list(text) -> list:
    """'a, b;c\nd' (or a list) -> ['a', 'b', 'c', 'd'], blanks dropped, order kept, case-insensitive duplicates removed."""
    parts = [str(p) for p in text] if isinstance(text, (list, tuple)) else re.split(r"[,;\s]+", text or "")
    seen, out = set(), []
    for p in parts:
        p = p.strip()
        if p and p.lower() not in seen:
            seen.add(p.lower())
            out.append(p)
    return out


def parse_networks(items) -> list:
    """Normalised CIDR strings. A bare address becomes /32 or /128. Raises ConfigError naming every bad entry."""
    out, bad = [], []
    for item in split_list(items):
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            bad.append(item)
            continue
        if net.prefixlen == 0:
            raise ConfigError(f"'{item}' would allow the entire Internet to relay mail. Enter the networks your devices are on.")
        text = str(net)
        if text not in out:
            out.append(text)
    if bad:
        raise ConfigError("Not valid networks or addresses: " + ", ".join(b[:40] for b in bad[:5])
                          + ". Use a form like 10.0.5.0/24 or 192.168.1.20.")
    if len(out) > MAX_LIST:
        raise ConfigError(f"At most {MAX_LIST} networks.")
    return out


def normalise_sender_entry(entry: str) -> str:
    """'User@Example.com' -> 'user@example.com'; '@Example.com' or 'example.com' -> '@example.com'."""
    e = entry.strip().lower()
    if e.startswith("@"):
        e = e[1:]
        if not _DOMAIN_RE.match(e):
            raise ConfigError(f"'@{e[:60]}' is not a valid domain.")
        return "@" + e
    if "@" in e:
        if not _EMAIL_RE.match(e):
            raise ConfigError(f"'{e[:60]}' is not a valid email address.")
        return e
    if not _DOMAIN_RE.match(e):
        raise ConfigError(f"'{e[:60]}' is not a valid email address or domain.")
    return "@" + e


def parse_senders(items) -> list:
    out = []
    for item in split_list(items):
        n = normalise_sender_entry(item)
        if n not in out:
            out.append(n)
    if len(out) > MAX_LIST:
        raise ConfigError(f"At most {MAX_LIST} sender entries.")
    return out


def parse_domains(items) -> list:
    out = []
    for item in split_list(items):
        d = item.strip().lower().lstrip("@")
        if not _DOMAIN_RE.match(d):
            raise ConfigError(f"'{item[:60]}' is not a valid domain.")
        if d not in out:
            out.append(d)
    if len(out) > MAX_LIST:
        raise ConfigError(f"At most {MAX_LIST} recipient domains.")
    return out


def valid_email(addr: str) -> bool:
    return bool(addr) and bool(_EMAIL_RE.match(addr))


def load(ctx) -> dict:
    """Saved settings merged over the defaults. A damaged value falls back to its default, never to something wider:
    a broken list is dropped to empty (which refuses everyone), not to 'allow all'."""
    saved = ctx.load_config(default={})
    cfg = copy.deepcopy(DEFAULTS)
    for key, (lo, hi, typ) in LIMITS.items():
        try:
            v = typ(saved.get(key, cfg[key]))
        except (TypeError, ValueError):
            continue
        if lo <= v <= hi:
            cfg[key] = v
    for key, parser in (("allowed_networks", parse_networks), ("allowed_senders", parse_senders),
                        ("allowed_recipient_domains", parse_domains)):
        try:
            cfg[key] = parser(saved.get(key) or [])
        except ConfigError:
            cfg[key] = []
    cfg["sender_policy"] = saved.get("sender_policy") if saved.get("sender_policy") in POLICIES else "reject"
    ds = str(saved.get("default_sender") or "").strip().lower()
    cfg["default_sender"] = ds if valid_email(ds) else ""
    cfg["require_tls"] = bool(saved.get("require_tls", False))
    return cfg


def from_form(form) -> tuple:
    """(settings, errors) from a submitted form. Nothing is saved when errors is non-empty."""
    cfg, errors = {}, []
    for key, parser, label in (("allowed_networks", parse_networks, "Allowed networks"),
                               ("allowed_senders", parse_senders, "Allowed senders"),
                               ("allowed_recipient_domains", parse_domains, "Allowed recipient domains")):
        try:
            cfg[key] = parser(form.get(key, ""))
        except ConfigError as exc:
            errors.append(f"{label}: {exc}")
    policy = (form.get("sender_policy") or "").strip()
    if policy not in POLICIES:
        errors.append("Choose what to do with a sender that is not allowed.")
    cfg["sender_policy"] = policy
    ds = (form.get("default_sender") or "").strip().lower()
    if ds and not valid_email(ds):
        errors.append("Default sender: enter one mailbox address, such as relay@example.com.")
    cfg["default_sender"] = ds
    cfg["require_tls"] = form.get("require_tls") == "on"
    labels = {"max_message_mb": "Largest message (MB)", "max_recipients": "Recipients per message",
              "rate_per_minute": "Messages per minute", "retry_hours": "Retry for (hours)", "keep_days": "Keep records (days)"}
    for key, (lo, hi, typ) in LIMITS.items():
        try:
            v = typ(str(form.get(key, "")).strip())
        except ValueError:
            errors.append(f"{labels[key]}: enter a whole number.")
            continue
        if not lo <= v <= hi:
            errors.append(f"{labels[key]}: must be between {lo} and {hi}.")
            continue
        cfg[key] = v
    return cfg, errors


def save(ctx, cfg: dict) -> None:
    ctx.save_config({k: cfg[k] for k in DEFAULTS})
