"""
Input validation for devices, shared by the web forms, the bulk importer and the database layer, so a value that
gets in by any route has been through the same checks. Nothing here touches the network or the database.
"""
import ipaddress
import re

MAX_NAME = 60
MAX_NOTES = 500
MAX_DEVICES = 1000
MAX_BULK_LINES = 500
CHECK_TYPES = ("ping", "tcp")

_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")


class ValidationError(ValueError):
    """Message is safe to show an operator."""


def clean_name(value) -> str:
    name = " ".join(str(value or "").split())          # trims and collapses runs of whitespace (tabs, newlines too)
    if not name:
        raise ValidationError("A device name is required.")
    if len(name) > MAX_NAME:
        raise ValidationError(f"The device name is too long (max {MAX_NAME} characters).")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ValidationError("The device name contains a control character.")
    return name


def clean_host(value) -> str:
    """An IPv4/IPv6 address or a DNS name. Anything else (a URL, spaces, a path, an option-looking '-x') is refused,
    because this value is handed to the resolver and to socket calls."""
    host = str(value or "").strip().rstrip(".")
    if not host:
        raise ValidationError("A host (IP address or DNS name) is required.")
    if len(host) > 253:
        raise ValidationError("The host name is too long.")
    if "%" in host:
        # Python's ipaddress accepts an IPv6 scope id ("fe80::1%eth0"); a scoped address names a local interface,
        # which has no place in a monitoring list.
        raise ValidationError("An IPv6 zone/interface suffix (%name) is not supported; use a routable address.")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    labels = host.split(".")
    if not all(_LABEL_RE.match(label) for label in labels):
        raise ValidationError(f"'{host[:60]}' is not a valid IP address or host name "
                              "(letters, digits, '-' and '_' separated by dots).")
    if all(label.isdigit() for label in labels):
        raise ValidationError(f"'{host}' looks like an IP address but is not a valid one.")
    return host.lower()


def clean_check(check_type, port=None) -> tuple:
    """(check_type, port). ping has no port; tcp needs one."""
    ct = str(check_type or "ping").strip().lower()
    if ct not in CHECK_TYPES:
        raise ValidationError(f"The check must be one of: {', '.join(CHECK_TYPES)}.")
    if ct == "ping":
        return "ping", None
    try:
        p = int(str(port).strip())
    except (TypeError, ValueError):
        raise ValidationError("A TCP check needs a port number.") from None
    if not 1 <= p <= 65535:
        raise ValidationError("The port must be between 1 and 65535.")
    return "tcp", p


def clean_down_after(value):
    """None (use the setting) or 1..20."""
    if value is None or str(value).strip() == "":
        return None
    try:
        n = int(str(value).strip())
    except ValueError:
        raise ValidationError("'Failed checks before DOWN' must be a whole number.") from None
    if not 1 <= n <= 20:
        raise ValidationError("'Failed checks before DOWN' must be between 1 and 20.")
    return n


def clean_notes(value) -> str:
    notes = str(value or "").strip()
    if len(notes) > MAX_NOTES:
        raise ValidationError(f"The notes are too long (max {MAX_NOTES} characters).")
    return "".join(ch for ch in notes if ch == "\n" or ord(ch) >= 32)


def parse_check_field(text: str) -> tuple:
    """'ping' | 'tcp:443' | 'tcp/443' | 'tcp 443' -> (check_type, port)."""
    t = (text or "ping").strip().lower()
    if t in ("", "ping", "icmp"):
        return "ping", None
    m = re.match(r"^tcp\s*[:/ ]\s*(\d{1,5})$", t)
    if not m:
        raise ValidationError(f"'{text[:30]}' is not a check: use ping or tcp:PORT (for example tcp:443).")
    return clean_check("tcp", m.group(1))


def parse_bulk(text: str) -> tuple:
    """
    Parse pasted lines into device dicts. Returns (rows, errors); errors is a list of 'line N: message' and the
    caller must not add anything if it is non-empty (all or nothing).

    One device per line, comma or tab separated:   name, host [, check [, parent]]
      router1, 10.0.0.1
      web, 10.0.0.20, tcp:443, router1
      10.0.0.5                    (a single value is the host, and also the name)
    Blank lines and lines starting with # are skipped.
    """
    rows, errors, seen = [], [], set()
    lines = text.splitlines() if text else []
    if len(lines) > MAX_BULK_LINES:
        return [], [f"Too many lines (max {MAX_BULK_LINES} at a time)."]
    for n, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in re.split(r"[,\t]", line)]
        try:
            if len(parts) > 4:
                raise ValidationError("Too many fields (name, host, check, parent).")
            if len(parts) == 1:
                host = clean_host(parts[0])
                name, check, parent = host, "ping", ""
            else:
                name, host = clean_name(parts[0]), clean_host(parts[1])
                check = parts[2] if len(parts) > 2 else "ping"
                parent = parts[3] if len(parts) > 3 else ""
            ct, port = parse_check_field(check)
            if name.lower() in seen:
                raise ValidationError(f"'{name}' appears twice in this list.")
            seen.add(name.lower())
            rows.append({"name": name, "host": host, "check_type": ct, "port": port,
                         "parent": clean_name(parent) if parent else ""})
        except ValidationError as exc:
            errors.append(f"line {n}: {exc}")
    return rows, errors
