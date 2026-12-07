"""
The plugin's settings (config.yaml in the plugin's private directory, mode 0600).

The password for the connect account is stored here, like the other plugins store their credentials. That account
is deliberately weak: it may only open the one JEA endpoint on the nodes (it is in the "connect" group and nothing
else), and the endpoint runs as a different account, so a stolen password does not give a shell on a host.

Everything is validated on the way in AND on the way out of load(): a damaged value falls back to its default
instead of breaking the collector.
"""
import copy
import re

from uapp.plugins.hyperv_dashboard.model import check_scan_folder, short_name

MAX_NODES = 64
MAX_SCAN_FOLDERS = 32

DEFAULTS = {
    "nodes": [],
    "scan_folders": [],         # extra folders to search for disk files on a standalone host (see localscan.py)
    # --- how to reach a node
    "endpoint": "HvDashCollector",
    "port": 5986,
    "ssl": True,
    "auth": "ntlm",
    "username": "",
    "password": "",
    "verify_tls": True,
    "ca_pem": "",
    "connect_timeout": 15,
    "call_timeout": 60,
    # --- how often (seconds)
    "fast_interval": 10,        # host and VM state
    "cluster_interval": 15,     # cluster, nodes and CSVs
    "storage_interval": 300,    # pools, virtual disks, physical disks
    "inventory_interval": 3600, # VM disks and NICs, host hardware
    "vhd_interval": 3600,       # VHD file scan of every CSV
    # --- when to alert
    "csv_warn_pct": 15,
    "csv_crit_pct": 8,
    "wear_pct": 90,
    "node_down_seconds": 90,
    "redirected_minutes": 10,
    "finding_hours": 2,
    # --- how long to keep things
    "raw_hours": 24,
    "rollup_days": 90,
    "run_days": 7,
}

# key: (low, high, type, label)
LIMITS = {
    "port": (1, 65535, int, "Port"),
    "connect_timeout": (3, 60, int, "Connect timeout (seconds)"),
    "call_timeout": (10, 300, int, "Call timeout (seconds)"),
    "fast_interval": (5, 300, int, "Host and VM poll interval (seconds)"),
    "cluster_interval": (5, 600, int, "Cluster poll interval (seconds)"),
    "storage_interval": (60, 3600, int, "Storage poll interval (seconds)"),
    "inventory_interval": (300, 86400, int, "Inventory interval (seconds)"),
    "vhd_interval": (900, 86400, int, "VHD scan interval (seconds)"),
    "csv_warn_pct": (1, 90, int, "Volume low-space warning (% free)"),
    "csv_crit_pct": (1, 80, int, "Volume low-space critical (% free)"),
    "wear_pct": (50, 100, int, "SSD wear warning (% used)"),
    "node_down_seconds": (30, 3600, int, "Host unreachable after (seconds)"),
    "redirected_minutes": (1, 1440, int, "Redirected I/O warning after (minutes)"),
    "finding_hours": (0, 168, int, "Disk finding must persist (hours)"),
    "raw_hours": (6, 168, int, "Keep detailed samples (hours)"),
    "rollup_days": (7, 365, int, "Keep 15-minute history (days)"),
    "run_days": (1, 90, int, "Keep collector failures (days)"),
}
AUTHS = ("ntlm", "negotiate", "kerberos")

_ENDPOINT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")
_PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
MAX_PEM = 24000


class ConfigError(ValueError):
    """Message is safe to show an operator."""


def split_list(text) -> list:
    parts = [str(p) for p in text] if isinstance(text, (list, tuple)) else re.split(r"[,;\s]+", text or "")
    seen, out = set(), []
    for p in parts:
        p = p.strip()
        if p and p.lower() not in seen:
            seen.add(p.lower())
            out.append(p)
    return out


def clean_node(value: str) -> str:
    """A host name, FQDN or IP address. Refuses anything that is not (a URL, a path, spaces, option-looking text)."""
    host = str(value or "").strip().rstrip(".")
    if not host:
        raise ConfigError("A node name is required.")
    if len(host) > 253:
        raise ConfigError("A node name is too long.")
    if all(c.isdigit() or c in ".:abcdefABCDEF" for c in host) and (":" in host or host.count(".") == 3):
        import ipaddress
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            raise ConfigError(f"'{host[:40]}' looks like an IP address but is not a valid one.") from None
    if not all(_LABEL_RE.match(label) for label in host.split(".")):
        raise ConfigError(f"'{host[:60]}' is not a valid host name (letters, digits, '-' and '_' separated by dots).")
    return host


def parse_nodes(items) -> list:
    """Normalised node list, in the order given. Raises ConfigError naming every bad entry."""
    out, bad, seen = [], [], set()
    for item in split_list(items):
        try:
            n = clean_node(item)
        except ConfigError:
            bad.append(item)
            continue
        key = short_name(n) if not n.replace(".", "").isdigit() and ":" not in n else n
        if key in seen:
            continue
        seen.add(key)
        out.append(n)
    if bad:
        raise ConfigError("Not valid host names: " + ", ".join(b[:40] for b in bad[:5]))
    if len(out) > MAX_NODES:
        raise ConfigError(f"At most {MAX_NODES} nodes.")
    return out


def parse_scan_folders(text) -> list:
    """Windows folder paths, one per line. Trailing backslashes are dropped (except on a drive root), duplicates removed,
    and every entry must satisfy the same rule the node enforces (model.check_scan_folder). Raises ConfigError naming each bad one."""
    lines = [str(x) for x in text] if isinstance(text, (list, tuple)) else str(text or "").splitlines()
    out, bad, seen = [], [], set()
    for raw in lines:
        p = raw.strip()
        if not p:
            continue
        if len(p) > 3:
            p = p.rstrip("\\")
        why = check_scan_folder(p)
        if why:
            bad.append(f"{p[:60]} {why}")
            continue
        if p.lower() not in seen:
            seen.add(p.lower())
            out.append(p)
    if bad:
        raise ConfigError("; ".join(bad[:4]))
    if len(out) > MAX_SCAN_FOLDERS:
        raise ConfigError(f"At most {MAX_SCAN_FOLDERS} folders.")
    return out


def _valid_scan_folders(items) -> list:
    keep = []
    for item in (items if isinstance(items, (list, tuple)) else []):
        try:
            keep += parse_scan_folders([item])
        except ConfigError:
            continue
    return parse_scan_folders(keep)


def clean_username(value: str) -> str:
    u = str(value or "").strip()
    if len(u) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in u):
        raise ConfigError("The username is too long or contains a control character.")
    return u


def clean_pem(value: str) -> str:
    pem = str(value or "").replace("\r\n", "\n").strip()
    if not pem:
        return ""
    if len(pem) > MAX_PEM:
        raise ConfigError("The certificate text is too long.")
    if not _PEM_RE.search(pem) or "PRIVATE KEY" in pem:
        raise ConfigError("Paste one or more PEM certificates (-----BEGIN CERTIFICATE-----). Never paste a private key.")
    return pem + "\n"


def _valid_nodes(items) -> list:
    """The usable entries of a saved node list. A typo in a hand-edited file loses that one node (which then shows up as
    'not in the node list'), not every node."""
    try:
        return parse_nodes(items)
    except ConfigError:
        keep = []
        for item in split_list(items):
            try:
                keep += parse_nodes([item])
            except ConfigError:
                continue
        return parse_nodes(keep)


def load(ctx) -> dict:
    """Saved settings merged over the defaults. A damaged value falls back to its default."""
    saved = ctx.load_config(default={})
    cfg = copy.deepcopy(DEFAULTS)
    for key, (lo, hi, typ, _label) in LIMITS.items():
        try:
            v = typ(saved.get(key, cfg[key]))
        except (TypeError, ValueError):
            continue
        if lo <= v <= hi:
            cfg[key] = v
    cfg["nodes"] = _valid_nodes(saved.get("nodes") or [])
    cfg["scan_folders"] = _valid_scan_folders(saved.get("scan_folders") or [])
    ep = str(saved.get("endpoint") or "")
    cfg["endpoint"] = ep if _ENDPOINT_RE.match(ep) else DEFAULTS["endpoint"]
    cfg["auth"] = saved.get("auth") if saved.get("auth") in AUTHS else DEFAULTS["auth"]
    cfg["ssl"] = bool(saved.get("ssl", True))
    cfg["verify_tls"] = bool(saved.get("verify_tls", True))
    try:
        cfg["username"] = clean_username(saved.get("username", ""))
    except ConfigError:
        cfg["username"] = ""
    cfg["password"] = str(saved.get("password") or "")
    try:
        cfg["ca_pem"] = clean_pem(saved.get("ca_pem", ""))
    except ConfigError:
        cfg["ca_pem"] = ""
    if cfg["csv_crit_pct"] >= cfg["csv_warn_pct"]:
        cfg["csv_crit_pct"], cfg["csv_warn_pct"] = DEFAULTS["csv_crit_pct"], DEFAULTS["csv_warn_pct"]
    return cfg


def from_form(form, existing: dict) -> tuple:
    """(settings, errors) from a submitted form. A blank password keeps the stored one (it is never sent back to the
    browser). Nothing is saved when errors is non-empty."""
    cfg, errors = dict(existing), []
    try:
        cfg["nodes"] = parse_nodes(form.get("nodes", ""))
    except ConfigError as exc:
        errors.append(f"Nodes: {exc}")
    try:
        cfg["scan_folders"] = parse_scan_folders(form.get("scan_folders", ""))
    except ConfigError as exc:
        errors.append(f"Folders to search: {exc}")
    ep = (form.get("endpoint") or "").strip()
    if not _ENDPOINT_RE.match(ep):
        errors.append("Endpoint name: letters, digits, '.', '_' and '-' only (default HvDashCollector).")
    cfg["endpoint"] = ep
    auth = (form.get("auth") or "").strip()
    if auth not in AUTHS:
        errors.append("Choose a sign-in method.")
    cfg["auth"] = auth
    cfg["ssl"] = form.get("ssl") == "on"
    cfg["verify_tls"] = form.get("verify_tls") == "on"
    try:
        cfg["username"] = clean_username(form.get("username", ""))
    except ConfigError as exc:
        errors.append(f"Username: {exc}")
    new_pw = form.get("password") or ""
    cfg["password"] = new_pw if new_pw else existing.get("password", "")
    try:
        cfg["ca_pem"] = clean_pem(form.get("ca_pem", ""))
    except ConfigError as exc:
        errors.append(f"CA certificate: {exc}")
    for key, (lo, hi, typ, label) in LIMITS.items():
        raw = str(form.get(key, "")).strip()
        try:
            v = typ(raw)
        except ValueError:
            errors.append(f"{label}: enter a whole number.")
            continue
        if not lo <= v <= hi:
            errors.append(f"{label}: must be between {lo} and {hi}.")
            continue
        cfg[key] = v
    if not errors and cfg["csv_crit_pct"] >= cfg["csv_warn_pct"]:
        errors.append("The critical free-space level must be lower than the warning level.")
    return cfg, errors


def echo(form, cfg: dict) -> dict:
    """What to show in the form again after an error: what was typed, not what was last saved. (The password is never
    echoed: the page shows only that one is stored.)"""
    out = dict(cfg)
    out["nodes"] = split_list(form.get("nodes", ""))
    out["scan_folders"] = [x.strip() for x in str(form.get("scan_folders", "")).splitlines() if x.strip()]
    for key in ("endpoint", "auth", "username", "ca_pem"):
        out[key] = form.get(key, "")
    out["ssl"] = form.get("ssl") == "on"
    out["verify_tls"] = form.get("verify_tls") == "on"
    for key in LIMITS:
        out[key] = form.get(key, cfg[key])
    return out


def save(ctx, cfg: dict) -> None:
    ctx.save_config({k: cfg[k] for k in DEFAULTS})


def connection_signature(cfg: dict) -> tuple:
    """Changes when a setting that affects how sessions are opened changes (so open sessions are dropped)."""
    return tuple(cfg.get(k) for k in ("endpoint", "port", "ssl", "auth", "username", "password", "verify_tls", "ca_pem",
                                      "connect_timeout", "call_timeout"))


def ready(cfg: dict) -> str:
    """'' when the collector has what it needs, else why not (shown on the page and in the plugin's health)."""
    if not cfg["nodes"]:
        return "No nodes are listed yet. Add them under Nodes."
    if not cfg["username"] or not cfg["password"]:
        return "The connect account's username and password are not set. Enter them under Nodes."
    return ""
