r"""
Host name and IPv4 settings: validation, parsing of NetworkManager's output, and reading the current state.

NOTHING HERE CHANGES THE SYSTEM. This module is imported by the web process (unprivileged, to render the form and to
validate what was typed) AND by the root side (network_action.py), which validates the same request again from scratch.
Both use these functions, so there is one definition of "a valid host name" and "a valid IPv4 configuration".

Rules, and why:
  * Host name. Lower-case letters, digits and hyphens in labels separated by dots, at most 64 characters in all (a Linux limit),
    the last label not all digits (so "10.0.0.5" and "123" are not host names). The characters ? and $ are deliberately
    impossible: systemd expands them as tokens when it reads /etc/hostname, so a name containing one would not be the name typed.
  * IPv4 addresses are parsed strictly: four decimal numbers, no leading zeros ("010.0.0.1" means 8 or 10 depending on the
    program that reads it). Unusable addresses (0.x, loopback, multicast, reserved, link-local) are refused for the address, the
    gateway and DNS servers alike. The address cannot be its subnet's network or broadcast address. The gateway must be inside
    the subnet. The prefix is limited to /8../30, which turns "/0" and "/32" typos into errors instead of outages.
  * Only IPv4 is configured. IPv6 settings are never read for editing and never written.
  * A connection profile is only edited if every setting this feature changes can be parsed and written back EXACTLY
    (parse_profile). If it cannot, the change is refused: this feature never alters what it cannot restore.

nmcli notes (from its manual): in terse mode (-t) the characters ':' and '\' inside values are escaped with a backslash, and -f
is mandatory. An empty value may be printed as "" or as "--"; both are treated as empty here.
"""
import ipaddress
import os
import re
import socket
import subprocess
from dataclasses import dataclass, field

HOSTNAME_MAX = 64
PREFIX_MIN, PREFIX_MAX = 8, 30
MAX_DNS = 3
MAX_SEARCH = 6
METHODS = ("auto", "manual", "disabled", "link-local", "shared")
ETHERNET_TYPES = ("ethernet", "802-3-ethernet")

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_RE = re.compile(rf"^{_OCTET}(?:\.{_OCTET}){{3}}$")
_PREFIX_RE = re.compile(r"^[0-9]{1,2}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")


class NetError(ValueError):
    """Message is safe to show an operator."""


def show(text, limit: int = 40) -> str:
    """Untrusted text for inclusion in a message: printable ASCII only, shortened."""
    return re.sub(r"[^\x20-\x7e]", "?", str(text if text is not None else ""))[:limit]


# ================================================================== host name
def parse_hostname(raw) -> str:
    """The host name to set, normalised (lower case). Raises NetError saying what is wrong."""
    if not isinstance(raw, str):
        raise NetError("Enter a host name.")
    text = raw.strip()
    if not text:
        raise NetError("Enter a host name.")
    if not text.isascii():
        raise NetError("A host name may contain only the letters a-z, digits and hyphens.")
    name = text.lower()
    if len(name) > HOSTNAME_MAX:
        raise NetError(f"The host name is {len(name)} characters; Linux allows at most {HOSTNAME_MAX} (a full domain name included).")
    if not re.fullmatch(r"[a-z0-9.-]+", name):
        raise NetError("A host name may contain only the letters a-z, digits and hyphens, with parts separated by dots. "
                       "No spaces, underscores or other characters.")
    labels = name.split(".")
    for label in labels:
        if not label:
            raise NetError("A host name cannot start or end with a dot or contain two dots in a row.")
        if not _LABEL_RE.match(label):
            raise NetError(f"The part '{show(label)}' is not valid: each part is 1 to 63 characters and cannot start or end with a hyphen.")
    if labels[-1].isdigit():
        raise NetError("The last part of a host name cannot be all digits; that would look like a number or an IP address.")
    if name == "localhost" or name.startswith("localhost.") or name.endswith(".localhost"):
        raise NetError("'localhost' is reserved and cannot be the appliance's host name.")
    return name


# ================================================================== IPv4
def parse_ipv4(raw, what: str = "address") -> ipaddress.IPv4Address:
    text = raw.strip() if isinstance(raw, str) else ""
    if not _IPV4_RE.match(text):
        raise NetError(f"'{show(text)}' is not a valid IPv4 {what}: four numbers from 0 to 255 separated by dots, for example 192.168.1.10.")
    return ipaddress.IPv4Address(text)


def _unusable_reason(ip: ipaddress.IPv4Address) -> str:
    if ip in _THIS_NETWORK:
        return "it is in 0.0.0.0/8 (\"this network\")"
    if ip.is_loopback:
        return "it is a loopback address"
    if ip.is_multicast:
        return "it is a multicast address"
    if ip.is_reserved:
        return "it is in a reserved range"
    if ip.is_link_local:
        return "it is a link-local (169.254.x.x) address, which is what a failed DHCP leaves behind"
    return ""


def _usable(ip: ipaddress.IPv4Address, what: str) -> ipaddress.IPv4Address:
    why = _unusable_reason(ip)
    if why:
        raise NetError(f"{ip} cannot be used as the {what}: {why}.")
    return ip


def parse_prefix(raw) -> int:
    """A prefix length from 24, '24', '/24' or a dotted mask such as 255.255.255.0."""
    if isinstance(raw, bool):
        raise NetError("Enter the subnet mask, for example 255.255.255.0 or 24.")
    if isinstance(raw, int):
        n = raw
    else:
        text = (raw.strip() if isinstance(raw, str) else "").lstrip("/")
        if not text:
            raise NetError("Enter the subnet mask, for example 255.255.255.0 or 24.")
        if "." in text:
            bits = int(parse_ipv4(text, "subnet mask"))
            inverse = (~bits) & 0xFFFFFFFF
            if inverse & (inverse + 1):
                raise NetError(f"'{show(text)}' is not a valid subnet mask (its 1 bits must be contiguous, like 255.255.255.0).")
            n = bin(bits).count("1")
        elif _PREFIX_RE.match(text):
            n = int(text)
        else:
            raise NetError(f"'{show(text)}' is not a valid subnet mask or prefix length (use 255.255.255.0 or 24).")
    if not PREFIX_MIN <= n <= PREFIX_MAX:
        raise NetError(f"The prefix length /{n} is outside the supported range /{PREFIX_MIN} to /{PREFIX_MAX} "
                       f"(for example /24 is 255.255.255.0).")
    return n


def _split_items(raw) -> list:
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        parts = [str(x) for x in raw]
    else:
        parts = re.split(r"[,;\s]+", str(raw))
    return [p for p in (x.strip() for x in parts) if p]


def parse_dns_servers(raw) -> tuple:
    out = []
    for item in _split_items(raw):
        ip = parse_ipv4(item, "DNS server address")
        why = _unusable_reason(ip)
        if why:
            raise NetError(f"{ip} cannot be a DNS server: {why}.")
        if str(ip) not in out:
            out.append(str(ip))
    if len(out) > MAX_DNS:
        raise NetError(f"At most {MAX_DNS} DNS servers.")
    return tuple(out)


def parse_search_domains(raw) -> tuple:
    out = []
    for item in _split_items(raw):
        if not item.isascii():
            raise NetError(f"'{show(item)}' is not a valid search domain.")
        name = item.lower().rstrip(".")
        if not name or len(name) > 253 or not all(_LABEL_RE.match(label) for label in name.split(".")):
            raise NetError(f"'{show(item)}' is not a valid search domain (letters, digits and hyphens, parts separated by dots, for example corp.example.com).")
        if name not in out:
            out.append(name)
    if len(out) > MAX_SEARCH:
        raise NetError(f"At most {MAX_SEARCH} search domains.")
    return tuple(out)


def parse_interface(raw) -> str:
    text = raw.strip() if isinstance(raw, str) else ""
    if not _IFACE_RE.match(text) or text == "lo":
        raise NetError("Choose a network interface from the list.")
    return text


@dataclass(frozen=True)
class StaticIPv4:
    address: str
    prefix: int
    gateway: str = ""                 # "" = no default gateway
    dns: tuple = ()
    search: tuple = ()

    @property
    def cidr(self) -> str:
        return f"{self.address}/{self.prefix}"

    def as_dict(self) -> dict:
        return {"address": self.address, "prefix": self.prefix, "gateway": self.gateway, "dns": list(self.dns), "search": list(self.search)}


def parse_static(address, mask, gateway="", dns="", search="") -> StaticIPv4:
    """Validate one static configuration. `address` may carry its own /prefix; `mask` may then be empty."""
    addr_text, _, cidr_text = (address.strip() if isinstance(address, str) else "").partition("/")
    ip = _usable(parse_ipv4(addr_text, "address"), "address")
    mask_given = (str(mask).strip() if mask is not None and not isinstance(mask, bool) else "")
    if cidr_text and mask_given:
        a, b = parse_prefix(cidr_text), parse_prefix(mask)
        if a != b:
            raise NetError(f"The address says /{a} but the subnet mask says /{b}. Enter the subnet once.")
        prefix = a
    elif cidr_text:
        prefix = parse_prefix(cidr_text)
    else:
        prefix = parse_prefix(mask if mask is not None else "")
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    if ip == net.network_address:
        raise NetError(f"{ip} is the network address of {net}, not a host address.")
    if ip == net.broadcast_address:
        raise NetError(f"{ip} is the broadcast address of {net}, not a host address.")
    gw = ""
    gw_text = gateway.strip() if isinstance(gateway, str) else ""
    if gw_text:
        g = _usable(parse_ipv4(gw_text, "gateway address"), "gateway")
        if g not in net:
            raise NetError(f"The gateway {g} is not inside the subnet {net}. It must be a router on the same network as the appliance.")
        if g == ip:
            raise NetError("The gateway cannot be the appliance's own address.")
        if g in (net.network_address, net.broadcast_address):
            raise NetError(f"{g} is the network or broadcast address of {net} and cannot be the gateway.")
        gw = str(g)
    return StaticIPv4(str(ip), prefix, gw, parse_dns_servers(dns), parse_search_domains(search))


@dataclass(frozen=True)
class NetworkRequest:
    interface: str
    mode: str                         # "static" | "dhcp"
    static: StaticIPv4 = None

    def as_dict(self) -> dict:
        d = {"interface": self.interface, "mode": self.mode}
        if self.static:
            d.update(self.static.as_dict())
        return d


def parse_network_request(data) -> NetworkRequest:
    """One validation path for the typed form AND for the request file the root side reads."""
    interface = parse_interface(data.get("interface"))
    mode = data.get("mode")
    if mode == "dhcp":
        return NetworkRequest(interface, "dhcp")
    if mode != "static":
        raise NetError("Choose automatic (DHCP) or a static address.")
    mask = data.get("prefix") if data.get("prefix") not in (None, "") else data.get("mask")
    return NetworkRequest(interface, "static", parse_static(data.get("address"), mask, data.get("gateway"), data.get("dns"), data.get("search")))


def advisories(req: NetworkRequest) -> list:
    """Plain-language consequences of a valid request that the operator should know about."""
    out = []
    if req.mode == "static":
        if not req.static.gateway:
            out.append("No gateway was set, so the appliance can only reach devices on its own subnet: no OS updates, no certificate "
                       "renewals and no Microsoft 365 mail until a gateway is set.")
        if not req.static.dns:
            out.append("No DNS server was set, so the appliance cannot look up names (updates, certificate renewals and mail need it).")
    return out


# ================================================================== a connection profile's IPv4 settings
@dataclass(frozen=True)
class Profile:
    """The IPv4 settings this feature changes, as NetworkManager holds them. Comparable, and writable back exactly."""
    method: str = "auto"
    addresses: tuple = ()             # ("10.0.0.5/24", ...)
    gateway: str = ""
    dns: tuple = ()
    search: tuple = ()
    ignore_auto_dns: bool = False

    def as_dict(self) -> dict:
        return {"method": self.method, "addresses": list(self.addresses), "gateway": self.gateway, "dns": list(self.dns),
                "search": list(self.search), "ignore_auto_dns": self.ignore_auto_dns}


def _empty(value) -> bool:
    return value is None or value.strip() in ("", "--")


def _strict_cidr(text: str) -> str:
    addr, slash, pfx = text.partition("/")
    if not slash or not _IPV4_RE.match(addr) or not re.fullmatch(r"(?:[0-9]|[12][0-9]|3[0-2])", pfx):
        raise NetError(f"the address '{show(text)}' is not in the plain a.b.c.d/nn form")
    return f"{addr}/{int(pfx)}"


def parse_profile(props: dict) -> Profile:
    """A Profile from nmcli's property strings. Raises NetError if anything is not plain enough to be written back exactly."""
    method = (props.get("ipv4.method") or "").strip()
    if method not in METHODS:
        raise NetError(f"the IPv4 method '{show(method)}' is not one this page understands")
    addresses = ()
    if not _empty(props.get("ipv4.addresses")):
        addresses = tuple(_strict_cidr(p) for p in re.split(r"[,\s]+", props["ipv4.addresses"].strip()) if p)
    gateway = ""
    if not _empty(props.get("ipv4.gateway")):
        gateway = props["ipv4.gateway"].strip()
        if not _IPV4_RE.match(gateway):
            raise NetError(f"the gateway '{show(gateway)}' is not a plain IPv4 address")
    dns = ()
    if not _empty(props.get("ipv4.dns")):
        items = tuple(p for p in re.split(r"[,\s]+", props["ipv4.dns"].strip()) if p)
        for p in items:
            if not _IPV4_RE.match(p):
                raise NetError(f"the DNS server '{show(p)}' is not a plain IPv4 address")
        dns = items
    search = ()
    if not _empty(props.get("ipv4.dns-search")):
        items = tuple(p for p in re.split(r"[,\s]+", props["ipv4.dns-search"].strip()) if p)
        for p in items:
            if not p.isascii() or not all(_LABEL_RE.match(label) for label in p.lower().rstrip(".").split(".")):
                raise NetError(f"the search domain '{show(p)}' is not a plain domain name")
        search = items
    flag = (props.get("ipv4.ignore-auto-dns") or "no").strip().lower()
    if flag not in ("yes", "no", "true", "false"):
        raise NetError("the 'ignore automatic DNS' setting is not yes or no")
    return Profile(method, addresses, gateway, dns, search, flag in ("yes", "true"))


def desired_profile(req: NetworkRequest) -> Profile:
    if req.mode == "dhcp":
        return Profile("auto", (), "", (), (), False)
    s = req.static
    return Profile("manual", (s.cidr,), s.gateway, s.dns, s.search, True)


def profiles_equivalent(a: Profile, b: Profile) -> bool:
    """Do two profiles configure the same thing? For a static profile the 'ignore automatic DNS' flag is moot (there is no automatic
    DNS), so it is not compared: otherwise a profile that is already right would be 'changed' for nothing and the link bounced."""
    if (a.method, a.addresses, a.gateway, a.dns, a.search) != (b.method, b.addresses, b.gateway, b.dns, b.search):
        return False
    return a.ignore_auto_dns == b.ignore_auto_dns or a.method == "manual"


def profile_matches_request(profile: Profile, req: NetworkRequest) -> bool:
    return profiles_equivalent(profile, desired_profile(req))


def valid_uuid(text) -> bool:
    return isinstance(text, str) and bool(_UUID_RE.match(text))


def valid_interface(text) -> bool:
    return isinstance(text, str) and bool(_IFACE_RE.match(text)) and text != "lo"


def usable_cidr(cidr: str) -> bool:
    """Is the address part of 'a.b.c.d/nn' one a host could really have (not 0.x, loopback, multicast, reserved or link-local)?"""
    try:
        return not _unusable_reason(ipaddress.IPv4Address(cidr.split("/")[0]))
    except ValueError:
        return False


def profile_from_marker(d) -> Profile:
    """A Profile from the persisted marker (root-owned, but treated as untrusted anyway). Raises NetError."""
    if not isinstance(d, dict):
        raise NetError("the saved settings are malformed")
    return parse_profile({
        "ipv4.method": d.get("method") if isinstance(d.get("method"), str) else "",
        "ipv4.addresses": ",".join(d["addresses"]) if isinstance(d.get("addresses"), list) and all(isinstance(x, str) for x in d["addresses"]) else "bad",
        "ipv4.gateway": d.get("gateway") if isinstance(d.get("gateway"), str) else "bad",
        "ipv4.dns": ",".join(d["dns"]) if isinstance(d.get("dns"), list) and all(isinstance(x, str) for x in d["dns"]) else "bad",
        "ipv4.dns-search": ",".join(d["search"]) if isinstance(d.get("search"), list) and all(isinstance(x, str) for x in d["search"]) else "bad",
        "ipv4.ignore-auto-dns": "yes" if d.get("ignore_auto_dns") is True else "no" if d.get("ignore_auto_dns") is False else "bad",
    })


# ================================================================== nmcli output
def split_terse(line: str) -> list:
    """Fields of one terse nmcli line, honouring the backslash escapes for ':' and '\\'."""
    fields, cur, i = [], [], 0
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line) and line[i + 1] in ":\\":
            cur.append(line[i + 1])
            i += 2
        elif c == ":":
            fields.append("".join(cur))
            cur = []
            i += 1
        else:
            cur.append(c)
            i += 1
    fields.append("".join(cur))
    return fields


def unescape_terse(value: str) -> str:
    """Undo nmcli's terse escaping: backslash-colon becomes a colon and backslash-backslash a backslash."""
    out, i = [], 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value) and value[i + 1] in ":\\":
            out.append(value[i + 1])
            i += 2
        else:
            out.append(value[i])
            i += 1
    return "".join(out)


def parse_kv(text: str) -> dict:
    """'key:value' lines of `nmcli -t -f a,b,c ...` as {key: [values]}. A field name never contains a colon, so the first colon ends the
    key; an indexed key (IP4.DNS[1], IP4.DNS[2]) is collected under the plain name."""
    out = {}
    for line in (text or "").splitlines():
        key, colon, value = line.partition(":")
        if not colon or not key.strip():
            continue
        out.setdefault(re.sub(r"\[\d+\]$", "", key.strip()), []).append(unescape_terse(value))
    return out


def one(kv: dict, key: str) -> str:
    vals = kv.get(key) or [""]
    return "" if _empty(vals[0]) else vals[0].strip()


def many(kv: dict, key: str) -> list:
    return [v.strip() for v in kv.get(key, []) if not _empty(v)]


@dataclass(frozen=True)
class Device:
    name: str
    type: str
    state: str
    uuid: str = ""
    connection: str = ""


def parse_devices(status_text: str, active_text: str) -> list:
    """Ethernet devices that are connected through a profile: from `device status` and `connection show --active`."""
    profiles = {}
    for line in (active_text or "").splitlines():
        f = split_terse(line)
        if len(f) >= 4 and _UUID_RE.match(f[1]) and f[2] in ETHERNET_TYPES:
            profiles[f[3]] = (f[1], f[0])
    out = []
    for line in (status_text or "").splitlines():
        f = split_terse(line)
        if len(f) < 3:
            continue
        name, typ, state = f[0], f[1], f[2]
        if typ not in ETHERNET_TYPES or not _IFACE_RE.match(name) or not state.startswith("connected"):
            continue
        uuid, conn = profiles.get(name, ("", ""))
        if uuid:
            out.append(Device(name, "ethernet", "connected", uuid, conn))
    return out


# ================================================================== reading the current state (unprivileged)
def run_nmcli(args: list, timeout: float = 6.0) -> tuple:
    """(returncode, stdout, stderr). Never raises: a missing nmcli or a hang is a result, not an exception."""
    env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        p = subprocess.run(["nmcli"] + list(args), capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "nmcli is not installed"
    except subprocess.TimeoutExpired:
        return 124, "", "nmcli did not answer in time"
    except OSError as exc:
        return 126, "", str(exc)


PROFILE_FIELDS = "ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns,ipv4.dns-search,ipv4.ignore-auto-dns"


@dataclass
class Interface:
    name: str
    uuid: str
    connection: str
    mac: str = ""
    addresses: list = field(default_factory=list)
    gateway: str = ""
    dns: list = field(default_factory=list)
    domains: list = field(default_factory=list)
    profile: Profile = None
    profile_problem: str = ""


def read_interface(device: Device, run=None) -> Interface:
    run = run or run_nmcli                                         # looked up at call time, so a test can replace run_nmcli
    iface = Interface(device.name, device.uuid, device.connection)
    rc, out, _ = run(["-t", "-f", "GENERAL.HWADDR,IP4.ADDRESS,IP4.GATEWAY,IP4.DNS,IP4.DOMAIN", "device", "show", device.name])
    if rc == 0:
        kv = parse_kv(out)
        iface.mac = one(kv, "GENERAL.HWADDR")
        iface.addresses = many(kv, "IP4.ADDRESS")
        iface.gateway = one(kv, "IP4.GATEWAY")
        iface.dns = many(kv, "IP4.DNS")
        iface.domains = many(kv, "IP4.DOMAIN")
    rc, out, err = run(["-t", "-f", PROFILE_FIELDS, "connection", "show", "uuid", device.uuid])
    if rc != 0:
        iface.profile_problem = "the connection's settings could not be read"
    else:
        kv = parse_kv(out)
        try:
            iface.profile = parse_profile({k: (v[0] if v else "") for k, v in kv.items()})
        except NetError as exc:
            iface.profile_problem = f"{exc}; change it with nmcli on the console"
    return iface


def current_hostnames() -> dict:
    """The running host name and the configured (static) one. Plain file and socket reads: no privileges, no subprocess."""
    static = ""
    try:
        with open("/etc/hostname") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    static = line
                    break
    except OSError:
        pass
    return {"current": socket.gethostname(), "static": static}


def read_state(run=None) -> dict:
    """Everything the System page needs about names and addresses. Never raises."""
    run = run or run_nmcli
    state = {"available": False, "problem": "", "hostname": current_hostnames(), "interfaces": []}
    rc, status_out, err = run(["-t", "-f", "DEVICE,TYPE,STATE", "device", "status"])
    if rc != 0:
        state["problem"] = ("NetworkManager (nmcli) is not available here, so the network settings cannot be shown or changed from this page."
                            if rc in (124, 126, 127) else f"The network settings could not be read: {show((err or '').strip() or 'nmcli failed', 160)}")
        return state
    rc, active_out, err = run(["-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show", "--active"])
    if rc != 0:
        state["problem"] = f"The network connections could not be listed: {show((err or '').strip() or 'nmcli failed', 160)}"
        return state
    state["available"] = True
    state["interfaces"] = [read_interface(d, run) for d in parse_devices(status_out, active_out)]
    if not state["interfaces"]:
        state["problem"] = ("No Ethernet interface with an active connection was found. This page edits the connection of an Ethernet "
                            "interface that is up; other kinds of interface (bonds, VLANs, Wi-Fi) are not edited here.")
    return state
