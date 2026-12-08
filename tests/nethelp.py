"""A model of NetworkManager and the pieces around it, for the host name / IP address feature.

FakeNM stands in for network_action.NmHost: the same methods (nmcli, hostnamectl, arp_probe, ping, now, sleep, boot_id,
kernel_hostname), answering exactly the commands the code issues, with a controllable clock. sleep() advances the clock and runs
scheduled "user actions", so a test can say "at 20 seconds the user confirms" or "nobody ever confirms" and run the whole
state machine, including the 180-second timeout, instantly.

What this is and is not: it proves the code is consistent with THIS model of nmcli (the commands, their output format, the order
of operations, what happens on every failure). It is not a test against a real NetworkManager, which is why every command the
code sends is also recorded in `calls` and checked against the nmcli documentation's own examples in the tests.
"""
import os

from uapp.core import netcfg, network_action

UUID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
UUID2 = "11111111-2222-4333-8444-555555555555"
PW = "correct-horse-battery"                     # the web admin password the web tests create


def esc(text: str) -> str:
    """nmcli's terse escaping."""
    return text.replace("\\", "\\\\").replace(":", "\\:")


STATIC_PROFILE = {"ipv4.method": "manual", "ipv4.addresses": "10.0.0.5/24", "ipv4.gateway": "10.0.0.1", "ipv4.dns": "10.0.0.2,10.0.0.3",
                  "ipv4.dns-search": "corp.example.com", "ipv4.ignore-auto-dns": "yes"}
DHCP_PROFILE = {"ipv4.method": "auto", "ipv4.addresses": "", "ipv4.gateway": "", "ipv4.dns": "", "ipv4.dns-search": "", "ipv4.ignore-auto-dns": "no"}


class FakeNM:
    def __init__(self, profile=None, iface="ens192", conn_name="Wired connection 1", empty="--", list_sep=",", state_dir=None):
        self.iface, self.uuid, self.conn_name = iface, UUID, conn_name
        self.profiles = {UUID: dict(profile or STATIC_PROFILE)}
        self.devices = {iface: ("ethernet", "connected")}
        self.empty = empty                          # how nmcli prints an empty property: "--" or ""
        self.list_sep = list_sep
        self.dhcp_lease = "10.0.0.77/24"
        self.dhcp_up = True                         # does a DHCP server answer?
        self.active = self._derive_active(self.profiles[UUID])
        self.arp = {"10.0.0.1": 1, "10.0.9.1": 1}    # gateways that answer ARP
        self.arp_taken = set()                      # addresses that already answer ARP (duplicate address)
        self.have_arping, self.have_ping = True, True
        self.ping_ok = set()
        self.static_name, self.kernel = "uapp", "uapp"
        self.t = 1000.0
        self.boot = "boot-A"
        self.calls = []                             # ("nmcli", argv) / ("hostnamectl", argv) / ("arp", ...) in order
        self.fail = {}                              # {"modify": "message", "up": "message", "discover": "..."} -> that command fails
        self.fail_after = {}                        # {"modify": n}: the n-th modify (1-based) and later fail
        self.fail_modify_calls = set()              # {1}: only the 1st modify call fails (so the restore can still work)
        self.kernel_follows = True                  # does the running host name follow a successful hostnamectl?
        self.up_no_address = False                  # `up` succeeds but the interface never gets the address
        self.restore_fails = False                  # modify to the ORIGINAL settings fails (the worst case)
        self._modifies = 0
        self.original = dict(self.profiles[UUID])
        self.events = []                            # [(time, callable)] run by sleep()
        self.slept = 0.0

    # ------------------------------------------------------------ model
    def _derive_active(self, p):
        if p["ipv4.method"] == "manual":
            return [a for a in p["ipv4.addresses"].replace(" ", "").split(",") if a]
        if p["ipv4.method"] == "auto":
            return [self.dhcp_lease] if self.dhcp_up else []
        return []

    def _show(self, value):
        return value if value else self.empty

    def _addresses_text(self, p):
        return (self.list_sep + ("" if self.list_sep == "," else " ")).join([a for a in p["ipv4.addresses"].replace(" ", "").split(",") if a])

    def at(self, seconds_from_now: float, fn):
        self.events.append((self.t + seconds_from_now, fn))

    # ------------------------------------------------------------ the host interface
    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds
        self.slept += seconds
        due = [e for e in self.events if e[0] <= self.t]
        self.events = [e for e in self.events if e[0] > self.t]
        for _, fn in sorted(due, key=lambda e: e[0]):
            fn()

    def boot_id(self):
        return self.boot

    def kernel_hostname(self):
        return self.kernel

    def have(self, name):
        return self.have_arping if name == "arping" else self.have_ping if name == "ping" else True

    def arp_probe(self, iface, ip, dad, wait=3):
        self.calls.append(("arp", ("dad" if dad else "probe", iface, ip)))
        if not self.have_arping:
            return None
        self.t += wait if dad else 0.2
        if dad:
            return 1 if ip in self.arp_taken else 0
        return self.arp.get(ip, 0)

    def ping(self, ip, wait=3):
        self.calls.append(("ping", ip))
        return (ip in self.ping_ok) if self.have_ping else None

    def hostnamectl(self, args, timeout=20):
        self.calls.append(("hostnamectl", list(args)))
        if "hostnamectl" in self.fail:
            return 1, "", self.fail["hostnamectl"]
        if args == ["--static"]:
            return 0, self.static_name + "\n", ""
        if args[:3] == ["set-hostname", "--static", "--transient"] and len(args) == 4:
            if "hostnamectl_noop" in self.fail:                      # succeeds but does not change anything
                return 0, "", ""
            self.static_name = args[3]
            if self.kernel_follows:
                self.kernel = args[3]
            return 0, "", ""
        return 1, "", f"Unknown command {args}"

    def nmcli(self, args, timeout=60):
        args = list(args)
        self.calls.append(("nmcli", args))
        a = args
        if a[:2] == ["-w", "30"]:
            a = a[2:]
        if a[:3] == ["-t", "-f", "DEVICE,TYPE,STATE"] and a[3:] == ["device", "status"]:
            if "discover" in self.fail:
                return 8, "", self.fail["discover"]
            lines = ["lo:loopback:unmanaged"] + [f"{d}:{t}:{s}" for d, (t, s) in self.devices.items()]
            return 0, "\n".join(lines) + "\n", ""
        if a[:3] == ["-t", "-f", "NAME,UUID,TYPE,DEVICE"] and a[3:] == ["connection", "show", "--active"]:
            return 0, f"{esc(self.conn_name)}:{self.uuid}:802-3-ethernet:{self.iface}\nlo:99999999-9999-4999-8999-999999999999:loopback:lo\n", ""
        if a[:3] == ["-t", "-f", netcfg.PROFILE_FIELDS] and a[3:5] == ["connection", "show"] and a[5] == "uuid":
            p = self.profiles.get(a[6])
            if p is None:
                return 10, "", f"Error: {a[6]} - no such connection profile."
            out = []
            for k in ("ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns", "ipv4.dns-search", "ipv4.ignore-auto-dns"):
                v = self._addresses_text(p) if k == "ipv4.addresses" else p[k]
                out.append(f"{k}:{esc(self._show(v)) if k != 'ipv4.method' and k != 'ipv4.ignore-auto-dns' else v}")
            return 0, "\n".join(out) + "\n", ""
        if a[:2] == ["-t", "-f"] and a[3:5] == ["device", "show"]:
            fields, dev = a[2].split(","), a[5]
            if dev != self.iface:
                return 10, "", f"Error: Device '{dev}' not found."
            out = []
            if "GENERAL.HWADDR" in fields:
                out.append("GENERAL.HWADDR:" + esc("52:54:00:12:34:56"))
            if "IP4.ADDRESS" in fields:
                out += [f"IP4.ADDRESS[{i + 1}]:{x}" for i, x in enumerate(self.active)]
            if "IP4.GATEWAY" in fields:
                gw = self.profiles[self.uuid]["ipv4.gateway"] if self.active else ""
                out.append(f"IP4.GATEWAY:{gw}")
            if "IP4.DNS" in fields:
                out += [f"IP4.DNS[{i + 1}]:{x}" for i, x in enumerate([d for d in self.profiles[self.uuid]["ipv4.dns"].split(",") if d])]
            if "IP4.DOMAIN" in fields:
                out += [f"IP4.DOMAIN[{i + 1}]:{x}" for i, x in enumerate([d for d in self.profiles[self.uuid]["ipv4.dns-search"].split(",") if d])]
            return 0, "\n".join(out) + "\n", ""
        if a[:4] == ["connection", "modify", "uuid", self.uuid] or (a[:3] == ["connection", "modify", "uuid"]):
            return self._modify(a)
        if a[:4] == ["connection", "up", "uuid", self.uuid]:
            return self._up()
        return 2, "", f"Error: unexpected nmcli arguments in the fake: {a}"

    def _modify(self, a):
        self._modifies += 1
        if (self._modifies in self.fail_modify_calls or "modify" in self.fail
                or (self.fail_after.get("modify") and self._modifies >= self.fail_after["modify"])):
            return 2, "", self.fail.get("modify") or "Error: failed to modify ipv4.addresses: invalid IP address."
        pairs = a[4:]
        if len(pairs) % 2:
            return 2, "", "Error: missing value"
        new = dict(self.profiles[a[3]])
        for k, v in zip(pairs[::2], pairs[1::2]):
            if k not in new:
                return 2, "", f"Error: invalid property '{k}'"
            new[k] = v
        if new["ipv4.method"] == "manual" and not new["ipv4.addresses"]:
            return 2, "", "Error: Failed to modify connection: ipv4.addresses: this property cannot be empty for 'method=manual'"
        if self.restore_fails and new == self.original:
            return 2, "", "Error: NetworkManager is not running"
        self.profiles[a[3]] = new
        return 0, "", ""

    def _up(self):
        if "up" in self.fail:
            return 4, "", self.fail["up"]
        self.t += 2
        p = self.profiles[self.uuid]
        self.active = [] if self.up_no_address and p != self.original else self._derive_active(p)
        return 0, "Connection successfully activated\n", ""

    # ------------------------------------------------------------ for assertions
    @property
    def profile(self):
        return dict(self.profiles[self.uuid])

    def nmcli_calls(self):
        return [c[1] for c in self.calls if c[0] == "nmcli"]

    def modifies(self):
        return [c for c in self.nmcli_calls() if c[:2] == ["connection", "modify"] or c[2:4] == ["connection", "modify"]]

    def ups(self):
        return [c for c in self.nmcli_calls() if "up" in c[:4] and "connection" in c[:4]]


def write_request(body: dict, mode: int = 0o600) -> str:
    """Write /run/uapp/network-request.json the way the web side does."""
    import json
    path = network_action.request_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(body, f)
    os.chmod(path, mode)
    return path


def net_body(**over):
    body = {"kind": "network", "interface": "ens192", "mode": "static", "address": "10.0.9.5", "prefix": 24, "gateway": "10.0.9.1",
            "dns": ["10.0.9.2"], "search": ["new.example.com"], "requested_by": "admin", "authenticated_as": "cody"}
    body.update(over)
    return body


def host_body(name="uapp-02", **over):
    body = {"kind": "hostname", "hostname": name, "requested_by": "admin", "authenticated_as": "cody"}
    body.update(over)
    return body


def signal_confirm():
    open(network_action.confirm_path(), "w").close()


def signal_revert():
    open(network_action.revert_path(), "w").close()


class TwoNics:
    """A scripted nmcli with two Ethernet interfaces, to see the selector."""
    def __call__(self, args, timeout=6.0):
        j = " ".join(args)
        if "device status" in j:
            return 0, "ens192:ethernet:connected\nens224:ethernet:connected\n", ""
        if "connection show --active" in j:
            return 0, (f"A:{UUID}:802-3-ethernet:ens192\nB:{UUID2}:802-3-ethernet:ens224\n"), ""
        if "device show ens192" in j:
            return 0, "IP4.ADDRESS[1]:10.0.0.5/24\nIP4.GATEWAY:10.0.0.1\n", ""
        if "device show ens224" in j:
            return 0, "IP4.ADDRESS[1]:192.168.5.9/24\nIP4.GATEWAY:192.168.5.1\n", ""
        if UUID in j and "connection show" in j:
            return 0, "ipv4.method:manual\nipv4.addresses:10.0.0.5/24\nipv4.gateway:10.0.0.1\nipv4.dns:10.0.0.2\nipv4.dns-search:\nipv4.ignore-auto-dns:yes\n", ""
        if UUID2 in j and "connection show" in j:
            return 0, "ipv4.method:auto\nipv4.addresses:\nipv4.gateway:\nipv4.dns:\nipv4.dns-search:\nipv4.ignore-auto-dns:no\n", ""
        return 0, "", ""
