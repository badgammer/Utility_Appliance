r"""
Change the appliance's host name or IPv4 address from the web UI, with a safety net.

PRIVILEGE. Same pattern as plugin_action.py (read that first); only the action differs:

    web process (uapp, unprivileged)                       root
    --------------------------------                       ----
    1. validate what was typed (netcfg.py)
    2. require a Linux sudo-user's password (PAM)
    3. write /run/uapp/network-request.json   (atomic)
    4. sudo systemctl start --no-block                   -> uapp-network-action.service
       uapp-network-action.service                         python -m uapp.core.network_action
                                                           5. re-validate the request from scratch (hostile input)
                                                           6. do it, writing /run/uapp/system/network-status.json

The request file is written by the less-trusted account, so the root side treats it as hostile: a regular file opened with
O_NOFOLLOW, owned by root or the service account, tiny, JSON, and every field re-validated by netcfg. Nothing from it reaches a
shell: the root side only ever builds argument LISTS for nmcli and hostnamectl, from values netcfg has parsed.

THE SAFETY NET (IP changes only). Changing the address of a machine you are connected to over that address can lock you out for
good if a value is wrong. So a change is a PROPOSAL until it is confirmed:

    checking    the interface and its connection profile exist, and the profile's current settings can be PARSED AND WRITTEN
                BACK EXACTLY (netcfg.parse_profile). If not, nothing is changed: this feature never alters what it cannot restore.
                A static address is probed (ARP) so a taken address is refused before anything changes.
    applying    the old settings are saved to a root-only marker (/var/lib/uapp-network/pending.json), then the profile is
                changed and re-activated. The new address must really appear on the interface and the gateway must answer ARP,
                or the old settings are put back at once.
    pending     the change waits CONFIRM_SECONDS for a confirmation. It can only be given by someone who can reach the appliance
                on its NEW address and sign in there, which is exactly what has to work. Confirm: kept. "Revert", or no answer: the
                old settings are put back.
    if this process dies in any way (killed, timed out), ExecStopPost runs `settle`, which puts the old settings back; if the
    machine restarts, uapp-network-recover.service does (the marker is per boot: boot_id).

What this does and does not protect against: it protects against a wrong value, an unreachable subnet, a typo, a gateway that is
not there. It does not protect against a person who confirms a change that works for them but breaks other users of the appliance
(for example moving it to a subnet that the monitored devices cannot reach). And, like the other pages, the step-up password check
stops someone with only a logged-in browser session; it does not stop a compromised web process, which could write the request and
call the same sudo rule itself.

Host names are changed immediately and need no confirmation: they cannot lock anyone out.

Everything that touches the operating system goes through a `host` object (NmHost here, a fake in the tests), and time goes
through host.now()/host.sleep(), so every path below, including the timeout and the failures, is exercised without a real
NetworkManager and without waiting.
"""
import contextlib
import datetime
import fcntl
import json
import logging
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time

from uapp.core import netcfg, paths, plugin_action, system
from uapp.core.netcfg import NetError

log = logging.getLogger("uapp.network_action")

UNIT = "uapp-network-action.service"
# The exact argv the web process runs. iso-build/sudoers.d/uapp-updates must allow exactly this line (a test compares them).
START_ARGV = ["sudo", "-n", "systemctl", "start", "--no-block", UNIT]

CONFIRM_SECONDS = 180             # how long a change waits for confirmation before it is undone
POLL_SECONDS = 1.0
VERIFY_SECONDS = 30               # how long the new (or restored) address may take to appear
GATEWAY_SECONDS = 10              # how long the gateway may take to answer ARP
DAD_SECONDS = 3
NMCLI_TIMEOUT = 60
MAX_REQUEST_BYTES = 4096
STALE_RUNNING_SECONDS = 15 * 60
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
STALE_MESSAGE = ("The network change stopped unexpectedly. If it was waiting for confirmation, the old settings are put back by the "
                 "safety net. Check with: sudo uappctl network status")


class ActionError(Exception):
    """Message is safe to show an operator."""


class StepFailed(ActionError):
    """One step of a change failed. The old settings are put back."""


# ------------------------------------------------------------------ paths
def request_path() -> str:
    return os.path.join(paths.run(), "network-request.json")


def confirm_path() -> str:
    return os.path.join(paths.run(), "network-confirm")


def revert_path() -> str:
    return os.path.join(paths.run(), "network-revert")


def status_dir() -> str:
    return os.path.join(paths.run(), "system")


def status_path() -> str:
    return os.path.join(status_dir(), "network-status.json")


def log_path() -> str:
    return os.path.join(status_dir(), "network-action.log")


def lock_path() -> str:
    return os.path.join(status_dir(), "network.lock")


def state_dir() -> str:
    """Root-only and persistent (it must survive a restart). NOT under /var/lib/uapp: the web account owns that."""
    if os.environ.get("UAPP_NET_STATE"):
        return os.environ["UAPP_NET_STATE"]
    return paths.var() + "-network" if system.simulated() else "/var/lib/uapp-network"


def marker_path() -> str:
    return os.path.join(state_dir(), "pending.json")


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean(text, limit: int = 160) -> str:
    return re.sub(r"[^\x20-\x7e]", "?", str(text or "")).strip()[:limit]


# ================================================================== web side (unprivileged)
def get_status() -> dict:
    try:
        with open(status_path()) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _unit_active() -> bool:
    from uapp.core import system_updates
    code, out, _ = system_updates._run(["systemctl", "is-active", UNIT])
    return out.strip() in ("active", "activating")


def is_running() -> bool:
    return _unit_active()


def effective_status(check_unit: bool = True) -> dict:
    """The status file, plus `seconds_left` while a change waits for confirmation, and a stuck 'running'/'pending' recognised as dead.
    check_unit=False skips the systemctl call (used on every page for the banner)."""
    st = dict(get_status())
    now = time.time()
    state = st.get("state")
    if state == "pending":
        deadline = float(st.get("deadline") or 0)
        st["seconds_left"] = max(0, int(deadline - now))
        if check_unit and now - deadline > 20 and not is_running():
            st.update(state="failed", message=STALE_MESSAGE)
    elif state == "running":
        started = float(st.get("started_epoch") or now)
        if check_unit and now - started > STALE_RUNNING_SECONDS and not is_running():
            st.update(state="failed", message=STALE_MESSAGE)
    return st


def banner_status() -> dict:
    """What the pending-change banner needs on every page, or {} when nothing is in progress. Cheap: one small file read."""
    st = effective_status(check_unit=False)
    return st if st.get("state") in ("running", "pending") else {}


def busy() -> bool:
    st = effective_status(check_unit=False)
    return st.get("state") in ("running", "pending") or is_running()


def _write_signal(path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    os.close(fd)


def _queue(body: dict, requested_by: str, authenticated_as: str, what: str) -> tuple:
    if busy():
        return False, "A network or host name change is already in progress. Wait for it to finish."
    body = dict(body, requested_by=_clean(requested_by, 60), authenticated_as=_clean(authenticated_as, 60),
                requested_at=_now_iso())
    os.makedirs(os.path.dirname(request_path()), exist_ok=True)
    tmp = request_path() + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(body))
    os.replace(tmp, request_path())
    for stale in (confirm_path(), revert_path()):                 # a signal left over from an earlier run must not count
        with contextlib.suppress(OSError):
            os.unlink(stale)
    from uapp.core import system_updates
    code, out, err = system_updates._run(START_ARGV)
    if code != 0:
        with contextlib.suppress(OSError):
            os.unlink(request_path())
        log.error("Could not start %s: %s", UNIT, err or out)
        return False, f"Could not start the {what}: {(err or out or 'unknown error').strip()[:300]}"
    log.info("%s requested by web user '%s' (step-up: Linux user '%s')", what.capitalize(), _clean(requested_by, 60), _clean(authenticated_as, 60))
    return True, ""


def request_hostname(raw: str, requested_by: str, authenticated_as: str) -> tuple:
    """Queue a host name change. Step-up authentication is the CALLER's job (views.py). Returns (ok, message)."""
    try:
        name = netcfg.parse_hostname(raw)
    except NetError as exc:
        return False, str(exc)
    ok, message = _queue({"kind": "hostname", "hostname": name}, requested_by, authenticated_as, "host name change")
    if not ok:
        return False, message
    return True, f"Changing the host name to {name}. This page shows the result in a moment."


def request_network(req: netcfg.NetworkRequest, requested_by: str, authenticated_as: str, state: dict = None) -> tuple:
    """Queue an IPv4 change. `req` was validated by netcfg. Returns (ok, message, queued): queued is False when nothing was started
    (an error, or the settings were already in place). Checks the interface and that the profile can be restored before anything is
    queued, so the common mistakes are answered here instead of in a status file."""
    state = state if state is not None else netcfg.read_state()
    if not state["available"]:
        return False, state["problem"], False
    iface = next((i for i in state["interfaces"] if i.name == req.interface), None)
    if iface is None:
        return False, f"{req.interface} is not an Ethernet interface with an active connection.", False
    if iface.profile is None:
        return False, f"The settings of {req.interface} cannot be changed here: {iface.profile_problem}.", False
    if netcfg.profile_matches_request(iface.profile, req):
        return True, "Nothing to change: the appliance already has these settings.", False
    ok, message = _queue({"kind": "network", **req.as_dict()}, requested_by, authenticated_as, "network change")
    if not ok:
        return False, message, False
    extra = " ".join(netcfg.advisories(req))
    return True, ("Applying the network change. It stays in effect only if you confirm it within "
                  f"{CONFIRM_SECONDS // 60} minutes from the new address; otherwise the old settings come back by themselves." + (" " + extra if extra else "")), True


def _signal(path: str, ok_message: str) -> tuple:
    st = effective_status(check_unit=False)
    if st.get("state") != "pending" or st.get("seconds_left", 0) <= 0:
        return False, "There is no network change waiting for confirmation."
    _write_signal(path)
    return True, ok_message


def confirm() -> tuple:
    """Keep the pending change. Only the web login is required: this just says 'yes' to something already authorised."""
    return _signal(confirm_path(), "Confirmed. The new network settings are kept.")


def revert() -> tuple:
    return _signal(revert_path(), "Reverting to the previous network settings.")


# ================================================================== root side
def read_request() -> dict:
    """Read and validate the request file as hostile input. Raises ActionError. The result carries parsed, normalised values only."""
    try:
        # O_NONBLOCK: opening a FIFO planted at this path would otherwise block the root unit forever. It is then refused as "not a regular file".
        fd = os.open(request_path(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise ActionError("No network change was requested (request file missing).") from None
    except OSError as exc:
        raise ActionError(f"Request file could not be opened safely: {exc.strerror}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ActionError("Request is not a regular file.")
        if not plugin_action.owner_ok(st):
            raise ActionError("Request file has an unexpected owner; refusing it.")
        if st.st_size > MAX_REQUEST_BYTES:
            raise ActionError("Request file is too large.")
        raw = os.read(fd, MAX_REQUEST_BYTES + 1)
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        os.unlink(request_path())                                  # one request, one run
    try:
        req = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ActionError("Request is not valid JSON.") from None
    if not isinstance(req, dict):
        raise ActionError("Request is malformed.")
    out = {"requested_by": _clean(req.get("requested_by"), 60), "authenticated_as": _clean(req.get("authenticated_as"), 60)}
    try:
        if req.get("kind") == "hostname":
            out.update(kind="hostname", hostname=netcfg.parse_hostname(req.get("hostname")))
        elif req.get("kind") == "network":
            out.update(kind="network", network=netcfg.parse_network_request(req))
        else:
            raise ActionError("Request has an unknown kind.")
    except NetError as exc:
        raise ActionError(f"Request refused: {exc}") from None
    return out


class NmHost:
    """The operating system as the root side sees it. Tests substitute a fake with the same methods."""

    def _run(self, argv: list, timeout: float) -> tuple:
        env = {"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C"}
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
            return p.returncode, p.stdout, p.stderr
        except FileNotFoundError:
            return 127, "", f"{argv[0]} not found"
        except subprocess.TimeoutExpired:
            return 124, "", f"{argv[0]} did not finish in {int(timeout)} seconds"

    def nmcli(self, args: list, timeout: float = NMCLI_TIMEOUT) -> tuple:
        return self._run(["nmcli"] + list(args), timeout)

    def hostnamectl(self, args: list, timeout: float = 20) -> tuple:
        return self._run(["hostnamectl"] + list(args), timeout)

    def have(self, name: str) -> bool:
        return shutil.which(name, path=SAFE_PATH) is not None

    def arp_probe(self, iface: str, ip: str, dad: bool, wait: int = DAD_SECONDS):
        """Number of ARP replies for `ip`, or None if it cannot be told (no arping, or its output is not understood)."""
        if not self.have("arping"):
            return None
        argv = ["arping", "-c", "1", "-w", str(wait), "-I", iface] + (["-D"] if dad else []) + [ip]
        rc, out, err = self._run(argv, wait + 10)
        return parse_arping(out + "\n" + err)

    def ping(self, ip: str, wait: int = 3):
        if not self.have("ping"):
            return None
        rc, _, _ = self._run(["ping", "-c", "1", "-W", str(wait), ip], wait + 5)
        return rc == 0

    def kernel_hostname(self) -> str:
        return socket.gethostname()

    def boot_id(self) -> str:
        try:
            with open("/proc/sys/kernel/random/boot_id") as f:
                return f.read().strip()
        except OSError:
            return ""

    def now(self) -> float:
        return time.time()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


def parse_arping(text: str):
    """Replies counted from iputils arping's output ('Received N response(s)' or 'Unicast reply from' lines). The exit status is NOT
    used: it has meant different things in different iputils releases. None when the output says nothing either way."""
    m = re.search(r"Received\s+(\d+)\s+response", text or "")
    if m:
        return int(m.group(1))
    replies = len(re.findall(r"(?:Unicast|Broadcast)\s+reply\s+from", text or ""))
    return replies if replies else None


# ------------------------------------------------------------------ status and log
class Journal:
    """The status file the web page reads, and the log under it."""

    def __init__(self, append: bool = False):
        """append=True (recover, settle): keep the failed run's log and status, which are the record of what went wrong."""
        os.makedirs(status_dir(), exist_ok=True)
        fd = os.open(log_path(), os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC) | os.O_NOFOLLOW, 0o644)
        self.f = os.fdopen(fd, "a" if append else "w")
        self.fields = dict(get_status()) if append else {}

    def log(self, message: str) -> None:
        self.f.write(f"{_now_iso()} {message}\n")
        self.f.flush()
        log.info("%s", message)

    def status(self, **fields) -> None:
        self.fields.update(fields)
        tmp = status_path() + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.fields, f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, status_path())

    def close(self) -> None:
        self.f.close()


@contextlib.contextmanager
def _lock():
    os.makedirs(status_dir(), exist_ok=True)
    fd = os.open(lock_path(), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise ActionError("Another network change is already running.") from None
    try:
        yield
    finally:
        os.close(fd)


# ------------------------------------------------------------------ the marker (persistent, root-only)
def _expected_owner(st) -> bool:
    return st.st_uid == 0 or (system.simulated() and st.st_uid == os.geteuid())


def _secure_state_dir() -> str:
    d = state_dir()
    if os.path.islink(d):
        raise ActionError(f"{d} is a symbolic link; refusing to use it.")
    os.makedirs(d, mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or not _expected_owner(st):
        raise ActionError(f"{d} is not a directory owned by root; refusing to use it.")
    if st.st_mode & 0o077:
        os.chmod(d, 0o700)
    return d


def save_marker(marker: dict) -> None:
    d = _secure_state_dir()
    tmp = os.path.join(d, "pending.json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(marker, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, marker_path())


def clear_marker() -> None:
    with contextlib.suppress(OSError):
        os.unlink(marker_path())


def load_marker():
    """The pending-change marker, validated, or None. A marker that is not what this module wrote is removed and refused."""
    try:
        fd = os.open(marker_path(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        clear_marker()
        raise ActionError(f"The pending-change marker could not be opened safely ({exc.strerror}); it was removed.") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not _expected_owner(st) or st.st_mode & 0o077 or st.st_size > MAX_REQUEST_BYTES:
            clear_marker()
            raise ActionError("The pending-change marker has the wrong owner, permissions or size; it was removed.")
        raw = os.read(fd, MAX_REQUEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        m = json.loads(raw.decode("utf-8"))
        if not (isinstance(m, dict) and m.get("version") == 1 and m.get("kind") == "network"):
            raise ValueError("not a version 1 network marker")
        if not netcfg.valid_uuid(m.get("uuid")) or not netcfg.valid_interface(m.get("interface")):
            raise ValueError("bad connection or interface")
        netcfg.profile_from_marker(m.get("previous"))
        if not isinstance(m.get("boot_id"), str):
            raise ValueError("no boot id")
    except (ValueError, NetError, UnicodeDecodeError) as exc:
        clear_marker()
        raise ActionError(f"The pending-change marker is not valid ({_clean(exc)}); it was removed.") from None
    return m


# ------------------------------------------------------------------ talking to NetworkManager
def modify_argv(uuid: str, profile: netcfg.Profile) -> list:
    """ONE modify call that sets every property this feature owns, so the profile is never half-changed (method manual with no
    address is invalid and NetworkManager refuses it). An empty string clears a property."""
    return ["connection", "modify", "uuid", uuid,
            "ipv4.method", profile.method,
            "ipv4.addresses", ",".join(profile.addresses),
            "ipv4.gateway", profile.gateway,
            "ipv4.dns", ",".join(profile.dns),
            "ipv4.dns-search", ",".join(profile.search),
            "ipv4.ignore-auto-dns", "yes" if profile.ignore_auto_dns else "no"]


def up_argv(uuid: str) -> list:
    return ["-w", "30", "connection", "up", "uuid", uuid]


def discover(host) -> list:
    rc, status_out, err = host.nmcli(["-t", "-f", "DEVICE,TYPE,STATE", "device", "status"])
    if rc != 0:
        raise ActionError(f"NetworkManager did not answer ({_clean(err) or 'nmcli failed'}).")
    rc, active_out, err = host.nmcli(["-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show", "--active"])
    if rc != 0:
        raise ActionError(f"NetworkManager did not list its connections ({_clean(err) or 'nmcli failed'}).")
    return netcfg.parse_devices(status_out, active_out)


def read_profile(host, uuid: str) -> netcfg.Profile:
    rc, out, err = host.nmcli(["-t", "-f", netcfg.PROFILE_FIELDS, "connection", "show", "uuid", uuid])
    if rc != 0:
        raise ActionError(f"The connection's settings could not be read ({_clean(err) or 'nmcli failed'}).")
    kv = netcfg.parse_kv(out)
    try:
        return netcfg.parse_profile({k: (v[0] if v else "") for k, v in kv.items()})
    except NetError as exc:
        raise ActionError(f"The connection has settings that cannot be put back exactly ({exc}), so this page will not change it. "
                          "Change it on the console with nmcli.") from None


def device_addresses(host, iface: str) -> list:
    rc, out, _ = host.nmcli(["-t", "-f", "IP4.ADDRESS", "device", "show", iface])
    return netcfg.many(netcfg.parse_kv(out), "IP4.ADDRESS") if rc == 0 else []


def apply_profile(host, uuid: str, profile: netcfg.Profile) -> None:
    rc, _, err = host.nmcli(modify_argv(uuid, profile))
    if rc != 0:
        raise StepFailed(f"NetworkManager refused the new settings: {_clean(err) or 'unknown error'}")
    rc, _, err = host.nmcli(up_argv(uuid))
    if rc != 0:
        raise StepFailed(f"The connection did not come up with the new settings: {_clean(err) or 'unknown error'}")


def wait_for_address(host, iface: str, profile: netcfg.Profile) -> list:
    """Wait until the interface really has the address the profile promises (any usable address for DHCP). Returns the addresses."""
    if profile.method not in ("manual", "auto") or (profile.method == "manual" and not profile.addresses):
        return device_addresses(host, iface)                       # disabled / link-local / shared: no address to wait for
    deadline = host.now() + VERIFY_SECONDS
    while True:
        addrs = device_addresses(host, iface)
        if profile.method == "manual":
            if profile.addresses[0] in addrs:
                return addrs
        elif any(netcfg.usable_cidr(a) for a in addrs):
            return addrs
        if host.now() >= deadline:
            want = profile.addresses[0] if profile.method == "manual" and profile.addresses else "an address from DHCP"
            raise StepFailed(f"The interface did not get {want} (it has: {', '.join(addrs) or 'no IPv4 address'}).")
        host.sleep(1)


def check_gateway(host, iface: str, gateway: str, journal) -> None:
    """The gateway must answer ARP on the new settings, or the change is undone at once. Skipped, with a note, if it cannot be tested."""
    deadline = host.now() + GATEWAY_SECONDS
    while True:
        n = host.arp_probe(iface, gateway, dad=False, wait=3)
        if n is None:
            alive = host.ping(gateway)
            if alive is None:
                journal.log(f"Could not test whether the gateway {gateway} answers (no arping or ping): relying on your confirmation.")
                return
            if alive:
                return
        elif n > 0:
            return
        if host.now() >= deadline:
            raise StepFailed(f"The gateway {gateway} did not answer on the new settings. Check the address and that it is on the same network.")
        host.sleep(1)


def _take_signal(path: str) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    ok = stat.S_ISREG(st.st_mode) and plugin_action.owner_ok(st)
    with contextlib.suppress(OSError):
        os.unlink(path)
    return ok


def wait_for_decision(host, deadline: float) -> str:
    """'confirm', 'revert' or 'timeout'. A confirmation that arrives in the same second as the deadline wins."""
    while True:
        if _take_signal(confirm_path()):
            return "confirm"
        if _take_signal(revert_path()):
            return "revert"
        if host.now() >= deadline:
            return "timeout"
        host.sleep(POLL_SECONDS)


def restore(host, marker: dict, journal) -> tuple:
    """Put the saved settings back. Never raises. Returns (ok, detail). The marker is ALWAYS removed afterwards: one attempt, so a
    stale marker can never undo a fix an operator makes by hand later."""
    uuid, iface = marker["uuid"], marker["interface"]
    try:
        prev = netcfg.profile_from_marker(marker["previous"])
        journal.log(f"Restoring the previous settings of {iface}: {prev.method} {', '.join(prev.addresses) or '-'}")
        rc, _, err = host.nmcli(modify_argv(uuid, prev))
        if rc != 0:
            return False, f"NetworkManager refused to restore the old settings: {_clean(err) or 'unknown error'}"
        rc, _, err = host.nmcli(up_argv(uuid))
        if rc != 0:
            return False, f"The old settings were written back but the connection did not come up: {_clean(err) or 'unknown error'}"
        try:
            wait_for_address(host, iface, prev)
        except StepFailed as exc:
            if prev.method == "auto":                              # written back and active; DHCP just has not answered yet
                return True, f"the old settings are active; {exc} Check your DHCP server"
            return False, str(exc)
        return True, ""
    except Exception as exc:  # noqa: BLE001 - restoring must never raise
        return False, f"{type(exc).__name__}: {_clean(exc)}"
    finally:
        clear_marker()


def _manual_fix_text(marker: dict) -> str:
    p = marker.get("previous") or {}
    return (f"To fix it by hand on the console: nmcli connection modify uuid {marker.get('uuid')} ipv4.method {p.get('method')} "
            f"ipv4.addresses \"{','.join(p.get('addresses') or [])}\" ipv4.gateway \"{p.get('gateway') or ''}\" "
            f"ipv4.dns \"{','.join(p.get('dns') or [])}\" && nmcli connection up uuid {marker.get('uuid')}")


# ------------------------------------------------------------------ the two actions
def _fail(journal, message: str, **extra) -> int:
    journal.log(f"FAILED: {message}")
    journal.status(state="failed", message=message, finished_at=_now_iso(), deadline=None, **extra)
    return 1


def static_hostname(host) -> str:
    rc, out, _ = host.hostnamectl(["--static"])
    return out.strip() if rc == 0 else ""


def do_hostname(host, journal, req: dict) -> int:
    name = req["hostname"]
    before = host.kernel_hostname()
    journal.status(state="running", kind="hostname", requested={"hostname": name}, previous={"hostname": before})
    if static_hostname(host) == name and before == name:
        journal.log(f"The host name is already {name}.")
        journal.status(state="ok", message=f"The host name is already {name}.", finished_at=_now_iso())
        return 0
    journal.log(f"Setting the host name {before} -> {name}")
    rc, _, err = host.hostnamectl(["set-hostname", "--static", "--transient", name])
    if rc != 0:
        return _fail(journal, f"The host name could not be changed: {_clean(err) or 'hostnamectl failed'}")
    saved = static_hostname(host)
    if saved != name:
        return _fail(journal, f"The host name was not saved (it is still '{_clean(saved)}').")
    message = f"The host name is now {name}."
    if host.kernel_hostname() != name:
        message += " The running name will follow at the next restart of the system."
    journal.log(message)
    journal.status(state="ok", message=message, finished_at=_now_iso())
    return 0


def do_network(host, journal, req: dict, window: float) -> int:
    net = req["network"]
    journal.status(state="running", kind="network", step="checking", interface=net.interface, mode=net.mode,
                   requested=net.as_dict(), started_epoch=host.now(), deadline=None)
    try:
        dev = next((d for d in discover(host) if d.name == net.interface), None)
        if dev is None:
            return _fail(journal, f"{net.interface} is not an Ethernet interface with an active connection.")
        prev = read_profile(host, dev.uuid)
        current = device_addresses(host, dev.name)
    except ActionError as exc:
        return _fail(journal, str(exc))
    desired = netcfg.desired_profile(net)
    journal.status(previous=prev.as_dict(), connection=dev.connection)
    if netcfg.profiles_equivalent(prev, desired):
        journal.status(state="ok", message="Nothing to change: the connection already has these settings.", finished_at=_now_iso())
        return 0
    if net.mode == "static" and net.static.address not in {a.split("/")[0] for a in current}:
        n = host.arp_probe(dev.name, net.static.address, dad=True)
        if n is None:
            journal.log("Could not check whether the address is already in use (no arping): continuing.")
        elif n > 0:
            return _fail(journal, f"{net.static.address} already answers on this network: another device is using it. Choose a free address.")
    marker = {"version": 1, "kind": "network", "uuid": dev.uuid, "interface": dev.name, "previous": prev.as_dict(),
              "created": host.now(), "boot_id": host.boot_id(), "window": window}
    try:
        save_marker(marker)
    except (ActionError, OSError) as exc:
        return _fail(journal, f"The safety record could not be saved, so nothing was changed: {_clean(exc)}")
    for stale in (confirm_path(), revert_path()):
        with contextlib.suppress(OSError):
            os.unlink(stale)

    outcome, reason, addresses = None, "", []
    try:
        journal.log(f"Applying {net.mode} settings to {dev.name} ({dev.connection}); previous: {prev.method} {', '.join(prev.addresses) or '-'}")
        journal.status(step="applying")
        apply_profile(host, dev.uuid, desired)
        addresses = wait_for_address(host, dev.name, desired)
        if desired.gateway:
            check_gateway(host, dev.name, desired.gateway, journal)
        deadline = host.now() + window
        journal.status(state="pending", step="waiting", deadline=deadline, window=window, addresses=addresses,
                       message=f"Waiting for you to confirm from {addresses[0].split('/')[0] if addresses else 'the new address'}.")
        journal.log(f"Applied. Waiting up to {int(window)} seconds for confirmation. Addresses now: {', '.join(addresses)}")
        outcome = {"confirm": "confirmed", "revert": "revert", "timeout": "timeout"}[wait_for_decision(host, deadline)]
    except StepFailed as exc:
        outcome, reason = "failed", str(exc)
    except Exception as exc:  # noqa: BLE001
        outcome, reason = "failed", f"Unexpected error: {type(exc).__name__}: {_clean(exc)}"
    finally:
        if outcome != "confirmed":
            if outcome is None:
                reason = "The change was interrupted."
            ok, detail = restore(host, marker, journal)
            text = {"revert": "You asked to revert.", "timeout": f"No confirmation arrived within {int(window)} seconds.",
                    "failed": reason, None: reason}[outcome]
            if ok:
                msg = f"{text} The previous network settings were restored." + (f" ({detail})" if detail else "")
                journal.log(msg)
                journal.status(state="reverted", message=msg, finished_at=_now_iso(), deadline=None)
            else:
                msg = f"{text} The previous settings could NOT be restored automatically: {detail}. {_manual_fix_text(marker)}"
                journal.log(msg)
                journal.status(state="failed", message=msg, finished_at=_now_iso(), deadline=None)
    if outcome == "confirmed":
        clear_marker()
        msg = f"The new network settings are confirmed and kept ({', '.join(addresses)})."
        journal.log(msg)
        journal.status(state="ok", message=msg, finished_at=_now_iso(), deadline=None)
        return 0
    return 1


def run_pending(host=None, window: float = None) -> int:
    """Entry point of uapp-network-action.service. Exit code 0 = the change succeeded (and, for an IP change, was confirmed)."""
    host = host or NmHost()
    window = CONFIRM_SECONDS if window is None else window
    journal = Journal()
    try:
        try:
            req = read_request()
        except ActionError as exc:
            journal.log(f"REFUSED: {exc}")
            journal.status(state="failed", kind="", message=str(exc), finished_at=_now_iso())
            return 2
        journal.status(requested_by=req["requested_by"], authenticated_as=req["authenticated_as"], started_at=_now_iso())
        journal.log(f"{req['kind']}: requested by web user '{req['requested_by']}', confirmed by Linux user '{req['authenticated_as']}'")
        try:
            with _lock():
                return do_hostname(host, journal, req) if req["kind"] == "hostname" else do_network(host, journal, req, window)
        except ActionError as exc:
            return _fail(journal, str(exc))
    finally:
        journal.close()


def recover(host=None) -> int:
    """uapp-network-recover.service, at boot: if the last boot ended with a change that was never confirmed, undo it."""
    host = host or NmHost()
    journal = Journal(append=True)
    try:
        try:
            marker = load_marker()
        except ActionError as exc:
            journal.log(f"Ignoring the pending-change marker: {exc}")
            return 0
        if marker is None:
            return 0
        if marker.get("boot_id") == host.boot_id() and host.boot_id():
            journal.log("A change is pending in this boot; the running action owns it. Nothing to recover.")
            return 0
        journal.status(state="running", kind="network", message="Undoing a network change that was never confirmed (the system restarted).")
        ok, detail = restore(host, marker, journal)
        if ok:
            journal.status(state="reverted", message="A network change was never confirmed before the system restarted; the previous settings were restored.",
                           finished_at=_now_iso(), deadline=None)
            return 0
        journal.status(state="failed", message=f"Could not restore the previous settings after a restart: {detail}. {_manual_fix_text(marker)}",
                       finished_at=_now_iso(), deadline=None)
        return 1
    finally:
        journal.close()


def settle(host=None) -> int:
    """ExecStopPost of the action unit: if the action process died with a change still unconfirmed (killed, timed out), undo it."""
    host = host or NmHost()
    journal = Journal(append=True)
    try:
        try:
            marker = load_marker()
        except ActionError as exc:
            journal.log(f"Ignoring the pending-change marker: {exc}")
            return 0
        if marker is None:
            return 0
        journal.log("The network action ended with a change still unconfirmed: undoing it.")
        ok, detail = restore(host, marker, journal)
        if ok:
            journal.status(state="reverted", message="The network change was interrupted before it was confirmed; the previous settings were restored.",
                           finished_at=_now_iso(), deadline=None)
            return 0
        journal.status(state="failed", message=f"The interrupted change could not be undone: {detail}. {_manual_fix_text(marker)}",
                       finished_at=_now_iso(), deadline=None)
        return 1
    finally:
        journal.close()


# ------------------------------------------------------------------ console
def status_text() -> str:
    """For `uappctl network status`."""
    st = effective_status(check_unit=False)
    lines = []
    state = st.get("state") or "idle"
    lines.append(f"State: {state}" + (f" ({st.get('kind')})" if st.get("kind") else ""))
    if st.get("message"):
        lines.append(st["message"])
    if state == "pending":
        lines.append(f"Waiting for confirmation: {st.get('seconds_left', 0)} seconds left, then the previous settings are restored.")
        lines.append("Confirm from the web UI (System page), or revert now: sudo uappctl network revert")
    m = None
    if system.is_root() or system.simulated():
        try:
            m = load_marker()
        except ActionError as exc:
            lines.append(str(exc))
    else:
        lines.append("(Run with sudo to also see whether an unconfirmed change is recorded.)")
    if m:
        lines.append(f"A change is recorded as unconfirmed; the previous settings (restored on revert or restart): {_manual_fix_text(m)}")
    return "\n".join(lines)


def console_revert(host=None, wait_seconds: float = 40) -> tuple:
    """`uappctl network revert` (root). Signals a running action to revert, or restores directly from the marker if none is running."""
    host = host or NmHost()
    st = effective_status(check_unit=False)
    if st.get("state") == "pending" and st.get("seconds_left", 0) > 0:
        _write_signal(revert_path())
        end = host.now() + wait_seconds
        while host.now() < end:
            now_state = get_status().get("state")
            if now_state in ("reverted", "failed", "ok"):
                return now_state == "reverted", get_status().get("message", "")
            host.sleep(1)
        return False, "The running action did not answer in time. Check: sudo uappctl network status"
    try:
        marker = load_marker()
    except ActionError as exc:
        return False, str(exc)
    if marker is None:
        return True, "Nothing to revert: no network change is waiting."
    journal = Journal(append=True)
    try:
        ok, detail = restore(host, marker, journal)
        journal.status(state="reverted" if ok else "failed",
                       message="The previous network settings were restored." if ok else f"Could not restore: {detail}. {_manual_fix_text(marker)}",
                       finished_at=_now_iso(), deadline=None)
        return ok, ("The previous network settings were restored." if ok else f"Could not restore: {detail}. {_manual_fix_text(marker)}")
    finally:
        journal.close()


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s network-action %(levelname)s %(message)s", stream=sys.stderr)
    if not system.simulated() and not system.is_root():
        print("The network action must run as root (it is started by systemd).", file=sys.stderr)
        return 2

    def _terminated(signum, _frame):
        raise SystemExit(f"stopped by signal {signum}")           # BaseException: the finally blocks run and put the old settings back
    cmd = args[0] if args else "run"
    if cmd == "run":
        signal.signal(signal.SIGTERM, _terminated)
        signal.signal(signal.SIGINT, _terminated)
        return run_pending()
    if cmd == "recover":
        return recover()
    if cmd == "settle":
        return settle()
    print("usage: python -m uapp.core.network_action [run|recover|settle]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
