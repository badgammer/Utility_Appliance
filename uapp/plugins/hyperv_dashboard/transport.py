"""
Talking to a node: one JEA endpoint per Hyper-V host, reached over WinRM with PowerShell remoting (PSRP) by pypsrp.

WHAT THE APPLIANCE CAN ASK FOR. Only the cmdlets in model.COLLECTORS, with the arguments validate_args() allows. They
are sent as commands (a cmdlet name plus parameters), never as script text: the endpoint runs in NoLanguage mode and
would refuse a script anyway, and it means nothing from the settings or the database can become code on a host.
Every collector is called with -Json, so the answer is ONE string (the envelope the node module builds) and nothing
depends on how a remoting client deserialises PowerShell objects.

SESSIONS. A session is a RunspacePool kept open between calls: signing in and creating a runspace costs far more than
the collector itself, and the fast tier is a few seconds. There is one session per (node, lane) because a runspace
runs one command at a time (see model.py). A session that fails is dropped and rebuilt on the next call. A call that
fails on a session that had been idle is retried once on a fresh one (the endpoint may have timed the idle session out)
before it is reported, because every collector is read-only and safe to repeat.

ERRORS. Everything that can go wrong is turned into a TransportError with a kind, which decides what the rest of the
plugin does about it:
    auth      the node rejected the sign-in               connectivity: the node is "unreachable"
    access    signed in, but not allowed to open the endpoint
    endpoint  the endpoint name is not registered on the node
    network   no route, refused, DNS, TLS certificate not trusted
    timeout   no answer in time (the call is stopped)
    collector the collector ran and failed, or the node module is older than this plugin    not connectivity
    protocol  the answer was not the envelope we expect                                      not connectivity
    setup     pypsrp is not installed                                                        not connectivity
pypsrp is imported on first use, not at import time: a plugin is loaded (and its web pages served) before its Python
requirement has been installed, and enabling it must not fail for want of the very package it is about to install.
"""
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass

from uapp.core import system
from uapp.plugins.hyperv_dashboard.model import (COLLECTORS, CONNECTIVITY_KINDS, CSV_PATH_RE, ENVELOPE_SCHEMA, check_scan_folder, is_address,
                                                 short_name)

log = logging.getLogger("hyperv-dashboard")

MAX_BYTES = 64 * 1024 * 1024
SLOW_MIN_TIMEOUT = 300           # storage, inventory and host info may legitimately take a while on a big node
VHD_TIMEOUT = 1800               # a VHD scan reads metadata of every disk file on a volume
POLL_SLICE = 5                   # seconds the node may hold one poll open before we check our own deadline


class TransportError(Exception):
    def __init__(self, kind: str, message: str, detail: str = ""):
        super().__init__(message)
        self.kind, self.message, self.detail = kind, message, detail

    @property
    def connectivity(self) -> bool:
        return self.kind in CONNECTIVITY_KINDS


@dataclass
class Conn:
    """Everything needed to open a session, as plain values (so a change is easy to detect)."""
    endpoint: str = "HvDashCollector"
    port: int = 5986
    ssl: bool = True
    auth: str = "ntlm"
    username: str = ""
    password: str = ""
    verify: object = True            # True, False, or the path of a CA bundle
    connect_timeout: int = 15
    call_timeout: int = 60

    @classmethod
    def from_config(cls, cfg: dict, ca_path: str = "") -> "Conn":
        verify = (ca_path or True) if cfg.get("verify_tls", True) else False
        return cls(cfg["endpoint"], cfg["port"], cfg["ssl"], cfg["auth"], cfg["username"], cfg["password"], verify,
                   cfg["connect_timeout"], cfg["call_timeout"])


# ------------------------------------------------------------------ what may be asked
def validate_args(collector: str, args) -> dict:
    """The parameters a collector may be called with. Raises ValueError for anything else."""
    if collector not in COLLECTORS:
        raise ValueError(f"'{collector}' is not a collector this plugin can call.")
    args = dict(args or {})
    clean = {}
    if collector == "vhd_scan":
        csv_paths, folders = args.pop("CsvPath", None), args.pop("Folder", None)
        if bool(csv_paths) == bool(folders):
            raise ValueError("vhd_scan needs exactly one of CsvPath (cluster volumes) or Folder (a standalone host's VM folders).")
        if csv_paths:
            if not isinstance(csv_paths, (list, tuple)):
                raise ValueError("CsvPath must be a list of volume paths.")
            for p in csv_paths:
                if not isinstance(p, str) or not CSV_PATH_RE.match(p) or ".." in p:
                    raise ValueError(f"'{str(p)[:80]}' is not a volume root (C:\\ClusterStorage\\<volume>).")
            clean["CsvPath"] = list(csv_paths)
        else:
            if not isinstance(folders, (list, tuple)):
                raise ValueError("Folder must be a list of folder paths.")
            for p in folders:
                why = check_scan_folder(p)
                if why:
                    raise ValueError(f"'{str(p)[:80]}' {why}.")
            clean["Folder"] = list(folders)
    if args:
        raise ValueError(f"{collector} takes no such parameter(s): {', '.join(sorted(args))}")
    return clean


def timeout_for(collector: str, conn: Conn) -> float:
    spec = COLLECTORS[collector]
    if collector == "vhd_scan":
        return float(VHD_TIMEOUT)
    return float(conn.call_timeout if spec.lane == "fast" else max(conn.call_timeout, SLOW_MIN_TIMEOUT))


def parse_envelope(text, collector: str, node: str = "") -> dict:
    """The envelope a collector returned, validated. Raises TransportError('protocol') when it is not what we expect."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if not isinstance(text, str):
        raise TransportError("protocol", f"{node or 'The node'} returned a {type(text).__name__}, not the expected JSON text.")
    if len(text) > MAX_BYTES:
        raise TransportError("protocol", f"{node or 'The node'} returned more than {MAX_BYTES // (1024 * 1024)} MB; refusing it.")
    try:
        env = json.loads(text)
    except ValueError:
        raise TransportError("protocol", f"{node or 'The node'} returned something that is not JSON.", text[:200]) from None
    if not isinstance(env, dict) or "data" not in env:
        raise TransportError("protocol", f"{node or 'The node'} returned JSON that is not a collector envelope.", text[:200])
    if env.get("schema") != ENVELOPE_SCHEMA:
        raise TransportError("protocol", f"{node or 'The node'} speaks envelope schema {env.get('schema')!r}; this plugin "
                             f"understands {ENVELOPE_SCHEMA}. Update the node kit and the plugin together.")
    if env.get("collector") != collector:
        raise TransportError("protocol", f"Asked {node or 'the node'} for {collector} but got {env.get('collector')!r}.")
    claimed = env.get("node")
    if node and claimed and not is_address(node) and short_name(str(claimed)) != short_name(node):
        raise TransportError("protocol", f"Asked {node} but the answer says it came from {claimed}. List every host by its own name, "
                             "not by an alias (such as the cluster name), or its data would be filed under the wrong host.")
    env["bytes"] = len(text)
    return env


# ------------------------------------------------------------------ turning exceptions into kinds
_PROVIDER_FAULT_RE = re.compile(r"Provider Fault:\s*(.*?)\)*\s*$", re.S)


def provider_fault(text: str) -> str:
    """The node's own words from a WSMan fault ('... Provider Fault: Could not find the role capability ...'), one line, or ''."""
    m = _PROVIDER_FAULT_RE.search(text or "")
    return " ".join(m.group(1).split()) if m else ""


def classify(exc: Exception, node: str, conn: Conn) -> TransportError:
    """The TransportError for an exception raised while opening a session or running a command."""
    if isinstance(exc, TransportError):
        return exc
    name, text = type(exc).__name__, str(exc)
    low = text.lower()
    code = getattr(exc, "code", None)
    detail = f"{name}: {text}"[:400]
    if name == "AuthenticationError" or "credentials were rejected" in low or "401" in low and "unauthorized" in low \
            or "invalid username or password" in low or "logon failure" in low:
        return TransportError("auth", f"{node} rejected the sign-in. Check the username and password on the Nodes page, "
                              "and that the account is not locked out or expired.", detail)
    if "role capabilit" in low and ("could not find" in low or "cannot find" in low or "not found" in low):
        # The endpoint exists and the sign-in worked, but Windows cannot find the endpoint's role definition (HvDashCollector.psrc). The
        # cause is where the module was installed: an older installer put it in a version folder, which Windows does not search.
        return TransportError("endpoint", f"{node} accepted the sign-in and has the '{conn.endpoint}' endpoint, but the endpoint cannot find its role "
                              f"definition ({conn.endpoint}.psrc): the node module is not where Windows looks for it. Download a new "
                              "Install-HvDash.ps1 from the Nodes page and run it again on that host (an installer from before plugin version 1.1.1 "
                              "put the module in a version folder, which Windows does not search).", detail)
    if "session configuration" in low or "cannot find the" in low and "configuration" in low \
            or "no such session" in low or code == 2150858882:
        return TransportError("endpoint", f"{node} has no '{conn.endpoint}' endpoint. Run Install-HvDashNode.ps1 on that "
                              "node, or correct the endpoint name on the Nodes page.", detail)
    if "access is denied" in low or "access denied" in low or code == 5:
        return TransportError("access", f"{node} accepted the sign-in but refused the connection: this account is not allowed "
                              f"to open the '{conn.endpoint}' endpoint. Add it to the connect group the node was installed with.", detail)
    if "timeout" in name.lower() or "timed out" in low:
        return TransportError("timeout", f"{node} did not answer in time.", detail)
    if "certificate verify failed" in low or name in ("SSLError", "SSLCertVerificationError") or "ssl" in name.lower() and "cert" in low:
        return TransportError("network", f"The TLS certificate presented by {node} is not trusted. Add the CA that issued it "
                              "on the Nodes page, or turn off certificate checking for a lab. The Nodes page's 'Check certificate' button shows what the host "
                              "presents and why it is or is not accepted.", detail)
    if name in ("ConnectionError", "ConnectionRefusedError", "NewConnectionError", "MaxRetryError", "gaierror", "OSError") \
            or "max retries exceeded" in low or "name or service not known" in low or "connection refused" in low \
            or "no route to host" in low or "network is unreachable" in low or "failed to establish" in low:
        return TransportError("network", f"Could not reach {node} on port {conn.port}: {text[:160]}", detail)
    if name == "WinRMTransportError":
        return TransportError("network", f"WinRM on {node} answered with an error: {text[:160]}", detail)
    fault = provider_fault(text)
    if fault:                                                   # a fault the node itself reported: its own words are the useful part
        return TransportError("protocol", f"{node} reported: {fault[:300]}", detail)
    return TransportError("protocol", f"Unexpected error talking to {node}: {name}: {text[:200]}", detail)


def _clean(text, limit: int) -> str:
    return " ".join(str(text).split())[:limit]


def _exception_message(exc) -> str:
    """The text of the .NET exception inside a PowerShell error record, in whatever form pypsrp hands it over (a string, an object with a message,
    or a generic object whose properties are in dictionaries). '' if there is none."""
    if exc is None:
        return ""
    if isinstance(exc, str):
        return exc
    for attr in ("message", "Message"):
        v = getattr(exc, attr, None)
        if isinstance(v, str) and v.strip():
            return v
    for bag in ("adapted_properties", "extended_properties"):
        d = getattr(exc, bag, None)
        if isinstance(d, dict):
            for key in ("Message", "message"):
                v = d.get(key)
                if isinstance(v, str) and v.strip():
                    return v
    v = getattr(exc, "to_string", None)
    return v if isinstance(v, str) and v.strip() else ""


def error_parts(rec) -> tuple:
    """(text, detail) for one PowerShell error record. `text` leads with the exception's own message ('A parameter cannot be found that matches
    parameter name First') and ends with the error id in brackets ([NamedParameterNotFound,Select-Object]). Earlier versions returned only the
    category line ('InvalidArgument: (:) [ForEach-Object], ParameterBindingException'), which hid the one part that says what is wrong.
    `detail` carries the category line and the script stack trace (module file and line number), for the Collectors page and the log."""
    if isinstance(rec, str):
        return _clean(rec, 400), ""
    exc = _exception_message(getattr(rec, "exception", None))
    category = str(getattr(rec, "message", "") or getattr(rec, "details_message", "") or getattr(rec, "reason", "") or "")
    error_id = str(getattr(rec, "fq_error", "") or "")
    stack = str(getattr(rec, "script_stacktrace", "") or "")
    main = exc or category or str(rec)
    text = _clean(main, 380) + (f" [{error_id}]" if error_id and error_id not in main else "")
    extras = [x for x in (category if category and category != main else "", _clean(stack, 240)) if x]
    return text, " / ".join(extras)


def _err_text(rec) -> str:
    return error_parts(rec)[0]


# ------------------------------------------------------------------ pypsrp
# Where each command a collector uses comes from. When the endpoint reports one of them as "not found" inside a collector, the cause is almost never a
# missing command: it is that the endpoint's role definition does not load the module that provides it.
MODULE_OF = {"Get-CimInstance": "CimCmdlets", "Get-NetAdapter": "NetAdapter",
             **{c: "Hyper-V" for c in ("Get-VM", "Get-VHD", "Get-VMHardDiskDrive", "Get-VMNetworkAdapterVlan", "Get-VMSnapshot", "Get-VMSwitch", "Get-VMNetworkAdapter")},
             **{c: "Storage" for c in ("Get-StoragePool", "Get-VirtualDisk", "Get-PhysicalDisk", "Get-StorageJob", "Get-StorageNode", "Get-StorageReliabilityCounter")},
             **{c: "FailoverClusters" for c in ("Get-Cluster", "Get-ClusterNode", "Get-ClusterGroup", "Get-ClusterSharedVolume", "Get-ClusterSharedVolumeState")}}
_MISSING_RE = re.compile(r"\(([A-Za-z]+-[A-Za-z]+):String\).*CommandNotFoundException|The term '([A-Za-z]+-[A-Za-z]+)' is not recognized")

# The commands a restricted (JEA) session replaces with cut-down copies, for a module's own code as well as for the person connecting.
RESTRICTED_PROXIES = ("Select-Object", "Measure-Object", "Get-Command", "Get-Help", "Get-FormatData", "Out-Default", "Clear-Host", "Exit-PSSession")
_PARAM_RE = re.compile(r"parameter name '([A-Za-z]+)'")
_PROXY_ID_RE = re.compile(r"(?:NamedParameterNotFound|ParameterBindingValidationException|ParameterArgumentValidationError|CannotConvertArgument)[,:\s]+([A-Za-z]+-[A-Za-z]+)")


def missing_command_hint(why: str) -> str:
    """'. <what it means and what to do>' for a collector error that is a command the endpoint cannot find; '' for any other error."""
    m = _MISSING_RE.search(why or "")
    if not m:
        return ""
    cmd = m.group(1) or m.group(2)
    if cmd.startswith("Get-HvDash"):
        return ". The node module is older than this plugin: run Install-HvDashNode.ps1 from the current node kit"
    module = MODULE_OF.get(cmd)
    if module is None:
        return (f". The endpoint cannot find the command '{cmd}' that the collector uses. The endpoint's role definition (HvDashCollector.psrc) must load the module that provides it "
                "(ModulesToImport). Download a new Install-HvDash.ps1 from the Nodes page and run it again on that host")
    return (f". The collector's own code uses '{cmd}' (module {module}), and the endpoint did not load that module: the role definition (HvDashCollector.psrc) must list it under "
            f"ModulesToImport. A node installed before plugin 1.2.1 does not. Download a new Install-HvDash.ps1 from the Nodes page and run it again on that host, or add '{module}' "
            "to ModulesToImport in C:\\Program Files\\WindowsPowerShell\\Modules\\HvDash.Node\\RoleCapabilities\\HvDashCollector.psrc (new sessions use it immediately)")


def restricted_command_hint(why: str) -> str:
    """'. <explanation>' when a collector failed because it passed a parameter to one of the commands a restricted endpoint replaces with a cut-down
    copy ('A parameter cannot be found that matches parameter name First' for Select-Object); '' for any other error. The node module is meant to
    avoid these commands altogether, so this means the module on that host is older than the appliance's."""
    text = why or ""
    param = _PARAM_RE.search(text)
    proxy = _PROXY_ID_RE.search(text)
    cmd = proxy.group(1) if proxy else next((c for c in RESTRICTED_PROXIES if f"[{c}]" in text), None)
    if cmd not in RESTRICTED_PROXIES and not (param and "cannot be found that matches" in text):
        return ""
    what = f"'{cmd}'" if cmd in RESTRICTED_PROXIES else "one of the commands a restricted session replaces"
    extra = f" (it was given -{param.group(1)})" if param else ""
    return (f". A restricted endpoint replaces {what}{extra} with a cut-down copy that lacks most parameters, and it does so for the node module's own code too, so this works "
            "at an ordinary prompt and fails only through the endpoint. The module on that host is older than this appliance's (node module 0.3.2 does not use these commands): "
            "download a new Install-HvDash.ps1 from the Nodes page and run it again on that host")


def pick_envelope_text(output: list, cmdlet: str, node: str) -> str:
    """The collector's JSON text out of what the call returned. Normally exactly one string. If something else came back as well (a stray
    object some cmdlet wrote to the output), the envelope is still taken: the LAST string that looks like one, and the extras are logged.
    If none looks like one, the error names what DID come back, which is the one thing that makes it diagnosable."""
    if len(output) == 1:
        return output[0]
    texts = [o for o in output if isinstance(o, str)]
    for candidate in reversed(texts):
        if candidate.lstrip().startswith('{"schema"'):
            log.warning("%s on %s returned %d objects; using the JSON envelope and ignoring the rest", cmdlet, node, len(output))
            return candidate
    seen = "; ".join(f"{type(o).__name__}: {str(o)[:70]!r}" for o in output[:4])
    raise TransportError("protocol", f"{cmdlet} on {node} returned {len(output)} objects and none of them is the collector's JSON ({seen}).")


class PsrpLib:
    """The parts of pypsrp this module uses. Imported on first use; tests pass a stand-in with the same attributes."""

    def __init__(self):
        try:
            from pypsrp.complex_objects import PSInvocationState
            from pypsrp.powershell import PowerShell, RunspacePool
            from pypsrp.wsman import WSMan
        except ImportError as exc:
            raise TransportError("setup", "The Python package pypsrp is not installed. Run: "
                                 "sudo uappctl plugin enable hyperv-dashboard (it is safe to repeat).", str(exc)) from exc
        self.WSMan, self.RunspacePool, self.PowerShell, self.PSInvocationState = WSMan, RunspacePool, PowerShell, PSInvocationState


class _Session:
    def __init__(self, node: str, conn: Conn, lib_factory, clock):
        self.node, self.conn, self._lib_factory, self.clock = node, conn, lib_factory, clock
        self.pool = None
        self.lib = None
        self.used = False                 # has this session already completed a call?

    @property
    def is_open(self) -> bool:
        return self.pool is not None

    def close(self) -> None:
        pool, self.pool, self.used = self.pool, None, False
        if pool is not None:
            try:
                pool.close()
            except Exception:  # noqa: BLE001 - closing a dead session must never raise
                pass

    def _open(self) -> None:
        c = self.conn
        self.lib = self.lib or self._lib_factory()
        try:
            wsman = self.lib.WSMan(self.node, port=c.port, ssl=c.ssl, username=c.username, password=c.password,
                                   auth=c.auth, cert_validation=c.verify, connection_timeout=c.connect_timeout,
                                   operation_timeout=20, read_timeout=max(40, c.connect_timeout + 25),
                                   max_envelope_size=512000, encryption="auto")
            pool = self.lib.RunspacePool(wsman, configuration_name=c.endpoint)
            pool.open()
        except Exception as exc:  # noqa: BLE001
            raise classify(exc, self.node, c) from exc
        self.pool, self.used = pool, False

    def run(self, cmdlet: str, params: dict, timeout: float) -> str:
        """One collector call. Returns the single JSON string it printed."""
        if self.pool is None:
            self._open()
        lib = self.lib
        ps = lib.PowerShell(self.pool)
        try:
            ps.add_cmdlet(cmdlet)
            for k, v in params.items():
                ps.add_parameter(k, v)
            ps.add_parameter("Json", True)
            ps.begin_invoke()
            deadline = self.clock() + timeout
            while ps.state == lib.PSInvocationState.RUNNING:
                left = deadline - self.clock()
                if left <= 0:
                    try:
                        ps.stop()
                    except Exception:  # noqa: BLE001
                        pass
                    self.close()
                    raise TransportError("timeout", f"{self.node} did not finish {cmdlet} within {int(timeout)} seconds; the call was stopped.")
                ps.poll_invoke(timeout=max(1, min(int(left), POLL_SLICE)))
        except TransportError:
            raise
        except Exception as exc:  # noqa: BLE001
            self.close()
            raise classify(exc, self.node, self.conn) from exc
        output = list(ps.output or [])
        parts = [error_parts(e) for e in (getattr(getattr(ps, "streams", None), "error", None) or [])]
        errors = [p[0] for p in parts]
        failed = ps.state == lib.PSInvocationState.FAILED
        if not output or failed:
            why = errors[0] if errors else "the collector produced no output"
            if "is not recognized" in why or "not recognized as the name" in why:
                why += ". The node module is older than this plugin: run Install-HvDashNode.ps1 from the current node kit"
            else:
                why += missing_command_hint(why) or restricted_command_hint(why)
            detail = " | ".join(errors + [p[1] for p in parts if p[1]])[:900]
            raise TransportError("collector", f"{cmdlet} on {self.node} failed: {why}", detail)
        self.used = True
        return pick_envelope_text(output, cmdlet, self.node)


class PsrpTransport:
    """invoke() is safe to call from different threads for different (node, lane) pairs; one pair is used by one thread."""

    def __init__(self, conn: Conn, lib=None, clock=time.monotonic):
        self.conn = conn
        self._lib = lib
        self._clock = clock
        self._sessions = {}
        self._lock = threading.Lock()

    def _lib_factory(self):
        if self._lib is None:
            self._lib = PsrpLib()
        return self._lib

    def _session(self, node: str, lane: str) -> _Session:
        with self._lock:
            s = self._sessions.get((node, lane))
            if s is None:
                s = self._sessions[(node, lane)] = _Session(node, self.conn, self._lib_factory, self._clock)
            return s

    def invoke(self, node: str, collector: str, args=None) -> dict:
        spec = COLLECTORS.get(collector)
        if spec is None:
            raise ValueError(f"'{collector}' is not a collector this plugin can call.")
        params = validate_args(collector, args)
        sess = self._session(node, spec.lane)
        timeout = timeout_for(collector, self.conn)
        for attempt in (1, 2):
            was_idle_session = sess.is_open and sess.used
            try:
                return parse_envelope(sess.run(spec.cmdlet, params, timeout), collector, node)
            except TransportError as exc:
                if attempt == 1 and was_idle_session and exc.kind in ("network", "protocol"):
                    sess.close()                              # an old session the endpoint dropped: one fresh try
                    continue
                if exc.kind in ("auth", "access", "endpoint", "network", "timeout", "setup"):
                    sess.close()
                raise
        raise TransportError("protocol", f"No answer from {node}.")        # not reached

    def close(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for s in sessions:
            s.close()


class FixtureTransport:
    """Reads envelopes from files instead of talking to a node: <root>/<short host name>/<collector>.json. A file named
    <collector>.error holds 'kind: message' and makes the call fail that way. Used by the test suite (and only there:
    make_transport() refuses to build it outside the test fake)."""

    def __init__(self, root: str):
        self.root = root

    def invoke(self, node: str, collector: str, args=None) -> dict:
        validate_args(collector, args)
        base = os.path.join(self.root, short_name(node), collector)
        if os.path.exists(base + ".error"):
            kind, _, msg = open(base + ".error").read().strip().partition(":")
            raise TransportError(kind.strip() or "protocol", msg.strip() or "fixture error")
        try:
            with open(base + ".json") as f:
                text = f.read()
        except FileNotFoundError:
            raise TransportError("endpoint", f"No fixture for {collector} on {node}.") from None
        env = parse_envelope(text, collector, node)
        if collector == "vhd_scan":
            asked = (args or {}).get("CsvPath") or (args or {}).get("Folder") or []
            want = {p.lower().rstrip("\\") for p in asked}
            env["data"] = [r for r in env["data"] if str(r.get("csv_path", "")).lower().rstrip("\\") in want]
        return env

    def close(self) -> None:
        pass


# ------------------------------------------------------------------ building one from settings
def ca_path(ctx) -> str:
    return os.path.join(ctx.etc_dir, "ca.pem")


def write_ca(ctx, pem: str) -> str:
    """Keep the pasted CA certificate(s) in a file pypsrp can read. Returns its path, or '' when there is none."""
    path = ca_path(ctx)
    if not pem:
        try:
            os.unlink(path)
        except OSError:
            pass
        return ""
    try:
        with open(path) as f:
            if f.read() == pem:
                return path
    except OSError:
        pass
    if os.path.islink(path):
        os.unlink(path)
    fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(pem)
    os.replace(path + ".new", path)
    return path


def make_transport(ctx, cfg: dict):
    fixtures = os.environ.get("UAPP_HVDASH_FIXTURES")
    if fixtures and system.fake():
        return FixtureTransport(fixtures)
    return PsrpTransport(Conn.from_config(cfg, write_ca(ctx, cfg.get("ca_pem", ""))))


def test_node(transport, node: str, clock=time.monotonic) -> dict:
    """Ask one node for its host state and say what happened. No database, no side effects."""
    t0 = clock()
    try:
        env = transport.invoke(node, "host_state")
    except TransportError as exc:
        return {"ok": False, "kind": exc.kind, "message": exc.message, "detail": exc.detail,
                "ms": int((clock() - t0) * 1000)}
    except ValueError as exc:
        return {"ok": False, "kind": "protocol", "message": str(exc), "detail": "", "ms": 0}
    d = env.get("data") or {}
    ms, node_ms = int((clock() - t0) * 1000), env.get("duration_ms")
    return {"ok": True, "kind": "", "ms": ms, "node_ms": node_ms, "host": env.get("node"),
            "node_state": d.get("node_state"), "message": f"Connected to {env.get('node')} through the endpoint in {ms} ms "
            f"(the collector itself took {node_ms} ms)."}
    # ms is a round trip on an already-open session only for the second and later calls; the first includes sign-in.
