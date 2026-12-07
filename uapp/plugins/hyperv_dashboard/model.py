"""
Constants and tiny helpers shared by the transport, the scheduler, ingest and the alert rules. No I/O here.

COLLECTORS is the whole contract with the node: the appliance can only ask for these cmdlets, and the JEA endpoint
on the node exposes exactly these (nodekit/.../HvDashCollector.psrc). Adding a collector means adding it in three
places: the node module, the role capability, and here.

LANES. Each node gets two sessions. The "fast" lane carries the polls that must stay current (host and VM state,
cluster state); the "slow" lane carries the ones that can take a long time (a VHD scan reads metadata of every disk
file on a volume). They are separate sessions on purpose: one runspace runs one command at a time, so a five-minute
VHD scan on the same session would freeze the live numbers for five minutes.
"""
import ipaddress
import re
from dataclasses import dataclass

ENVELOPE_SCHEMA = 1


@dataclass(frozen=True)
class Spec:
    cmdlet: str
    lane: str          # fast | slow
    level: str         # node: run on every node. cluster: run on one node per cluster. csv: run on the node that owns the volume
    priority: int      # lower runs first when a lane has several things waiting


COLLECTORS = {
    "host_state":     Spec("Get-HvDashHostState",     "fast", "node", 0),
    "vm_state":       Spec("Get-HvDashVmState",       "fast", "node", 0),
    "cluster_state":  Spec("Get-HvDashClusterState",  "fast", "cluster", 1),
    "storage_health": Spec("Get-HvDashStorageHealth", "slow", "cluster", 2),
    "host_info":      Spec("Get-HvDashHostInfo",      "slow", "node", 2),
    "host_volumes":   Spec("Get-HvDashLocalVolumes",  "slow", "node", 2),
    "vm_inventory":   Spec("Get-HvDashVmInventory",   "slow", "node", 3),
    "vhd_scan":       Spec("Get-HvDashVhdScan",       "slow", "csv", 4),
}

# The same rules the node enforces, written out ONCE here and copied verbatim into the node module (a test compares the
# two). They decide what the JEA endpoint may be asked to read, so they are deliberately narrow.
#
# -CsvPath: a cluster shared volume root and nothing else.
CSV_PATH_PATTERN = r"^[A-Za-z]:\\ClusterStorage\\[^\\]+$"
CSV_PATH_RE = re.compile(CSV_PATH_PATTERN)

# -Folder (a standalone host's VM storage): a folder on a local drive that is not an operating-system location.
FOLDER_FORM_PATTERN = r'^[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+(?:\\[^\\/:*?"<>|\r\n]+)*\\?)?$'
FOLDER_DENY_PATTERNS = (
    r"^[A-Za-z]:\\(?:Windows|Program Files|Program Files \(x86\)|\$Recycle\.Bin|System Volume Information|Recovery|PerfLogs"
    r"|Documents and Settings|Boot|Config\.Msi|MSOCache)(?:\\|$)",
    r"^[A-Za-z]:\\Users(?:$|\\(?!Public(?:\\|$)))",                                         # any profile except Public
    r"^[A-Za-z]:\\ProgramData(?:$|\\(?!Microsoft\\Windows\\Hyper-V(?:\\|$)))",             # only Hyper-V's own folder
)
FOLDER_MAX = 260
_FOLDER_FORM_RE = re.compile(FOLDER_FORM_PATTERN, re.I)
_FOLDER_DENY_RES = tuple(re.compile(p, re.I) for p in FOLDER_DENY_PATTERNS)


def check_scan_folder(path, system_drive: str = None) -> str:
    """'' if `path` may be scanned, else why not. `system_drive` ('C:') refuses that drive's bare root: the node enforces the
    same rule with $env:SystemDrive, so a standalone host never walks all of C:\\."""
    if not isinstance(path, str) or not path or len(path) > FOLDER_MAX:
        return "is not a usable path"
    if not _FOLDER_FORM_RE.match(path):
        return "is not a folder on a local drive (for example D:\\VMs)"
    if ".." in path:
        return "must not contain '..'"
    if any(r.search(path) for r in _FOLDER_DENY_RES):
        return "is an operating-system location"
    if re.match(r"^[A-Za-z]:\\$", path) and system_drive and path[:2].upper() == system_drive.upper():
        return "is the whole system drive; name the folder that holds the VMs"
    return ""


def folder_drive(path: str) -> str:
    """'d:\\VMs\\x' -> 'D:'"""
    return path[:2].upper() if len(path) >= 2 and path[1] == ":" else ""

# Failure kinds that mean "the appliance could not talk to the node". They mark the node unreachable. Anything else
# (the collector ran and failed, or returned something odd) says nothing about whether the node is reachable.
CONNECTIVITY_KINDS = ("auth", "access", "network", "timeout", "endpoint")

NODE_STATES_OK = ("Up",)


def is_address(host: str) -> bool:
    """Is this an IPv4 or IPv6 address (not a name)?"""
    try:
        ipaddress.ip_address((host or "").strip().strip("[]"))
        return True
    except ValueError:
        return False


def short_name(host: str) -> str:
    """'HV01.corp.example.com' -> 'hv01'. Host identity everywhere is the lower-case short name. An ADDRESS has no short name (cutting
    '172.18.0.19' at the first dot would give '172'), so it is returned whole."""
    h = (host or "").strip().lower()
    return h if is_address(h) else h.split(".")[0]


def standalone_cluster_id(host: str) -> str:
    """The cluster row a host belongs to until a cluster report says otherwise (a standalone host stays in it)."""
    return "standalone:" + short_name(host)


def csv_id(cluster_id: str, name: str) -> str:
    return f"{cluster_id}:{name}"


def csv_label(path: str, name: str = "") -> str:
    """'C:\\ClusterStorage\\VMStorage03' -> 'VMStorage03'."""
    tail = (path or "").rstrip("\\").rsplit("\\", 1)[-1]
    return tail or name or "?"
