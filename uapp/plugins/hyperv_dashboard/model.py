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
    "vm_inventory":   Spec("Get-HvDashVmInventory",   "slow", "node", 3),
    "vhd_scan":       Spec("Get-HvDashVhdScan",       "slow", "csv", 4),
}

# The same rule the node enforces (ValidatePattern in Get-HvDashVhdScan): a CSV root or a bare drive root, no "..".
CSV_PATH_RE = re.compile(r"^(?:[A-Za-z]:\\ClusterStorage\\[^\\]+|[A-Za-z]:\\)$")

# Failure kinds that mean "the appliance could not talk to the node". They mark the node unreachable. Anything else
# (the collector ran and failed, or returned something odd) says nothing about whether the node is reachable.
CONNECTIVITY_KINDS = ("auth", "access", "network", "timeout", "endpoint")

NODE_STATES_OK = ("Up",)


def short_name(host: str) -> str:
    """'HV01.corp.example.com' -> 'hv01'. Host identity everywhere is the lower-case short name."""
    return (host or "").strip().split(".")[0].lower()


def standalone_cluster_id(host: str) -> str:
    """The cluster row a host belongs to until a cluster report says otherwise (a standalone host stays in it)."""
    return "standalone:" + short_name(host)


def csv_id(cluster_id: str, name: str) -> str:
    return f"{cluster_id}:{name}"


def csv_label(path: str, name: str = "") -> str:
    """'C:\\ClusterStorage\\VMStorage03' -> 'VMStorage03'."""
    tail = (path or "").rstrip("\\").rsplit("\\", 1)[-1]
    return tail or name or "?"
