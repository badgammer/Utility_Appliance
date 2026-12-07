"""
Which collector runs where, and when. Pure logic: no network, no database, no clock of its own (the caller passes `now`),
so every rule here is tested by feeding it a topology and a time.

WHERE EACH COLLECTOR RUNS (model.COLLECTORS says which level each is)
  node level     host_state, vm_state, host_info, vm_inventory   on EVERY listed node
  cluster level  cluster_state, storage_health                   on ONE node per cluster (the group's "lead")
  csv level      vhd_scan                                        one task per CSV, on the node that owns the volume
  local level    host_volumes, and vhd_scan of folders           a node that is NOT in a cluster: its own disks, and the folders
                                                                 its VMs live in (localscan.py decides which)

THE LEAD of a group is the first reachable node in the order the nodes are listed, and it is sticky: it changes only when
it stops being reachable or when the cluster collectors fail on it three times in a row (a node whose WinRM answers but
whose cluster service does not). A node nobody has yet seen in a cluster is its own group, so the first cluster report
is requested from each node once; after that the group is known and only the lead is asked.

WHEN. Each task has an interval (settings). A task that fails backs off (interval x 2^failures, capped) so a dead node is
retried gently rather than hammered, and comes back as soon as one try works. A task is never started again while a
previous run of it is still outstanding. First runs are staggered so that starting the collector does not send every node
every request in the same second.
"""
from dataclasses import dataclass, field

from uapp.plugins.hyperv_dashboard.model import COLLECTORS

LEAD_ROTATE_AFTER = 3
BACKOFF_CAP = {"fast": 60, "slow": 900}
STALE_INFLIGHT = 3600 + 600          # longer than any call can legitimately take (the VHD scan limit is 30 minutes)

_INTERVAL_KEY = {"host_state": "fast_interval", "vm_state": "fast_interval", "cluster_state": "cluster_interval",
                 "storage_health": "storage_interval", "host_info": "inventory_interval", "vm_inventory": "inventory_interval",
                 "host_volumes": "storage_interval", "vhd_scan": "vhd_interval"}
_FIRST = {"host_state": 0.0, "vm_state": 0.5, "cluster_state": 1.0, "host_info": 2.0, "host_volumes": 3.0, "storage_health": 4.0,
          "vm_inventory": 6.0, "vhd_scan": 20.0}


@dataclass
class Task:
    key: tuple
    node: str
    collector: str
    args: dict = None
    target: str = ""            # what collector_stat is keyed on besides node and collector: '' or the CSV id
    group: str = ""             # the cluster group this task serves (cluster-level tasks)
    cluster_id: str = None      # the real cluster id when known (storage rows are filed under it)
    csv: str = None             # the CSV id (vhd_scan)

    @property
    def lane(self) -> str:
        return COLLECTORS[self.collector].lane

    @property
    def priority(self) -> int:
        return COLLECTORS[self.collector].priority


@dataclass
class Topology:
    """What the scheduler needs to know, rebuilt from the database every few seconds."""
    nodes: list                                   # the node list, in the order configured
    reachable: dict = field(default_factory=dict)  # node -> bool; a node never polled is treated as reachable
    cluster_of: dict = field(default_factory=dict)  # node -> cluster id, for nodes known to be in a real cluster
    csvs: list = field(default_factory=list)       # [(csv_id, path, owner node as listed or None)]: cluster shared volumes
    scans: list = field(default_factory=list)      # [(csv_id, node, [folders])]: a standalone host's local volumes worth searching

    def group_key(self, node: str) -> str:
        return self.cluster_of.get(node) or f"solo:{node}"

    def groups(self) -> dict:
        out = {}
        for n in self.nodes:
            out.setdefault(self.group_key(n), []).append(n)
        return out


@dataclass
class _State:
    next_due: float
    fails: int = 0
    inflight_since: float = None


class Scheduler:
    def __init__(self, intervals: dict):
        self.intervals = dict(intervals)
        self.state = {}
        self.lead = {}                 # group key -> node
        self.lead_fails = {}           # group key -> cluster-level failures in a row on the current lead
        self._born = None

    def set_intervals(self, intervals: dict) -> None:
        self.intervals = dict(intervals)

    # ------------------------------------------------------------------ the lead of a group
    def lead_of(self, gkey: str, members: list, reachable: dict) -> str:
        cur = self.lead.get(gkey)
        if cur in members and reachable.get(cur, True) and self.lead_fails.get(gkey, 0) < LEAD_ROTATE_AFTER:
            return cur
        if cur in members and self.lead_fails.get(gkey, 0) >= LEAD_ROTATE_AFTER and len(members) > 1:
            order = members[members.index(cur) + 1:] + members[:members.index(cur) + 1]    # the next node, wrapping round
            self.lead_fails[gkey] = 0
        else:
            order = members
        pick = next((m for m in order if reachable.get(m, True)), order[0])
        self.lead[gkey] = pick
        return pick

    # ------------------------------------------------------------------ what is due
    def _consider(self, out: list, seen: set, task: Task, now: float, delay: float) -> None:
        seen.add(task.key)
        st = self.state.get(task.key)
        if st is None:
            st = self.state[task.key] = _State(next_due=now + delay)
        if st.inflight_since is not None:
            if now - st.inflight_since < STALE_INFLIGHT:
                return
            st.inflight_since = None                    # a run that never reported back: forget it
        if now >= st.next_due:
            st.inflight_since = now
            out.append(task)

    def due(self, now: float, topo: Topology, immediate: bool = False) -> list:
        """The tasks to start now, most important first. Each is marked in flight until done() is called for it.
        immediate=True ignores the first-run stagger (a one-shot poll from the console wants everything now)."""
        out, seen = [], set()
        if immediate:
            return self._due_immediate(now, topo)
        for i, node in enumerate(topo.nodes):
            for c, stagger in (("host_state", i * 0.3), ("vm_state", i * 0.3), ("host_info", i * 1.0), ("vm_inventory", i * 2.0),
                               ("host_volumes", i * 1.0)):
                if c == "host_volumes" and node in topo.cluster_of:
                    continue                                   # a clustered node's disks are its shared volumes (cluster_state)
                self._consider(out, seen, Task(("node", node, c), node, c), now, _FIRST[c] + stagger)
        for gkey, members in topo.groups().items():
            if not members:
                continue
            lead = self.lead_of(gkey, members, topo.reachable)
            real = gkey if not gkey.startswith("solo:") else None
            for c in ("cluster_state", "storage_health"):
                self._consider(out, seen, Task(("group", gkey, c), lead, c, group=gkey, cluster_id=real), now, _FIRST[c])
        listed = {n.lower(): n for n in topo.nodes}
        for j, (cid, path, owner) in enumerate(topo.csvs):
            node = listed.get((owner or "").lower())
            if node is None or not path:
                continue                                  # an owner we do not poll cannot be scanned from here
            self._consider(out, seen, Task(("csv", cid), node, "vhd_scan", {"CsvPath": [path]}, target=cid, csv=cid), now,
                           _FIRST["vhd_scan"] + j * 20.0)
        for j, (cid, node, folders) in enumerate(topo.scans):
            if node in topo.nodes and folders:
                self._consider(out, seen, Task(("scan", cid), node, "vhd_scan", {"Folder": list(folders)}, target=cid, csv=cid), now,
                               _FIRST["vhd_scan"] + (len(topo.csvs) + j) * 20.0)
        for key in [k for k in self.state if k not in seen and self.state[k].inflight_since is None]:
            del self.state[key]                           # a node or volume that is no longer listed
        out.sort(key=lambda t: (t.priority, t.node))
        return out

    def _due_immediate(self, now: float, topo: Topology) -> list:
        saved, self.state = self.state, {}
        try:
            out = []
            for i, node in enumerate(topo.nodes):
                for c in ("host_state", "vm_state", "host_info", "vm_inventory", "host_volumes"):
                    if c == "host_volumes" and node in topo.cluster_of:
                        continue
                    out.append(Task(("node", node, c), node, c))
            for gkey, members in topo.groups().items():
                lead = self.lead_of(gkey, members, topo.reachable)
                real = gkey if not gkey.startswith("solo:") else None
                for c in ("cluster_state", "storage_health"):
                    out.append(Task(("group", gkey, c), lead, c, group=gkey, cluster_id=real))
            listed = {n.lower(): n for n in topo.nodes}
            for cid, path, owner in topo.csvs:
                node = listed.get((owner or "").lower())
                if node and path:
                    out.append(Task(("csv", cid), node, "vhd_scan", {"CsvPath": [path]}, target=cid, csv=cid))
            for cid, node, folders in topo.scans:
                if node in topo.nodes and folders:
                    out.append(Task(("scan", cid), node, "vhd_scan", {"Folder": list(folders)}, target=cid, csv=cid))
            out.sort(key=lambda t: (t.priority, t.node))
            return out
        finally:
            self.state = saved

    # ------------------------------------------------------------------ what happened
    def interval_of(self, task: Task) -> float:
        return float(self.intervals[_INTERVAL_KEY[task.collector]])

    def done(self, task: Task, ok: bool, now: float) -> None:
        st = self.state.get(task.key)
        if st is None:
            return
        st.inflight_since = None
        iv = self.interval_of(task)
        if ok:
            st.fails = 0
            st.next_due = now + iv
        else:
            st.fails += 1
            st.next_due = now + min(max(iv * (2 ** min(st.fails, 4)), iv), max(iv, BACKOFF_CAP[task.lane]))
        if task.group:
            if ok:
                self.lead_fails[task.group] = 0
            else:
                self.lead_fails[task.group] = self.lead_fails.get(task.group, 0) + 1

    def reschedule_now(self, key: tuple, now: float) -> None:
        """Make one task due immediately (a node that just recovered; the operator pressed 'poll now')."""
        st = self.state.get(key)
        if st is not None and st.inflight_since is None:
            st.next_due = now
