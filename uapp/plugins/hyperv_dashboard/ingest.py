"""
Envelope -> database. One function per collector, all called inside ONE transaction opened by the caller (collector.py)
together with the bookkeeping for that run, so a poll is either fully recorded or not at all.

IDENTITY
  host     the lower-case short name ('hv01'). Whatever name the node list uses, the node's own report decides it.
  vm       the Hyper-V VM GUID. A live migration just changes host_id; the next report from the new host wins.
  cluster  the cluster GUID. A host the appliance has not yet seen in a cluster belongs to 'standalone:<host>' until a
           cluster report adopts it (a host that is not clustered stays there).
  csv      '<cluster id>:<resource name>'.

WHAT IS NEVER DELETED ON THE STRENGTH OF AN EMPTY ANSWER. The storage cmdlets in the node module run with
-ErrorAction SilentlyContinue, and on a node whose run-as account lacks the rights they return nothing instead of an
error. Treating that as "the storage is gone" would wipe a cluster's storage rows and close its alerts. So an empty
storage report for a cluster that had storage, and an empty VHD scan of a volume that had files, are refused with an
IngestWarning (recorded as a failed collector run, data untouched). A scan that comes back empty twice in a row is
accepted: the files really may have been deleted.
"""
import json
import re

from uapp.plugins.hyperv_dashboard import db as hvdb
from uapp.plugins.hyperv_dashboard.model import csv_id as make_csv_id
from uapp.plugins.hyperv_dashboard.model import short_name, standalone_cluster_id

METRIC_GAP = 60            # seconds between stored samples of one series: 60 s is plenty for a dashboard and keeps the table small
VM_GRACE_SECONDS = 900     # a VM its (healthy) host stopped reporting this long ago has been deleted or moved away
UNPOLLED_VM_SECONDS = 86400
REMOVED_KEEP_DAYS = 30

_S2D_CSV_RE = re.compile(r"^Cluster Virtual Disk \((.+)\)$")


class IngestWarning(Exception):
    """The data looks wrong (not merely empty): keep what we had and report the run as failed."""


# ------------------------------------------------------------------ small converters
def _i(v, default=None):
    if v is None or v == "":
        return default
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _f(v):
    if v is None or v == "":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _s(v, limit=500):
    return None if v is None else str(v)[:limit]


def _lst(v) -> list:
    """A JSON field that PowerShell may have collapsed: null, one object, or an array."""
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


# ------------------------------------------------------------------ metrics
class Metrics:
    """Series ids, and one stored sample per series per METRIC_GAP seconds, however often the poll runs."""

    def __init__(self):
        self.ids, self.last = {}, {}

    def reset(self) -> None:
        self.ids.clear()
        self.last.clear()

    def put(self, conn, entity_type: str, entity_id: str, metric: str, ts: int, value, unit: str = "") -> None:
        if value is None:
            return
        key = (entity_type, entity_id, metric)
        last = self.last.get(key)
        if last is not None and ts - last < METRIC_GAP:
            return
        sid = self.ids.get(key)
        if sid is None:
            conn.execute("INSERT OR IGNORE INTO metric_series (entity_type, entity_id, metric, unit) VALUES (?, ?, ?, ?)",
                         (entity_type, entity_id, metric, unit))
            sid = conn.execute("SELECT series_id FROM metric_series WHERE entity_type=? AND entity_id=? AND metric=?",
                               (entity_type, entity_id, metric)).fetchone()[0]
            self.ids[key] = sid
        conn.execute("INSERT OR REPLACE INTO metric_sample (series_id, ts, value) VALUES (?, ?, ?)", (sid, ts, float(value)))
        self.last[key] = ts


# ------------------------------------------------------------------ clusters and hosts
def ensure_cluster(conn, cluster_id: str, name: str, now: int, is_clustered: int = 0) -> None:
    conn.execute("INSERT OR IGNORE INTO cluster (cluster_id, name, is_clustered, platform, last_seen) VALUES (?, ?, ?, 'Hyper-V', ?)",
                 (cluster_id, name or cluster_id, is_clustered, now))


def ensure_host(conn, reported_name: str, now: int) -> tuple:
    """(host_id, cluster_id), creating the host (in its own standalone cluster) if this is the first we hear of it."""
    hid = short_name(reported_name)
    row = conn.execute("SELECT cluster_id FROM host WHERE host_id=?", (hid,)).fetchone()
    if row:
        return hid, row["cluster_id"]
    cid = standalone_cluster_id(hid)
    ensure_cluster(conn, cid, reported_name or hid, now, 0)
    conn.execute("INSERT INTO host (host_id, cluster_id, name, last_seen) VALUES (?, ?, ?, ?)", (hid, cid, reported_name or hid, now))
    return hid, cid


_CLUSTER_TABLES = ("csv", "storage_pool", "physical_disk", "storage_job", "alert")


def _adopt_host(conn, hid: str, new_cid: str) -> None:
    """Move a host (and the VMs on it) into a cluster. If it came from a standalone placeholder, everything the
    placeholder owned (storage found before the cluster was known) moves too, and the placeholder goes away."""
    row = conn.execute("SELECT cluster_id FROM host WHERE host_id=?", (hid,)).fetchone()
    old = row["cluster_id"] if row else None
    if old == new_cid:
        return
    conn.execute("UPDATE host SET cluster_id=? WHERE host_id=?", (new_cid, hid))
    conn.execute("UPDATE vm SET cluster_id=? WHERE host_id=?", (new_cid, hid))
    if old and old.startswith("standalone:"):
        for t in _CLUSTER_TABLES:
            conn.execute(f"UPDATE {t} SET cluster_id=? WHERE cluster_id=?", (new_cid, old))
        left = conn.execute("SELECT (SELECT COUNT(*) FROM host WHERE cluster_id=?) + (SELECT COUNT(*) FROM vm WHERE cluster_id=?)",
                            (old, old)).fetchone()[0]
        if not left:
            conn.execute("DELETE FROM cluster WHERE cluster_id=?", (old,))


# ------------------------------------------------------------------ host_state / host_info
def host_state(conn, metrics: Metrics, env: dict, now: int, node: str) -> dict:
    d = env["data"] or {}
    hid, _cid = ensure_host(conn, d.get("name") or env.get("node") or node, now)
    conn.execute("UPDATE host SET node_state=?, drain_status=?, uptime_seconds=?, last_boot_time=?, cpu_pct=?, mem_used_mb=?, "
                 "memory_total_mb=?, reachable=1, last_seen=? WHERE host_id=?",
                 (_s(d.get("node_state"), 40), _s(d.get("drain_status"), 40), _i(d.get("uptime_seconds")), _i(d.get("last_boot_time")),
                  _f(d.get("cpu_pct")), _i(d.get("mem_used_mb")), _i(d.get("memory_total_mb")), now, hid))
    metrics.put(conn, "host", hid, "cpu_pct", now, _f(d.get("cpu_pct")), "%")
    total, used = _i(d.get("memory_total_mb")), _i(d.get("mem_used_mb"))
    if total and used is not None:
        metrics.put(conn, "host", hid, "mem_used_pct", now, 100.0 * used / total, "%")
    return {"host_id": hid}


def host_info(conn, metrics: Metrics, env: dict, now: int, node: str) -> dict:
    d = env["data"] or {}
    hid, _cid = ensure_host(conn, d.get("name") or env.get("node") or node, now)
    conn.execute("UPDATE host SET fqdn=?, os_version=?, manufacturer=?, model=?, serial=?, logical_cpus=?, memory_total_mb=COALESCE(?, memory_total_mb), "
                 "last_seen=? WHERE host_id=?",
                 (_s(d.get("fqdn")), _s(d.get("os_version")), _s(d.get("manufacturer")), _s(d.get("model")), _s(d.get("serial")),
                  _i(d.get("logical_cpus")), _i(d.get("memory_total_mb")), now, hid))
    keep = set()
    for n in _lst(d.get("nics")):
        raw_id = n.get("nic_id") or n.get("name")
        if not raw_id:
            continue
        nid = f"{hid}:{raw_id}"
        keep.add(nid)
        conn.execute("INSERT INTO host_nic (nic_id, host_id, name, description, mac, link_speed_bps, status, is_virtual, vswitch_name, last_seen) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(nic_id) DO UPDATE SET name=excluded.name, "
                     "description=excluded.description, mac=excluded.mac, link_speed_bps=excluded.link_speed_bps, "
                     "status=excluded.status, is_virtual=excluded.is_virtual, vswitch_name=excluded.vswitch_name, last_seen=excluded.last_seen",
                     (nid, hid, _s(n.get("name")), _s(n.get("description")), _s(n.get("mac"), 40), _i(n.get("link_speed_bps")),
                      _s(n.get("status"), 40), _i(n.get("is_virtual"), 0), _s(n.get("vswitch_name")), now))
    for (nid,) in conn.execute("SELECT nic_id FROM host_nic WHERE host_id=?", (hid,)).fetchall():
        if nid not in keep:
            conn.execute("DELETE FROM host_nic WHERE nic_id=?", (nid,))
    return {"host_id": hid}


# ------------------------------------------------------------------ vm_state / vm_inventory
def vm_state(conn, metrics: Metrics, env: dict, now: int, node: str) -> dict:
    hid, cid = ensure_host(conn, env.get("node") or node, now)
    n = 0
    for v in _lst(env["data"]):
        vid = _s(v.get("vm_id"), 80)
        if not vid:
            continue
        state = _s(v.get("state"), 40)
        conn.execute(
            "INSERT INTO vm (vm_id, cluster_id, host_id, name, generation, state, health, is_clustered, cpu_count, cpu_pct, "
            "memory_assigned_mb, memory_demand_mb, dynamic_memory, uptime_seconds, integration_state, last_seen, removed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL) ON CONFLICT(vm_id) DO UPDATE SET cluster_id=excluded.cluster_id, "
            "host_id=excluded.host_id, name=excluded.name, generation=excluded.generation, state=excluded.state, health=excluded.health, "
            "is_clustered=excluded.is_clustered, cpu_count=excluded.cpu_count, cpu_pct=excluded.cpu_pct, "
            "memory_assigned_mb=excluded.memory_assigned_mb, memory_demand_mb=excluded.memory_demand_mb, "
            "dynamic_memory=excluded.dynamic_memory, uptime_seconds=excluded.uptime_seconds, integration_state=excluded.integration_state, "
            "last_seen=excluded.last_seen, removed_at=NULL",
            (vid, cid, hid, _s(v.get("name"), 200) or vid, _i(v.get("generation")), state, _s(v.get("health"), 40) or "OK",
             _i(v.get("is_clustered"), 0), _i(v.get("cpu_count")), _f(v.get("cpu_pct")), _i(v.get("memory_assigned_mb")),
             _i(v.get("memory_demand_mb")), _i(v.get("dynamic_memory"), 0), _i(v.get("uptime_seconds")),
             _s(v.get("integration_state"), 60), now))
        if state == "Running":
            metrics.put(conn, "vm", vid, "cpu_pct", now, _f(v.get("cpu_pct")), "%")
            metrics.put(conn, "vm", vid, "mem_assigned_mb", now, _f(v.get("memory_assigned_mb")), "MB")
            metrics.put(conn, "vm", vid, "mem_demand_mb", now, _f(v.get("memory_demand_mb")), "MB")
        n += 1
    return {"host_id": hid, "vms": n}


def vm_inventory(conn, metrics: Metrics, env: dict, now: int, node: str) -> dict:
    hid, cid = ensure_host(conn, env.get("node") or node, now)
    n = 0
    for v in _lst(env["data"]):
        vid = _s(v.get("vm_id"), 80)
        if not vid:
            continue
        name = _s(v.get("name"), 200) or vid
        conn.execute("INSERT OR IGNORE INTO vm (vm_id, cluster_id, host_id, name, last_seen) VALUES (?, ?, ?, ?, ?)", (vid, cid, hid, name, now))
        conn.execute("UPDATE vm SET config_path=?, checkpoint_count=?, primary_ip=?, last_seen=?, removed_at=NULL WHERE vm_id=?",
                     (_s(v.get("config_path"), 1000), _i(v.get("checkpoint_count"), 0), _s(v.get("primary_ip"), 60), now, vid))
        conn.execute("DELETE FROM vm_disk WHERE vm_id=?", (vid,))
        for dk in _lst(v.get("disks")):
            path = _s(dk.get("path"), 1000)
            if not path:
                continue
            did = f"{vid}:{dk.get('controller_type')}:{dk.get('controller_number')}:{dk.get('controller_location')}:{path.lower()}"
            conn.execute("INSERT OR REPLACE INTO vm_disk (vm_disk_id, vm_id, controller_type, controller_number, controller_location, "
                         "path, is_pass_through, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         (did, vid, _s(dk.get("controller_type"), 20), _i(dk.get("controller_number")), _i(dk.get("controller_location")),
                          path, _i(dk.get("is_pass_through"), 0), now))
        conn.execute("DELETE FROM vm_nic WHERE vm_id=?", (vid,))
        for nic in _lst(v.get("nics")):
            ips = [str(x) for x in _lst(nic.get("ip_addresses"))]
            conn.execute("INSERT OR REPLACE INTO vm_nic (vm_nic_id, vm_id, name, mac, vswitch_name, vlan_id, ip_addresses, last_seen) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         (f"{vid}:{nic.get('adapter_id') or nic.get('name')}", vid, _s(nic.get("name"), 100), _s(nic.get("mac"), 40),
                          _s(nic.get("vswitch_name"), 100), _i(nic.get("vlan_id")), json.dumps(ips), now))
        conn.execute("UPDATE vm_disk SET file_id = (SELECT f.file_id FROM vhd_file f WHERE lower(f.path) = lower(vm_disk.path) LIMIT 1) "
                     "WHERE vm_id=?", (vid,))
        n += 1
    return {"host_id": hid, "vms": n}


# ------------------------------------------------------------------ cluster_state
def link_csv_storage(conn, cluster_id: str) -> None:
    """Which CSVs sit on Storage Spaces Direct virtual disks. The resource of an S2D volume is named
    'Cluster Virtual Disk (<virtual disk name>)'; anything else is treated as SAN or local storage. This is a
    heuristic (documented in docs/HYPERV-DASHBOARD.md): the cluster does not report the link directly."""
    vdisks = {r["name"].lower(): r["virtual_disk_id"] for r in conn.execute(
        "SELECT v.name, v.virtual_disk_id FROM virtual_disk v JOIN storage_pool p ON p.pool_id=v.pool_id WHERE p.cluster_id=?", (cluster_id,))}
    for r in conn.execute("SELECT csv_id, name FROM csv WHERE cluster_id=? AND IFNULL(backing_type, '') <> 'local'", (cluster_id,)).fetchall():
        m = _S2D_CSV_RE.match(r["name"] or "")
        vd = vdisks.get(m.group(1).lower()) if m else None
        conn.execute("UPDATE csv SET backing_type=?, virtual_disk_id=? WHERE csv_id=?", ("s2d" if vd else "san", vd, r["csv_id"]))


def cluster_state(conn, metrics: Metrics, env: dict, now: int, node: str) -> dict:
    d = env["data"] or {}
    if not _i(d.get("is_clustered"), 0):
        ensure_host(conn, env.get("node") or node, now)
        return {"clustered": False, "host_id": short_name(env.get("node") or node)}
    cid = str(d.get("cluster_id") or "").lower()
    if not cid:
        raise IngestWarning("The cluster report has no cluster id.")
    nodes = _lst(d.get("nodes"))
    groups = _lst(d.get("vm_groups"))
    csvs = _lst(d.get("csvs"))
    state = "Healthy" if nodes and all(n.get("node_state") == "Up" for n in nodes) else "Degraded"
    conn.execute("INSERT INTO cluster (cluster_id, name, fqdn, is_clustered, platform, s2d_enabled, state, last_seen, raw_json) "
                 "VALUES (?, ?, ?, 1, 'Hyper-V', ?, ?, ?, ?) ON CONFLICT(cluster_id) DO UPDATE SET name=excluded.name, fqdn=excluded.fqdn, "
                 "is_clustered=1, s2d_enabled=excluded.s2d_enabled, state=excluded.state, last_seen=excluded.last_seen, raw_json=excluded.raw_json",
                 (cid, _s(d.get("name"), 200) or cid, _s(d.get("fqdn")), _i(d.get("s2d_enabled"), 0), state, now,
                  json.dumps({"vm_groups": len(groups), "nodes": [str(n.get("name")) for n in nodes]})))
    names = set()
    for n in nodes:
        raw = _s(n.get("name"), 200)
        if not raw:
            continue
        hid, _old = ensure_host(conn, raw, now)
        _adopt_host(conn, hid, cid)
        names.add(hid)
        conn.execute("UPDATE host SET node_state=?, drain_status=?, last_seen=? WHERE host_id=?",
                     (_s(n.get("node_state"), 40), _s(n.get("drain_status"), 40), now, hid))
    # The cluster's view of each VM group (its name is the VM's name). Cleared first, so a VM that left the cluster loses it.
    conn.execute("UPDATE vm SET cluster_group_state=NULL WHERE cluster_id=?", (cid,))
    for g in groups:
        conn.execute("UPDATE vm SET cluster_group_state=? WHERE cluster_id=? AND lower(name)=lower(?)",
                     (_s(g.get("state"), 40), cid, _s(g.get("name"), 200)))
    keep = set()
    for c in csvs:
        name = _s(c.get("name"), 200)
        if not name:
            continue
        kid = make_csv_id(cid, name)
        keep.add(kid)
        owner = None
        if c.get("owner_node"):
            owner, _c = ensure_host(conn, str(c["owner_node"]), now)
            _adopt_host(conn, owner, cid)
        size, free = _i(c.get("size_bytes")), _i(c.get("free_bytes"))
        conn.execute("INSERT INTO csv (csv_id, cluster_id, name, path, owner_host_id, state, redirected_reason, io_mode, maintenance_mode, "
                     "size_bytes, free_bytes, fs_type, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                     "ON CONFLICT(csv_id) DO UPDATE SET name=excluded.name, path=excluded.path, owner_host_id=excluded.owner_host_id, "
                     "state=excluded.state, redirected_reason=excluded.redirected_reason, io_mode=excluded.io_mode, "
                     "maintenance_mode=excluded.maintenance_mode, size_bytes=excluded.size_bytes, free_bytes=excluded.free_bytes, "
                     "fs_type=excluded.fs_type, last_seen=excluded.last_seen",
                     (kid, cid, name, _s(c.get("path"), 1000), owner, _s(c.get("resource_state"), 40), _s(c.get("redirected_reason"), 120),
                      _s(c.get("io_mode"), 60) or "Direct", _i(c.get("maintenance_mode"), 0), size, free, _s(c.get("fs_type"), 20), now))
        if size and free is not None:
            metrics.put(conn, "csv", kid, "free_pct", now, 100.0 * free / size, "%")
            metrics.put(conn, "csv", kid, "free_bytes", now, free, "B")
    for (kid,) in conn.execute("SELECT csv_id FROM csv WHERE cluster_id=?", (cid,)).fetchall():
        if kid not in keep:
            conn.execute("DELETE FROM csv WHERE csv_id=?", (kid,))
    link_csv_storage(conn, cid)
    return {"clustered": True, "cluster_id": cid, "hosts": sorted(names), "host_id": short_name(env.get("node") or node)}


# ------------------------------------------------------------------ storage_health
def _prune(conn, table: str, key: str, where: str, args: tuple, keep: set) -> None:
    for (k,) in conn.execute(f"SELECT {key} FROM {table} WHERE {where}", args).fetchall():
        if k not in keep:
            conn.execute(f"DELETE FROM {table} WHERE {key}=?", (k,))


def storage_health(conn, metrics: Metrics, env: dict, now: int, node: str, cluster_id: str = None) -> dict:
    d = env["data"] or {}
    pools, vdisks, pdisks, jobs = (_lst(d.get(k)) for k in ("pools", "virtual_disks", "physical_disks", "jobs"))
    hid, own_cid = ensure_host(conn, env.get("node") or node, now)
    cid = cluster_id or own_cid
    ensure_cluster(conn, cid, cid, now, 0)
    known = conn.execute("SELECT (SELECT COUNT(*) FROM storage_pool WHERE cluster_id=?) + (SELECT COUNT(*) FROM physical_disk WHERE cluster_id=?)",
                         (cid, cid)).fetchone()[0]
    if not (pools or vdisks or pdisks) and known:
        raise IngestWarning(f"The storage report from {env.get('node') or node} was empty, but {known} storage object(s) are known. "
                            "Keeping them. If this persists, the run-as account probably lacks the rights the storage cmdlets need "
                            "(see 'Rights for the run-as account' in the docs).")
    pool_ids = set()
    for p in pools:
        pid = _s(p.get("pool_id"), 200)
        if not pid:
            continue
        pool_ids.add(pid)
        conn.execute("INSERT INTO storage_pool (pool_id, cluster_id, name, health, operational, size_bytes, allocated_bytes, last_seen) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(pool_id) DO UPDATE SET cluster_id=excluded.cluster_id, name=excluded.name, "
                     "health=excluded.health, operational=excluded.operational, size_bytes=excluded.size_bytes, "
                     "allocated_bytes=excluded.allocated_bytes, last_seen=excluded.last_seen",
                     (pid, cid, _s(p.get("name"), 200), _s(p.get("health"), 40), _s(p.get("operational"), 200),
                      _i(p.get("size_bytes")), _i(p.get("allocated_bytes")), now))
    vd_ids = set()
    for v in vdisks:
        vid, pid = _s(v.get("virtual_disk_id"), 200), _s(v.get("pool_id"), 200)
        if not vid or pid not in pool_ids:
            continue                                      # a virtual disk with no pool we know cannot be stored (pool_id is required)
        vd_ids.add(vid)
        conn.execute("INSERT INTO virtual_disk (virtual_disk_id, pool_id, name, resiliency, copies, columns, size_bytes, footprint_bytes, "
                     "provisioning, health, operational, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                     "ON CONFLICT(virtual_disk_id) DO UPDATE SET pool_id=excluded.pool_id, name=excluded.name, resiliency=excluded.resiliency, "
                     "copies=excluded.copies, columns=excluded.columns, size_bytes=excluded.size_bytes, footprint_bytes=excluded.footprint_bytes, "
                     "provisioning=excluded.provisioning, health=excluded.health, operational=excluded.operational, last_seen=excluded.last_seen",
                     (vid, pid, _s(v.get("name"), 200), _s(v.get("resiliency"), 60), _i(v.get("copies")), _i(v.get("columns")),
                      _i(v.get("size_bytes")), _i(v.get("footprint_bytes")), _s(v.get("provisioning"), 40), _s(v.get("health"), 40),
                      _s(v.get("operational"), 200), now))
    pd_ids = set()
    for p in pdisks:
        did = _s(p.get("disk_id"), 200)
        if not did:
            continue
        pd_ids.add(did)
        owner = short_name(p.get("node_name") or "")
        owner = owner if owner and conn.execute("SELECT 1 FROM host WHERE host_id=?", (owner,)).fetchone() else None
        conn.execute("INSERT INTO physical_disk (disk_id, cluster_id, host_id, pool_id, friendly_name, serial, media_type, usage, size_bytes, "
                     "health, operational, wear_pct, temperature_c, read_errors, write_errors, last_seen) "
                     "VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(disk_id) DO UPDATE SET cluster_id=excluded.cluster_id, "
                     "host_id=excluded.host_id, friendly_name=excluded.friendly_name, serial=excluded.serial, media_type=excluded.media_type, "
                     "usage=excluded.usage, size_bytes=excluded.size_bytes, health=excluded.health, operational=excluded.operational, "
                     "wear_pct=excluded.wear_pct, temperature_c=excluded.temperature_c, read_errors=excluded.read_errors, "
                     "write_errors=excluded.write_errors, last_seen=excluded.last_seen",
                     (did, cid, owner, _s(p.get("friendly_name"), 200), _s(p.get("serial"), 80), _s(p.get("media_type"), 40),
                      _s(p.get("usage"), 40), _i(p.get("size_bytes")), _s(p.get("health"), 40), _s(p.get("operational"), 200),
                      _i(p.get("wear_pct")), _i(p.get("temperature_c")), _i(p.get("read_errors")), _i(p.get("write_errors")), now))
    job_ids = set()
    for j in jobs:
        jid = _s(j.get("job_id"), 200)
        if not jid:
            continue
        job_ids.add(jid)
        conn.execute("INSERT INTO storage_job (job_id, cluster_id, name, state, percent, bytes_total, bytes_processed, started_at, last_seen) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(job_id) DO UPDATE SET cluster_id=excluded.cluster_id, name=excluded.name, "
                     "state=excluded.state, percent=excluded.percent, bytes_total=excluded.bytes_total, bytes_processed=excluded.bytes_processed, "
                     "started_at=excluded.started_at, last_seen=excluded.last_seen",
                     (jid, cid, _s(j.get("name"), 200), _s(j.get("state"), 40), _i(j.get("percent")), _i(j.get("bytes_total")),
                      _i(j.get("bytes_processed")), _i(j.get("started_at")), now))
    # What the report no longer lists is gone (children before parents).
    _prune(conn, "storage_job", "job_id", "cluster_id=?", (cid,), job_ids)
    _prune(conn, "physical_disk", "disk_id", "cluster_id=?", (cid,), pd_ids)
    _prune(conn, "virtual_disk", "virtual_disk_id", "pool_id IN (SELECT pool_id FROM storage_pool WHERE cluster_id=?)", (cid,), vd_ids)
    _prune(conn, "storage_pool", "pool_id", "cluster_id=?", (cid,), pool_ids)
    link_csv_storage(conn, cid)
    return {"host_id": hid, "pools": len(pool_ids), "virtual_disks": len(vd_ids), "physical_disks": len(pd_ids)}


# ------------------------------------------------------------------ host_volumes (a standalone host's own disks)
def host_volumes(conn, metrics: Metrics, env: dict, now: int, node: str) -> dict:
    """Record the fixed local volumes of a host that is NOT in a cluster, as volumes (backing_type 'local') so the same space
    alerts, charts, VHD scan and findings work for it. A clustered node's local disks are ignored here: its shared volumes
    are what matter, and they come from the cluster report."""
    hid, cid = ensure_host(conn, env.get("node") or node, now)
    cl = conn.execute("SELECT is_clustered FROM cluster WHERE cluster_id=?", (cid,)).fetchone()
    if cl and cl["is_clustered"]:
        return {"host_id": hid, "skipped": "clustered"}
    vols = [v for v in _lst(env["data"]) if v.get("name")]
    known = conn.execute("SELECT COUNT(*) FROM csv WHERE cluster_id=? AND backing_type='local'", (cid,)).fetchone()[0]
    if not vols and known:
        raise IngestWarning(f"The volume report from {env.get('node') or node} was empty, but {known} volume(s) are known. Keeping them.")
    keep = set()
    for v in vols:
        name = _s(v.get("name"), 20).upper()
        kid = make_csv_id(cid, name)
        keep.add(kid)
        size, free = _i(v.get("size_bytes")), _i(v.get("free_bytes"))
        conn.execute("INSERT INTO csv (csv_id, cluster_id, name, path, owner_host_id, state, io_mode, maintenance_mode, size_bytes, free_bytes, fs_type, "
                     "backing_type, is_system, last_seen) VALUES (?, ?, ?, ?, ?, 'Online', 'Direct', 0, ?, ?, ?, 'local', ?, ?) "
                     "ON CONFLICT(csv_id) DO UPDATE SET name=excluded.name, path=excluded.path, owner_host_id=excluded.owner_host_id, state='Online', "
                     "io_mode='Direct', size_bytes=excluded.size_bytes, free_bytes=excluded.free_bytes, fs_type=excluded.fs_type, backing_type='local', "
                     "is_system=excluded.is_system, last_seen=excluded.last_seen",
                     (kid, cid, name, name, hid, size, free, _s(v.get("fs_type"), 20), _i(v.get("is_system"), 0), now))
        if size and free is not None:
            metrics.put(conn, "csv", kid, "free_pct", now, 100.0 * free / size, "%")
            metrics.put(conn, "csv", kid, "free_bytes", now, free, "B")
    for (kid,) in conn.execute("SELECT csv_id FROM csv WHERE cluster_id=? AND backing_type='local'", (cid,)).fetchall():
        if kid not in keep:
            conn.execute("DELETE FROM csv WHERE csv_id=?", (kid,))
    return {"host_id": hid, "volumes": len(keep)}


# ------------------------------------------------------------------ vhd_scan
def vhd_scan(conn, metrics: Metrics, env: dict, now: int, node: str, csv: str) -> dict:
    rows = [r for r in _lst(env["data"]) if r.get("path")]
    hid, _cid = ensure_host(conn, env.get("node") or node, now)
    prev = conn.execute("SELECT COUNT(*) FROM vhd_file WHERE csv_id=?", (csv,)).fetchone()[0]
    key = f"vhd_empty:{csv}"
    if not rows and prev:
        streak = int(hvdb.meta_get(conn, key, 0) or 0) + 1
        hvdb.meta_set(conn, key, streak)
        if streak < 2:
            raise IngestWarning(f"The scan of this volume found no disk files, but {prev} were known. Keeping them; an empty result "
                                "is accepted if the next scan agrees.")
    hvdb.meta_set(conn, key, 0)
    keep = set()
    batch = []
    for r in rows:
        path = str(r["path"])[:1000]
        fid = f"{csv}:{path.lower()}"
        keep.add(fid)
        kind = _s(r.get("file_kind"), 12) or ""
        batch.append((fid, csv, path, _s(r.get("folder"), 1000), kind, _s(r.get("vhd_type"), 20), _s(r.get("parent_path"), 1000),
                      _i(r.get("size_bytes")), _i(r.get("file_size_bytes")), _i(r.get("created_at")), _i(r.get("modified_at")),
                      _i(r.get("is_readable")), _s(r.get("read_error"), 300), now))
    conn.executemany("INSERT INTO vhd_file (file_id, csv_id, path, folder, file_kind, vhd_type, parent_path, size_bytes, file_size_bytes, "
                     "created_at, modified_at, is_readable, read_error, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                     "ON CONFLICT(file_id) DO UPDATE SET path=excluded.path, folder=excluded.folder, file_kind=excluded.file_kind, "
                     "vhd_type=excluded.vhd_type, parent_path=excluded.parent_path, size_bytes=excluded.size_bytes, "
                     "file_size_bytes=excluded.file_size_bytes, created_at=excluded.created_at, modified_at=excluded.modified_at, "
                     "is_readable=excluded.is_readable, read_error=excluded.read_error, last_seen=excluded.last_seen", batch)
    for (fid,) in conn.execute("SELECT file_id FROM vhd_file WHERE csv_id=?", (csv,)).fetchall():
        if fid not in keep:
            conn.execute("DELETE FROM vhd_file WHERE file_id=?", (fid,))
    conn.execute("UPDATE vm_disk SET file_id = (SELECT f.file_id FROM vhd_file f WHERE lower(f.path) = lower(vm_disk.path) LIMIT 1)")
    return {"host_id": hid, "files": len(keep)}


# ------------------------------------------------------------------ dispatch
def apply(conn, metrics: Metrics, env: dict, node: str, now: int, *, cluster_id: str = None, csv: str = None) -> dict:
    """Record one envelope. Returns what the caller needs to know ('host_id', sometimes 'cluster_id' and 'hosts')."""
    c = env["collector"]
    if c == "host_state":
        return host_state(conn, metrics, env, now, node)
    if c == "host_info":
        return host_info(conn, metrics, env, now, node)
    if c == "vm_state":
        return vm_state(conn, metrics, env, now, node)
    if c == "vm_inventory":
        return vm_inventory(conn, metrics, env, now, node)
    if c == "host_volumes":
        return host_volumes(conn, metrics, env, now, node)
    if c == "cluster_state":
        return cluster_state(conn, metrics, env, now, node)
    if c == "storage_health":
        return storage_health(conn, metrics, env, now, node, cluster_id)
    if c == "vhd_scan":
        return vhd_scan(conn, metrics, env, now, node, csv)
    raise IngestWarning(f"Unknown collector '{c}'.")


# ------------------------------------------------------------------ bookkeeping: node status, collector timing
def record_success(conn, node: str, collector: str, target: str, now: int, ms: int, node_ms, nbytes, host_id: str = None,
                   lane: str = "fast") -> None:
    conn.execute("INSERT INTO node_status (node, host_id, reachable, checked, last_attempt, last_ok, last_contact, fail_count, last_error, error_kind) "
                 "VALUES (?, ?, 1, 1, ?, ?, ?, 0, NULL, NULL) ON CONFLICT(node) DO UPDATE SET host_id=COALESCE(excluded.host_id, host_id), "
                 "reachable=1, checked=1, last_attempt=excluded.last_attempt, last_ok=excluded.last_ok, last_contact=excluded.last_contact, fail_count=0, "
                 "last_error=NULL, error_kind=NULL", (node, host_id, now, now, now))
    prev = conn.execute("SELECT avg_ms, max_ms FROM collector_stat WHERE node=? AND collector=? AND target=?", (node, collector, target)).fetchone()
    avg = ms if not prev or prev["avg_ms"] is None else 0.8 * prev["avg_ms"] + 0.2 * ms
    mx = ms if not prev or prev["max_ms"] is None else max(ms, int(prev["max_ms"] * 0.95))      # decays, so one slow sign-in is forgotten
    conn.execute("INSERT INTO collector_stat (node, collector, target, last_start, last_ok, last_ms, node_ms, avg_ms, max_ms, last_bytes, ok_count, "
                 "fail_count, fail_streak) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, 0) ON CONFLICT(node, collector, target) DO UPDATE SET "
                 "last_start=excluded.last_start, last_ok=excluded.last_ok, last_ms=excluded.last_ms, node_ms=excluded.node_ms, "
                 "avg_ms=excluded.avg_ms, max_ms=excluded.max_ms, last_bytes=excluded.last_bytes, ok_count=ok_count+1, fail_streak=0, "
                 "last_error=NULL, error_kind=NULL", (node, collector, target, now, now, ms, _i(node_ms), avg, mx, _i(nbytes)))
    if lane == "slow":                                   # slow-lane successes are rare enough to keep as history
        conn.execute("INSERT INTO collector_run (collector, tier, target_host, started_at, duration_ms, success) VALUES (?, ?, ?, ?, ?, 1)",
                     (collector, lane, node, now, ms))


def record_failure(conn, node: str, collector: str, target: str, now: int, ms: int, kind: str, message: str,
                   connectivity: bool, lane: str = "fast", detail: str = "") -> None:
    if connectivity:
        conn.execute("INSERT INTO node_status (node, reachable, checked, last_attempt, fail_count, last_error, error_kind) "
                     "VALUES (?, 0, 1, ?, 1, ?, ?) ON CONFLICT(node) DO UPDATE SET reachable=0, checked=1, last_attempt=excluded.last_attempt, "
                     "fail_count=fail_count+1, last_error=excluded.last_error, error_kind=excluded.error_kind",
                     (node, now, message[:500], kind))
    else:
        # The call got through, so the node itself IS reachable: it answered, with an error. That is NOT the same as data arriving, so
        # last_ok (the last success) is left alone: refreshing it here made a node whose every collector fails look healthy, and let the
        # sweep delete its VMs. The collector's own error is kept in collector_stat, which is where the pages read it from.
        conn.execute("INSERT INTO node_status (node, reachable, checked, last_attempt, last_contact, fail_count) VALUES (?, 1, 1, ?, ?, 0) "
                     "ON CONFLICT(node) DO UPDATE SET reachable=1, checked=1, last_attempt=excluded.last_attempt, last_contact=excluded.last_contact, "
                     "fail_count=0, last_error=NULL, error_kind=NULL", (node, now, now))
    conn.execute("INSERT INTO collector_stat (node, collector, target, last_start, last_ms, ok_count, fail_count, fail_streak, last_error, error_kind) "
                 "VALUES (?, ?, ?, ?, ?, 0, 1, 1, ?, ?) ON CONFLICT(node, collector, target) DO UPDATE SET last_start=excluded.last_start, "
                 "last_ms=excluded.last_ms, fail_count=fail_count+1, fail_streak=fail_streak+1, last_error=excluded.last_error, "
                 "error_kind=excluded.error_kind", (node, collector, target, now, ms, message[:500], kind))
    conn.execute("INSERT INTO collector_run (collector, tier, target_host, started_at, duration_ms, success, error) VALUES (?, ?, ?, ?, ?, 0, ?)",
                 (collector, lane, node, now, ms, (f"{kind}: {message}" + (f" ({detail})" if detail else ""))[:1200]))


# ------------------------------------------------------------------ housekeeping that belongs with the data
def sweep(conn, now: int, grace: int = VM_GRACE_SECONDS) -> int:
    """Mark VMs removed. A VM its host (which is being polled and answering) stopped reporting `grace` seconds ago has been
    deleted or moved to a host we do not poll; one whose host is unreachable is left alone (we do not know). A VM on a host
    that is no longer in the node list is dropped after a day. Returns how many were marked."""
    # Only if the host's VM LIST was read recently (its vm_state call succeeded): a host that answers but whose vm_state fails tells us nothing
    # about its VMs, and must not be taken as "it has none".
    n = conn.execute("UPDATE vm SET removed_at=? WHERE removed_at IS NULL AND last_seen < ? AND host_id IN "
                     "(SELECT ns.host_id FROM node_status ns JOIN collector_stat cs ON cs.node = ns.node AND cs.collector = 'vm_state' "
                     "WHERE ns.reachable=1 AND ns.host_id IS NOT NULL AND cs.last_ok >= ?)",
                     (now, now - grace, now - grace)).rowcount
    n += conn.execute("UPDATE vm SET removed_at=? WHERE removed_at IS NULL AND last_seen < ? AND "
                      "(host_id IS NULL OR host_id NOT IN (SELECT host_id FROM node_status WHERE host_id IS NOT NULL))",
                      (now, now - UNPOLLED_VM_SECONDS)).rowcount
    for (vid,) in conn.execute("SELECT vm_id FROM vm WHERE removed_at IS NOT NULL AND removed_at < ?",
                               (now - REMOVED_KEEP_DAYS * 86400,)).fetchall():
        conn.execute("DELETE FROM vm_disk WHERE vm_id=?", (vid,))
        conn.execute("DELETE FROM vm_nic WHERE vm_id=?", (vid,))
        conn.execute("DELETE FROM vm WHERE vm_id=?", (vid,))
    return n


def forget_nodes(conn, keep_nodes: list) -> None:
    """A node taken off the node list: its status and timing rows go. Its host row and history stay (it is still a host)."""
    keep = set(keep_nodes)
    for (node,) in conn.execute("SELECT node FROM node_status").fetchall():
        if node not in keep:
            conn.execute("DELETE FROM node_status WHERE node=?", (node,))
    for (node,) in conn.execute("SELECT DISTINCT node FROM collector_stat").fetchall():
        if node not in keep:
            conn.execute("DELETE FROM collector_stat WHERE node=?", (node,))
