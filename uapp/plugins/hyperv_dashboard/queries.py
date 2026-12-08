"""
Read-side SQL for the pages, the console commands and the alert rules. Nothing here writes.

Every function takes an open connection and returns plain dicts, so the templates and the tests see the same thing.
"""
from uapp.plugins.hyperv_dashboard import localscan
from uapp.plugins.hyperv_dashboard.model import csv_label, folder_drive, is_address, short_name

PER_PAGE = 100
VM_SORTS = {"name": "lower(v.name)", "host": "lower(h.name), lower(v.name)", "state": "v.state, lower(v.name)",
            "cpu": "v.cpu_pct DESC", "mem": "v.memory_assigned_mb DESC", "uptime": "v.uptime_seconds DESC",
            "ip": "v.primary_ip, lower(v.name)"}
SEVERITY_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END"


def _rows(cur) -> list:
    return [dict(r) for r in cur.fetchall()]


def csv_name(row) -> str:
    """The short, familiar name of a volume ('VMStorage03'), from its path or its resource name. A standalone host's own
    disk is named with its host ('SA01 D:'), because every host has a D:."""
    r = row if isinstance(row, dict) else dict(row)
    label = csv_label(r.get("path"), r.get("name") or "")
    return f"{r['owner_name']} {label}" if r.get("backing_type") == "local" and r.get("owner_name") else label


# ------------------------------------------------------------------ coverage
def coverage(conn, cluster_id: str) -> tuple:
    """(complete, why_not). Disk findings (orphans, hidden chains) are only meaningful when the appliance can see EVERY VM
    of the cluster: every host must be in the node list and must have delivered a VM inventory. Otherwise the disks of the
    VMs it cannot see would all look like orphans."""
    hosts = conn.execute("SELECT host_id, name FROM host WHERE cluster_id=?", (cluster_id,)).fetchall()
    if not hosts:
        return False, "no hosts are known for this cluster yet"
    polled = {r["host_id"] for r in conn.execute("SELECT host_id FROM node_status WHERE host_id IS NOT NULL")}
    missing = [h["name"] for h in hosts if h["host_id"] not in polled]
    if missing:
        return False, f"{', '.join(missing)} {'is' if len(missing) == 1 else 'are'} not in the node list, so some VMs are not visible"
    waiting = [h["name"] for h in hosts if not conn.execute(
        "SELECT 1 FROM node_status ns JOIN collector_stat cs ON cs.node=ns.node AND cs.collector='vm_inventory' AND cs.ok_count>0 "
        "WHERE ns.host_id=?", (h["host_id"],)).fetchone()]
    if waiting:
        return False, f"waiting for the first VM inventory from {', '.join(waiting)}"
    return True, ""


def scan_gaps(conn, cluster_id: str) -> list:
    """Volumes of this cluster whose disk files should be scanned but never have been, successfully: [{'label', 'why'}].

    A scan that has never worked looks exactly like a volume with nothing wrong (no files, so no orphans and no leftover chains), so the page
    would read as clean. This says otherwise, with the reason when there is one. A volume is expected to be scanned when it is a cluster volume
    with an owner, or a host's own disk with a folder its VMs live in (or one that has already been tried). A host's system drive with no VM
    folder on it is not expected to be scanned and is not a gap."""
    out = []
    for c in conn.execute("SELECT csv_id, name, path, owner_host_id, backing_type FROM csv WHERE cluster_id=? ORDER BY lower(name)", (cluster_id,)).fetchall():
        stat = conn.execute("SELECT SUM(ok_count) AS ok, MAX(fail_count) AS fails, "
                            "(SELECT last_error FROM collector_stat WHERE collector='vhd_scan' AND target=? AND last_error IS NOT NULL ORDER BY last_start DESC LIMIT 1) AS err "
                            "FROM collector_stat WHERE collector='vhd_scan' AND target=?", (c["csv_id"], c["csv_id"])).fetchone()
        tried = stat["ok"] is not None
        if tried and stat["ok"]:
            continue                                                  # scanned successfully at least once
        if c["backing_type"] == "local":
            drive = (c["name"] or "").upper()
            expected = tried or any(folder_drive(f) == drive for f in localscan.suggest(conn, c["owner_host_id"]))
        else:
            expected = bool(c["path"]) and bool(c["owner_host_id"])
        if not expected:
            continue
        label = csv_name({**dict(c), "owner_name": (conn.execute("SELECT name FROM host WHERE host_id=?", (c["owner_host_id"],)).fetchone() or {"name": None})["name"]})
        why = (f"the last attempt failed: {stat['err']}" if tried and stat["err"] else "the scan has not run yet")
        out.append({"label": label, "why": why, "failed": bool(tried and stat["err"])})
    return out


def unlisted_hosts(conn) -> list:
    """Hosts the clusters report that are not in the node list: their VMs are invisible to the dashboard."""
    return _rows(conn.execute(
        "SELECT h.host_id, h.name, c.name AS cluster_name, h.node_state FROM host h JOIN cluster c ON c.cluster_id=h.cluster_id "
        "WHERE c.is_clustered=1 AND h.host_id NOT IN (SELECT host_id FROM node_status WHERE host_id IS NOT NULL) ORDER BY c.name, h.name"))


# ------------------------------------------------------------------ hosts and clusters
def host_status(r: dict) -> tuple:
    """(label, css) for a host row that was joined with node_status (see hosts())."""
    if r.get("node") is not None:
        if not r.get("checked"):
            return "checking", ""
        if not r.get("polled_ok"):
            return "unreachable", "err"
    state = r.get("node_state")
    if not state:
        return "unknown", ""
    if state == "Up":
        return "up", "ok"
    if state == "Paused":
        return "paused", "warn"
    return state.lower(), "err"


_HOSTS_SQL = ("SELECT h.*, c.name AS cluster_name, c.is_clustered, ns.node AS node, ns.reachable AS polled_ok, ns.checked AS checked, "
              "ns.last_ok AS node_last_ok, ns.last_error AS node_error, ns.error_kind AS node_error_kind, "
              "(SELECT COUNT(*) FROM vm v WHERE v.host_id=h.host_id AND v.removed_at IS NULL) AS vms, "
              "(SELECT COUNT(*) FROM vm v WHERE v.host_id=h.host_id AND v.removed_at IS NULL AND v.state='Running') AS vms_running "
              "FROM host h JOIN cluster c ON c.cluster_id=h.cluster_id LEFT JOIN node_status ns ON ns.host_id=h.host_id")


def _node_states_by_host(conn) -> dict:
    """host_id -> (state, reason) for hosts we poll. A host row can exist because the CLUSTER reported it, while the node itself sends nothing: the
    row then says 'up' (what the cluster thinks) with no numbers, which is exactly the misleading picture this corrects."""
    stats = {}
    for s in conn.execute("SELECT node, collector, target, ok_count, fail_count, fail_streak, last_error, error_kind FROM collector_stat"):
        stats.setdefault(s["node"], []).append(dict(s))
    out = {}
    for row in conn.execute("SELECT * FROM node_status"):
        row = dict(row)
        state, problems = node_state(row, stats.get(row["node"], []))
        row["state"], row["problems"] = state, problems
        info = (state, node_reason(row))
        if row["host_id"]:
            out[row["host_id"]] = info
        if not is_address(row["node"]):
            out.setdefault(short_name(row["node"]), info)          # a node that never delivered has no host_id yet: match by its name
    return out


def _apply_node_state(r: dict, by_host: dict) -> None:
    state, reason = by_host.get(r["host_id"], (None, ""))
    r["node_state_code"], r["node_reason"] = state, reason
    if state == "no_data":
        r["status"], r["css"] = "no data", "err"


def hosts(conn, cluster_id: str = None) -> list:
    sql = _HOSTS_SQL + (" WHERE h.cluster_id=?" if cluster_id else "") + " ORDER BY lower(c.name), lower(h.name)"
    out = _rows(conn.execute(sql, (cluster_id,) if cluster_id else ()))
    by_host = _node_states_by_host(conn)
    for r in out:
        r["status"], r["css"] = host_status(r)
        _apply_node_state(r, by_host)
        r["mem_pct"] = (100.0 * r["mem_used_mb"] / r["memory_total_mb"]) if r.get("mem_used_mb") is not None and r.get("memory_total_mb") else None
    return out


def host(conn, host_id: str):
    r = conn.execute(_HOSTS_SQL + " WHERE h.host_id=?", (host_id,)).fetchone()
    if not r:
        return None
    r = dict(r)
    r["status"], r["css"] = host_status(r)
    _apply_node_state(r, _node_states_by_host(conn))
    r["mem_pct"] = (100.0 * r["mem_used_mb"] / r["memory_total_mb"]) if r.get("mem_used_mb") is not None and r.get("memory_total_mb") else None
    return r


def host_nics(conn, host_id: str) -> list:
    return _rows(conn.execute("SELECT * FROM host_nic WHERE host_id=? ORDER BY is_virtual, lower(name)", (host_id,)))


def clusters(conn) -> list:
    out = _rows(conn.execute(
        "SELECT c.cluster_id, c.name, c.is_clustered, c.state, c.s2d_enabled, c.raw_json, c.last_seen, "
        "(SELECT COUNT(*) FROM host h WHERE h.cluster_id=c.cluster_id) AS hosts, "
        "(SELECT COUNT(*) FROM vm v WHERE v.cluster_id=c.cluster_id AND v.removed_at IS NULL) AS vms, "
        "(SELECT COUNT(*) FROM vm v WHERE v.cluster_id=c.cluster_id AND v.removed_at IS NULL AND v.state='Running') AS vms_running, "
        "(SELECT COUNT(*) FROM csv x WHERE x.cluster_id=c.cluster_id) AS csvs, "
        "(SELECT MIN(100.0 * x.free_bytes / x.size_bytes) FROM csv x WHERE x.cluster_id=c.cluster_id AND x.size_bytes > 0) AS worst_free_pct, "
        "(SELECT COUNT(*) FROM alert a WHERE a.cluster_id=c.cluster_id AND a.resolved_at IS NULL AND a.severity <> 'info') AS alerts "
        "FROM cluster c ORDER BY c.is_clustered DESC, lower(c.name)"))
    for c in out:
        c["hosts_up"] = sum(1 for h in hosts(conn, c["cluster_id"]) if h["status"] == "up")
    return out


# ------------------------------------------------------------------ VMs
def vms(conn, q: str = "", state: str = "", host_id: str = "", cluster_id: str = "", flag: str = "", sort: str = "name",
        page: int = 0, per_page: int = PER_PAGE, include_removed: bool = False) -> tuple:
    """([vm rows], total). Each row carries cluster/host names and the finding flags."""
    where, args = [], []
    if not include_removed:
        where.append("v.removed_at IS NULL")
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(v.name LIKE ? ESCAPE '\\' OR v.primary_ip LIKE ? ESCAPE '\\' OR h.name LIKE ? ESCAPE '\\')")
        args += [like, like, like]
    if state == "running":
        where.append("v.state = 'Running'")
    elif state == "off":
        where.append("v.state = 'Off'")
    elif state == "other":
        where.append("v.state NOT IN ('Running', 'Off')")
    elif state == "critical":
        where.append("(v.health = 'Critical' OR v.state LIKE '%Critical%')")
    if host_id:
        where.append("v.host_id = ?")
        args.append(host_id)
    if cluster_id:
        where.append("v.cluster_id = ?")
        args.append(cluster_id)
    if flag == "checkpoints":
        where.append("v.checkpoint_count > 0")
    elif flag == "hidden":
        where.append("hc.vm_id IS NOT NULL")
    elif flag == "split":
        where.append("ss.vm_id IS NOT NULL")
    elif flag == "unknown_ip":
        where.append("v.state = 'Running' AND (v.primary_ip IS NULL OR v.primary_ip = '')")
    base = ("FROM vm v JOIN cluster c ON c.cluster_id=v.cluster_id LEFT JOIN host h ON h.host_id=v.host_id "
            "LEFT JOIN v_hidden_chain hc ON hc.vm_id=v.vm_id LEFT JOIN v_vm_split_storage ss ON ss.vm_id=v.vm_id"
            + (" WHERE " + " AND ".join(where) if where else ""))
    total = conn.execute("SELECT COUNT(*) " + base, args).fetchone()[0]
    order = VM_SORTS.get(sort, VM_SORTS["name"])
    rows = _rows(conn.execute(
        "SELECT v.*, c.name AS cluster_name, h.name AS host_name, (hc.vm_id IS NOT NULL) AS hidden_chain, (ss.vm_id IS NOT NULL) AS split_storage "
        + base + f" ORDER BY {order} LIMIT ? OFFSET ?", args + [per_page, max(0, page) * per_page]))
    return rows, total


def vm(conn, vm_id: str):
    r = conn.execute("SELECT v.*, c.name AS cluster_name, h.name AS host_name, (hc.vm_id IS NOT NULL) AS hidden_chain, hc.diff_files, "
                     "(ss.vm_id IS NOT NULL) AS split_storage FROM vm v JOIN cluster c ON c.cluster_id=v.cluster_id "
                     "LEFT JOIN host h ON h.host_id=v.host_id LEFT JOIN v_hidden_chain hc ON hc.vm_id=v.vm_id "
                     "LEFT JOIN v_vm_split_storage ss ON ss.vm_id=v.vm_id WHERE v.vm_id=?", (vm_id,)).fetchone()
    return dict(r) if r else None


def vm_disks(conn, vm_id: str) -> list:
    """Each attached disk with the chain of parents behind it (a disk with no checkpoints has a chain of one)."""
    out = []
    for d in _rows(conn.execute("SELECT * FROM vm_disk WHERE vm_id=? ORDER BY controller_type, controller_number, controller_location", (vm_id,))):
        d["chain"] = _rows(conn.execute(
            "SELECT c.path, c.depth, f.vhd_type, f.size_bytes, f.file_size_bytes, f.is_readable, f.read_error, f.file_kind FROM v_vhd_chain c "
            "LEFT JOIN vhd_file f ON lower(f.path)=lower(c.path) WHERE c.vm_id=? AND lower(c.leaf_path)=lower(?) ORDER BY c.depth",
            (vm_id, d["path"])))
        csv = conn.execute("SELECT csv_name FROM v_vm_disk_csv WHERE vm_id=? AND lower(path)=lower(?)", (vm_id, d["path"])).fetchone()
        d["csv"] = csv["csv_name"] if csv else None
        out.append(d)
    return out


def vm_nics(conn, vm_id: str) -> list:
    import json
    out = _rows(conn.execute("SELECT * FROM vm_nic WHERE vm_id=? ORDER BY name", (vm_id,)))
    for n in out:
        try:
            n["ips"] = json.loads(n.get("ip_addresses") or "[]")
        except ValueError:
            n["ips"] = []
    return out


# ------------------------------------------------------------------ storage
def csvs(conn) -> list:
    out = _rows(conn.execute(
        "SELECT x.*, c.name AS cluster_name, h.name AS owner_name, vd.name AS vdisk_name, vd.resiliency, vd.health AS vdisk_health, "
        "(SELECT COUNT(DISTINCT d.vm_id) FROM v_vm_disk_csv d JOIN vm v ON v.vm_id=d.vm_id WHERE d.csv_id=x.csv_id AND v.removed_at IS NULL) AS vms "
        "FROM csv x JOIN cluster c ON c.cluster_id=x.cluster_id LEFT JOIN host h ON h.host_id=x.owner_host_id "
        "LEFT JOIN virtual_disk vd ON vd.virtual_disk_id=x.virtual_disk_id ORDER BY lower(c.name), lower(x.name)"))
    for r in out:
        r["label"] = csv_name(r)
        r["free_pct"] = (100.0 * r["free_bytes"] / r["size_bytes"]) if r.get("size_bytes") and r.get("free_bytes") is not None else None
        r["used_bytes"] = (r["size_bytes"] - r["free_bytes"]) if r.get("size_bytes") and r.get("free_bytes") is not None else None
    return out


def storage(conn) -> dict:
    return {
        "pools": _rows(conn.execute("SELECT p.*, c.name AS cluster_name FROM storage_pool p JOIN cluster c ON c.cluster_id=p.cluster_id ORDER BY lower(p.name)")),
        "vdisks": _rows(conn.execute("SELECT v.*, p.name AS pool_name FROM virtual_disk v JOIN storage_pool p ON p.pool_id=v.pool_id ORDER BY lower(v.name)")),
        "pdisks": _rows(conn.execute("SELECT d.*, h.name AS host_name FROM physical_disk d LEFT JOIN host h ON h.host_id=d.host_id "
                                     "ORDER BY CASE d.health WHEN 'Healthy' THEN 1 ELSE 0 END, lower(h.name), lower(d.friendly_name)")),
        "jobs": _rows(conn.execute("SELECT * FROM storage_job ORDER BY started_at")),
    }


# ------------------------------------------------------------------ findings
def findings(conn) -> dict:
    """What looks wrong on disk, per cluster, with whether the appliance can see enough to say so (see coverage())."""
    out = {"clusters": [], "hidden": [], "orphans": [], "cbt": [], "split": [], "unreadable": []}
    for c in conn.execute("SELECT cluster_id, name FROM cluster ORDER BY is_clustered DESC, lower(name)").fetchall():
        ok, why = coverage(conn, c["cluster_id"])
        out["clusters"].append({"cluster_id": c["cluster_id"], "name": c["name"], "complete": ok, "why": why, "scan_gaps": scan_gaps(conn, c["cluster_id"])})
    good = {c["cluster_id"] for c in out["clusters"] if c["complete"]}
    for r in _rows(conn.execute("SELECT h.vm_id, h.name, h.diff_files, v.cluster_id, v.checkpoint_count FROM v_hidden_chain h JOIN vm v ON v.vm_id=h.vm_id "
                                "WHERE v.removed_at IS NULL ORDER BY lower(h.name)")):
        if r["cluster_id"] in good:
            out["hidden"].append(r)
    for key, view in (("orphans", "v_orphan_vhd"), ("cbt", "v_orphan_cbt")):
        for r in _rows(conn.execute(f"SELECT o.*, c.cluster_id, c.name AS csv_resource, c.path AS csv_path, c.backing_type, h.name AS owner_name "
                                    f"FROM {view} o JOIN csv c ON c.csv_id=o.csv_id LEFT JOIN host h ON h.host_id=c.owner_host_id "
                                    "ORDER BY o.file_size_bytes DESC")):
            if r["cluster_id"] in good:
                r["csv"] = csv_name({"path": r["csv_path"], "name": r["csv_resource"], "backing_type": r["backing_type"], "owner_name": r["owner_name"]})
                out[key].append(r)
    for r in _rows(conn.execute("SELECT s.vm_id, s.name, s.csv_count, v.cluster_id FROM v_vm_split_storage s JOIN vm v ON v.vm_id=s.vm_id "
                                "WHERE v.removed_at IS NULL ORDER BY lower(s.name)")):
        if r["cluster_id"] in good:
            out["split"].append(r)
    out["unreadable"] = _rows(conn.execute("SELECT f.path, f.read_error, f.file_size_bytes, f.modified_at, c.path AS csv_path, c.name AS csv_resource "
                                           "FROM vhd_file f JOIN csv c ON c.csv_id=f.csv_id WHERE f.is_readable=0 ORDER BY f.path LIMIT 200"))
    return out


# ------------------------------------------------------------------ alerts
def alerts_open(conn) -> list:
    return _rows(conn.execute(f"SELECT a.*, c.name AS cluster_name FROM alert a LEFT JOIN cluster c ON c.cluster_id=a.cluster_id "
                              f"WHERE a.resolved_at IS NULL ORDER BY {SEVERITY_ORDER}, a.first_seen DESC"))


def alerts_recent(conn, limit: int = 100) -> list:
    return _rows(conn.execute("SELECT a.*, c.name AS cluster_name FROM alert a LEFT JOIN cluster c ON c.cluster_id=a.cluster_id "
                              "WHERE a.resolved_at IS NOT NULL ORDER BY a.resolved_at DESC LIMIT ?", (limit,)))


def alert_counts(conn) -> dict:
    out = {"critical": 0, "warning": 0, "info": 0}
    for r in conn.execute("SELECT severity, COUNT(*) AS n FROM alert WHERE resolved_at IS NULL GROUP BY severity"):
        out[r["severity"]] = r["n"]
    return out


# ------------------------------------------------------------------ nodes and collectors
NODE_STATES = {          # state -> (label, css, needs attention)
    "unpolled": ("not polled yet", "", False),
    "checking": ("connected, waiting for the first data", "", False),
    "ok": ("answering", "ok", False),
    "degraded": ("answering, some collectors failing", "warn", True),
    "no_data": ("answering, but no data is arriving", "err", True),
    "unreachable": ("unreachable", "err", True),
}


def node_state(row: dict, stats: list) -> tuple:
    """(state, problems) for one node. 'Answering' is only said when DATA has arrived: a node that replies to every call with an error is
    reachable but is not delivering anything, and calling that 'answering' hid exactly the problem the operator needed to see."""
    problems = []
    for s in stats:
        if s["fail_streak"] >= 1 and (s["fail_streak"] >= 2 or not s["ok_count"]):
            problems.append({"collector": s["collector"], "target": s["target"], "error": s["last_error"] or "", "kind": s["error_kind"] or "",
                             "streak": s["fail_streak"]})
    problems.sort(key=lambda p: (p["collector"] != "host_state", p["collector"], p["target"]))
    host = next((s for s in stats if s["collector"] == "host_state"), None)
    if not row.get("checked"):
        return "unpolled", problems
    if not row.get("reachable"):
        return "unreachable", problems
    if host and not host["ok_count"] and host["fail_count"]:
        return "no_data", problems
    if problems:
        return "degraded", problems
    if not host or not host["ok_count"]:
        return "checking", problems
    return "ok", problems


def node_reason(row: dict) -> str:
    """One plain line saying what is wrong with a node, or ''."""
    if row["state"] == "unreachable":
        return row.get("last_error") or "no details"
    if row["state"] in ("no_data", "degraded") and row["problems"]:
        p = row["problems"][0]
        more = f" (and {len(row['problems']) - 1} more)" if len(row["problems"]) > 1 else ""
        return f"{p['collector']}: {p['error'] or 'failed'}{more}"
    return ""


def nodes(conn, listed: list) -> list:
    """The node list joined with what has been learned about each (a node never polled has a row of Nones), with its real `state`
    (see NODE_STATES), the collectors that are failing (`problems`), whether any host data exists for it (`has_host`), and a one-line `reason`."""
    have = {r["node"]: dict(r) for r in conn.execute("SELECT ns.*, h.name AS host_name, c.name AS cluster_name FROM node_status ns "
                                                   "LEFT JOIN host h ON h.host_id=ns.host_id LEFT JOIN cluster c ON c.cluster_id=h.cluster_id")}
    stats = {}
    for s in conn.execute("SELECT node, collector, target, ok_count, fail_count, fail_streak, last_error, error_kind FROM collector_stat"):
        stats.setdefault(s["node"], []).append(dict(s))
    host_ids = {r["host_id"] for r in conn.execute("SELECT host_id FROM host")}
    out = []
    for n in listed:
        row = have.get(n) or {"node": n, "host_id": None, "reachable": 0, "checked": 0, "last_ok": None, "last_contact": None, "last_attempt": None,
                              "fail_count": 0, "last_error": None, "error_kind": None, "host_name": None, "cluster_name": None}
        row["state"], row["problems"] = node_state(row, stats.get(n, []))
        row["label"], row["css"], row["attention"] = NODE_STATES[row["state"]]
        row["has_host"] = bool(row.get("host_id") and row["host_id"] in host_ids)
        row["reason"] = node_reason(row)
        row["last_heard"] = row.get("last_contact") or row.get("last_ok")
        out.append(row)
    return out


def collector_stats(conn) -> list:
    return _rows(conn.execute("SELECT * FROM collector_stat ORDER BY lower(node), collector, target"))


def recent_failures(conn, limit: int = 50) -> list:
    return _rows(conn.execute("SELECT * FROM collector_run WHERE success=0 ORDER BY run_id DESC LIMIT ?", (limit,)))


# ------------------------------------------------------------------ totals and search
def totals(conn) -> dict:
    t = {}
    t["hosts"] = conn.execute("SELECT COUNT(*) FROM host").fetchone()[0]
    vm = conn.execute("SELECT COUNT(*) AS n, COALESCE(SUM(state='Running'), 0) AS running, COALESCE(SUM(state='Off'), 0) AS off FROM vm WHERE removed_at IS NULL").fetchone()
    t["vms"], t["vms_running"], t["vms_off"] = vm["n"], vm["running"], vm["off"]
    t["vms_other"] = t["vms"] - t["vms_running"] - t["vms_off"]
    t["csvs"] = conn.execute("SELECT COUNT(*) FROM csv").fetchone()[0]
    r = conn.execute("SELECT MIN(100.0 * free_bytes / size_bytes) FROM csv WHERE size_bytes > 0").fetchone()[0]
    t["worst_free_pct"] = r
    t["alerts"] = alert_counts(conn)
    t["vcpus"] = conn.execute("SELECT COALESCE(SUM(cpu_count), 0) FROM vm WHERE removed_at IS NULL AND state='Running'").fetchone()[0]
    t["vm_mem_mb"] = conn.execute("SELECT COALESCE(SUM(memory_assigned_mb), 0) FROM vm WHERE removed_at IS NULL AND state='Running'").fetchone()[0]
    return t


def search(conn, q: str, limit: int = 60) -> list:
    like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    return _rows(conn.execute("SELECT * FROM v_search WHERE title LIKE ? ESCAPE '\\' OR subtitle LIKE ? ESCAPE '\\' OR extra LIKE ? ESCAPE '\\' "
                              "ORDER BY kind, lower(title) LIMIT ?", (like, like, like, limit)))
