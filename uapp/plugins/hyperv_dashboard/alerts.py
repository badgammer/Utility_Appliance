"""
Alert rules, their lifecycle, and the emails that are owed.

A RULE looks at the database and yields CONDITIONS: "this is wrong for this entity right now". It never opens an alert
itself. apply() does that, with three protections against noise:

  for_s        a condition must have been true continuously for the rule's time before an alert opens (a VM that
               reboots, a CSV that is redirected for the length of a backup)
  resolve lag  an open alert resolves only after its condition has been absent for RESOLVE_AFTER seconds, so a
               number that wobbles around a threshold is one alert, not twenty
  severity     only warning and critical can send email; info is for the page

THE ALERT TABLE IS THE QUEUE. Email is owed, not fired (the same pattern as the ping monitor): an opened alert has
notified_open_at NULL until its email goes out; a failed send is retried every five minutes for up to a day. A recovery
email is owed only if the opening email was sent. If three or more alerts of one kind are owed at once, they go as one
digest, so a cluster-wide outage is one email, not sixteen.

WHAT IS NOT ALERTED, ON PURPOSE
  * disk findings (orphan files, hidden checkpoint chains) for a cluster whose nodes are not all polled and inventoried:
    the disks of VMs the appliance cannot see would all look orphaned. See queries.coverage().
  * collector failures for a node that is unreachable: the unreachable-node alert already says it.
  * a cluster node reported Down while the appliance also cannot reach it: one alert (node unreachable), not two.
"""
import json
from dataclasses import dataclass, field

from uapp.plugins.hyperv_dashboard import fmt, queries

RESOLVE_AFTER = 60
RETRY_SECONDS = 300
EXPIRE_SECONDS = 86400
DIGEST_MIN = 3
FRESH_STAT_SECONDS = 7200
SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}


@dataclass
class Cond:
    rule: str
    event: str                 # the manifest event an email for this alert uses
    etype: str
    eid: str
    severity: str
    label: str                 # short name of the thing, for the subject line
    message: str
    cluster_id: str = None
    for_s: int = 0
    details: dict = field(default_factory=dict)

    @property
    def key(self) -> tuple:
        return (self.rule, self.etype, self.eid)


def _health_severity(health) -> str:
    return "critical" if (health or "").lower() == "unhealthy" else "warning"


# ------------------------------------------------------------------ the rules
def rule_node_unreachable(conn, now, cfg):
    for r in conn.execute("SELECT ns.node, ns.host_id, ns.last_ok, ns.last_contact, ns.fail_count, ns.last_error, ns.error_kind, h.name AS host_name, h.cluster_id "
                          "FROM node_status ns LEFT JOIN host h ON h.host_id = ns.host_id WHERE ns.reachable=0 AND ns.checked=1"):
        last = max(r["last_ok"] or 0, r["last_contact"] or 0) or None                 # the node replying, even with an error, counts as answering
        down = (now - last >= cfg["node_down_seconds"]) if last else r["fail_count"] >= 3
        if not down:
            continue
        name = r["host_name"] or r["node"]
        since = f" (last answered {fmt.ago(last, now)})" if last else ""
        yield Cond("node_unreachable", "node_unreachable", "host", r["host_id"] or r["node"], "critical", name,
                   f"{name} is not answering{since}: {r['last_error'] or 'no details'}", r["cluster_id"],
                   details={"node": r["node"], "kind": r["error_kind"]})


def rule_cluster_nodes(conn, now, cfg, unreachable: set):
    for r in conn.execute("SELECT h.host_id, h.name, h.node_state, h.drain_status, h.cluster_id FROM host h JOIN cluster c ON c.cluster_id=h.cluster_id "
                          "WHERE c.is_clustered=1 AND h.node_state IS NOT NULL AND h.node_state NOT IN ('Up', 'Joining')"):
        if r["host_id"] in unreachable:
            continue
        paused = r["node_state"] == "Paused"
        drain = f", drain {r['drain_status']}" if r["drain_status"] else ""
        yield Cond("cluster_node", "cluster_problem", "host", r["host_id"], "info" if paused else "critical", r["name"],
                   f"The cluster reports {r['name']} as {r['node_state']}{drain}" + (" (maintenance)." if paused else "."),
                   r["cluster_id"], for_s=0 if paused else 60)


def rule_vms(conn, now, cfg):
    for v in conn.execute("SELECT v.vm_id, v.name, v.state, v.health, v.cluster_group_state, v.cluster_id, h.name AS host "
                          "FROM vm v LEFT JOIN host h ON h.host_id=v.host_id WHERE v.removed_at IS NULL"):
        host = v["host"] or "an unknown host"
        if v["health"] == "Critical" or "Critical" in (v["state"] or ""):
            yield Cond("vm_critical", "vm_problem", "vm", v["vm_id"], "critical", v["name"],
                       f"VM {v['name']} on {host} is in state {v['state']}.", v["cluster_id"], for_s=120)
        if v["cluster_group_state"] in ("Failed", "PartialOnline"):
            yield Cond("vm_group", "vm_problem", "vm", v["vm_id"], "critical" if v["cluster_group_state"] == "Failed" else "warning", v["name"],
                       f"The cluster reports VM {v['name']} as {v['cluster_group_state']}.", v["cluster_id"], for_s=300)


def rule_csvs(conn, now, cfg):
    for c in conn.execute("SELECT x.csv_id, x.cluster_id, x.name, x.path, x.state, x.io_mode, x.redirected_reason, x.maintenance_mode, x.size_bytes, "
                          "x.free_bytes, x.backing_type, h.name AS owner_name FROM csv x LEFT JOIN host h ON h.host_id=x.owner_host_id"):
        label = queries.csv_name(dict(c))
        if c["size_bytes"] and c["free_bytes"] is not None:
            free = 100.0 * c["free_bytes"] / c["size_bytes"]
            if free < cfg["csv_warn_pct"]:
                crit = free < cfg["csv_crit_pct"]
                yield Cond("csv_space", "capacity", "csv", c["csv_id"], "critical" if crit else "warning", label,
                           f"Volume {label} has {free:.1f}% free ({fmt.bytes_(c['free_bytes'])} of {fmt.bytes_(c['size_bytes'])}).",
                           c["cluster_id"], for_s=300, details={"free_pct": round(free, 2)})
        if c["state"] and c["state"] != "Online":
            yield Cond("csv_state", "cluster_problem", "csv", c["csv_id"], "critical", label,
                       f"Volume {label} is {c['state']}.", c["cluster_id"], for_s=60)
        if c["io_mode"] and c["io_mode"] != "Direct" and not c["maintenance_mode"]:
            why = f" ({c['redirected_reason']})" if c["redirected_reason"] else ""
            yield Cond("csv_redirected", "cluster_problem", "csv", c["csv_id"], "warning", label,
                       f"Volume {label} is in {c['io_mode']} I/O mode{why}. Redirected I/O is slower and is normal only briefly "
                       "(for example during a backup).", c["cluster_id"], for_s=cfg["redirected_minutes"] * 60)


def rule_storage(conn, now, cfg):
    for p in conn.execute("SELECT pool_id, cluster_id, name, health, operational FROM storage_pool WHERE health IS NOT NULL AND health <> 'Healthy'"):
        yield Cond("pool_health", "storage_health", "pool", p["pool_id"], _health_severity(p["health"]), f"Pool {p['name']}",
                   f"Storage pool {p['name']} is {p['health']} ({p['operational'] or 'no status'}).", p["cluster_id"], for_s=120)
    for v in conn.execute("SELECT v.virtual_disk_id, v.name, v.health, v.operational, v.resiliency, p.cluster_id FROM virtual_disk v "
                          "JOIN storage_pool p ON p.pool_id=v.pool_id WHERE v.health IS NOT NULL AND v.health <> 'Healthy'"):
        yield Cond("vdisk_health", "storage_health", "vdisk", v["virtual_disk_id"], _health_severity(v["health"]), f"Virtual disk {v['name']}",
                   f"Virtual disk {v['name']} ({v['resiliency'] or 'unknown resiliency'}) is {v['health']} ({v['operational'] or 'no status'}).",
                   v["cluster_id"], for_s=120)
    for d in conn.execute("SELECT d.disk_id, d.cluster_id, d.friendly_name, d.serial, d.health, d.operational, d.wear_pct, h.name AS host "
                          "FROM physical_disk d LEFT JOIN host h ON h.host_id=d.host_id"):
        who = f"{d['friendly_name'] or 'Disk'} ({d['serial'] or 'no serial'}) on {d['host'] or 'an unknown host'}"
        if d["health"] and d["health"] != "Healthy":
            yield Cond("pdisk_health", "storage_health", "pdisk", d["disk_id"], _health_severity(d["health"]), who,
                       f"Physical disk {who} is {d['health']} ({d['operational'] or 'no status'}).", d["cluster_id"], for_s=120)
        if d["wear_pct"] is not None and d["wear_pct"] >= cfg["wear_pct"]:
            yield Cond("pdisk_wear", "storage_health", "pdisk", d["disk_id"], "warning", who,
                       f"Physical disk {who} reports {d['wear_pct']}% of its rated wear used.", d["cluster_id"], for_s=3600)


def rule_collectors(conn, now, cfg):
    for s in conn.execute("SELECT s.node, s.collector, s.target, s.fail_streak, s.last_error, s.last_ok, s.error_kind FROM collector_stat s "
                          "JOIN node_status ns ON ns.node=s.node WHERE ns.reachable=1 AND s.fail_streak >= 3 AND s.last_start >= ?",
                          (now - FRESH_STAT_SECONDS,)):
        if s["last_ok"] and now - s["last_ok"] < 300:
            continue
        what = f"{s['collector']}{' ' + s['target'] if s['target'] else ''} on {s['node']}"
        yield Cond("collector_failing", "collector_failing", "collector", f"{s['node']}/{s['collector']}/{s['target']}", "warning", what,
                   f"{what} has failed {s['fail_streak']} times in a row: {s['last_error'] or 'no details'}", None,
                   details={"kind": s["error_kind"]})


def rule_findings(conn, now, cfg):
    for_s = cfg["finding_hours"] * 3600
    complete = {r["cluster_id"] for r in conn.execute("SELECT cluster_id FROM cluster") if queries.coverage(conn, r["cluster_id"])[0]}
    for h in conn.execute("SELECT h.vm_id, h.name, h.diff_files, v.cluster_id FROM v_hidden_chain h JOIN vm v ON v.vm_id=h.vm_id WHERE v.removed_at IS NULL"):
        if h["cluster_id"] in complete:
            yield Cond("hidden_chain", "findings", "vm", h["vm_id"], "warning", h["name"],
                       f"VM {h['name']} has {h['diff_files']} differencing disk file(s) in its chain but no checkpoints. That is usually the "
                       "leftover of a failed or incomplete checkpoint merge (a backup that did not clean up).", h["cluster_id"], for_s=for_s)
    for rule, view, what in (("orphan_vhd", "v_orphan_vhd", "disk file(s) not attached to any VM"),
                             ("orphan_cbt", "v_orphan_cbt", "change-tracking file(s) whose disk is gone")):
        for r in conn.execute(f"SELECT o.csv_id, c.cluster_id, c.name, c.path, c.backing_type, h.name AS owner_name, COUNT(*) AS n, "
                              f"COALESCE(SUM(o.file_size_bytes), 0) AS bytes FROM {view} o JOIN csv c ON c.csv_id=o.csv_id "
                              "LEFT JOIN host h ON h.host_id=c.owner_host_id GROUP BY o.csv_id"):
            if r["cluster_id"] not in complete:
                continue
            label = queries.csv_name(dict(r))
            paths = [x["path"] for x in conn.execute(f"SELECT path FROM {view} WHERE csv_id=? ORDER BY file_size_bytes DESC LIMIT 50", (r["csv_id"],))]
            yield Cond(rule, "findings", "csv", r["csv_id"], "info", label,
                       f"Volume {label} has {r['n']} {what} ({fmt.bytes_(r['bytes'])}).", r["cluster_id"], for_s=for_s, details={"paths": paths})
    for s in conn.execute("SELECT s.vm_id, s.name, s.csv_count, v.cluster_id FROM v_vm_split_storage s JOIN vm v ON v.vm_id=s.vm_id WHERE v.removed_at IS NULL"):
        if s["cluster_id"] in complete:
            yield Cond("split_storage", "findings", "vm", s["vm_id"], "info", s["name"],
                       f"VM {s['name']} keeps its files on {s['csv_count']} different volumes.", s["cluster_id"], for_s=for_s)


def evaluate(conn, now: int, cfg: dict) -> list:
    """Every condition that is true right now."""
    conds = list(rule_node_unreachable(conn, now, cfg))
    unreachable = {c.eid for c in conds}
    conds += list(rule_cluster_nodes(conn, now, cfg, unreachable))
    for rule in (rule_vms, rule_csvs, rule_storage, rule_collectors, rule_findings):
        conds += list(rule(conn, now, cfg))
    return conds


# ------------------------------------------------------------------ lifecycle
def apply(conn, conds: list, now: int) -> dict:
    """Open, update and resolve alerts so they match `conds`. One transaction. Returns {'opened': n, 'resolved': n}."""
    present = {c.key: c for c in conds}
    opened = resolved = 0
    conn.execute("BEGIN IMMEDIATE")
    try:
        since = {(r["rule_key"], r["entity_type"], r["entity_id"]): r["since"] for r in conn.execute("SELECT * FROM alert_condition")}
        for k in present:
            if k not in since:
                conn.execute("INSERT INTO alert_condition (rule_key, entity_type, entity_id, since) VALUES (?, ?, ?, ?)", (*k, now))
                since[k] = now
        for k in [k for k in since if k not in present]:
            conn.execute("DELETE FROM alert_condition WHERE rule_key=? AND entity_type=? AND entity_id=?", k)
        open_alerts = {(r["rule_key"], r["entity_type"], r["entity_id"]): r for r in conn.execute("SELECT * FROM alert WHERE resolved_at IS NULL")}
        for k, c in present.items():
            if now - since[k] < c.for_s:
                continue
            old = open_alerts.get(k)
            details = json.dumps(c.details) if c.details else None
            if old is None:
                conn.execute("INSERT INTO alert (cluster_id, entity_type, entity_id, rule_key, severity, message, details_json, first_seen, last_seen, "
                             "event, label, notify_next) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (c.cluster_id, c.etype, c.eid, c.rule, c.severity, c.message[:600], details, now, now, c.event, c.label[:200], now))
                opened += 1
            else:
                bump = SEVERITY_RANK[c.severity] > SEVERITY_RANK.get(old["severity"], 0)
                conn.execute("UPDATE alert SET severity=?, message=?, details_json=?, last_seen=?, label=?" + (", notified_open_at=NULL, notify_next=?" if bump else "")
                             + " WHERE alert_id=?", (c.severity, c.message[:600], details, now, c.label[:200], *((now,) if bump else ()), old["alert_id"]))
        for k, a in open_alerts.items():
            if k not in present and now - (a["last_seen"] or 0) >= RESOLVE_AFTER:
                conn.execute("UPDATE alert SET resolved_at=? WHERE alert_id=?", (now, a["alert_id"]))
                resolved += 1
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return {"opened": opened, "resolved": resolved}


def acknowledge(conn, alert_id: int, who: str, now: int) -> bool:
    return conn.execute("UPDATE alert SET acknowledged=1, ack_by=?, ack_at=? WHERE alert_id=? AND resolved_at IS NULL",
                        ((who or "")[:60], now, int(alert_id))).rowcount > 0


# ------------------------------------------------------------------ owed email
def _lines(rows, resolved: bool = False) -> str:
    out = []
    for a in rows:
        if resolved:
            out.append(f"- {a['label']}: cleared after {fmt.duration(a['resolved_at'] - a['first_seen'])}. Was: {a['message']}")
        else:
            out.append(f"- [{a['severity']}] {a['label']}: {a['message']}")
    return "\n".join(out)


def _send_group(conn, notify, event: str, rows: list, now: int, *, resolved: bool, id_col: str) -> list:
    """Send one email (or one digest) for rows that share an event. Returns [(label, event, outcome)]."""
    if len(rows) >= DIGEST_MIN:
        ok = bool(notify(event, f"{len(rows)} alerts", f"{len(rows)} Hyper-V alerts:\n" + _lines(rows, resolved)))
    else:
        ok = all(bool(notify(event, a["label"] or a["entity_id"], _lines([a], resolved))) for a in rows)
    out = []
    for a in rows:
        if ok:
            conn.execute(f"UPDATE alert SET {id_col}=?, notify_next=NULL WHERE alert_id=?", (now, a["alert_id"]))
            out.append((a["label"], event, "sent"))
        elif now - (a["first_seen"] if not resolved else a["resolved_at"]) > EXPIRE_SECONDS:
            conn.execute(f"UPDATE alert SET {id_col}=? WHERE alert_id=?", (0 if not resolved else now, a["alert_id"]))
            out.append((a["label"], event, "expired"))
        else:
            conn.execute("UPDATE alert SET notify_next=? WHERE alert_id=?", (now + RETRY_SECONDS, a["alert_id"]))
            out.append((a["label"], event, "retry"))
    return out


def deliver(conn, notify, enabled, now: int) -> list:
    """Send the emails that are owed. notify(event, key, detail) -> bool is ctx.notify; enabled(event) says whether the
    operator wants that kind of email (an event that is off is marked handled, not retried forever)."""
    out = []
    owed = conn.execute("SELECT * FROM alert WHERE resolved_at IS NULL AND notified_open_at IS NULL AND (notify_next IS NULL OR notify_next <= ?) "
                        "ORDER BY alert_id", (now,)).fetchall()
    by_event = {}
    for a in owed:
        if a["severity"] == "info" or not enabled(a["event"]):
            conn.execute("UPDATE alert SET notified_open_at=0, notify_next=NULL WHERE alert_id=?", (a["alert_id"],))      # handled: nothing to send
            continue
        by_event.setdefault(a["event"], []).append(a)
    for event, rows in by_event.items():
        out += _send_group(conn, notify, event, rows, now, resolved=False, id_col="notified_open_at")
    done = conn.execute("SELECT * FROM alert WHERE resolved_at IS NOT NULL AND notified_open_at > 0 AND notified_resolved_at IS NULL "
                        "AND (notify_next IS NULL OR notify_next <= ?) ORDER BY alert_id", (now,)).fetchall()
    if done and not enabled("resolved"):
        conn.execute("UPDATE alert SET notified_resolved_at=? WHERE resolved_at IS NOT NULL AND notified_open_at > 0 AND notified_resolved_at IS NULL", (now,))
    elif done:
        out += _send_group(conn, notify, "resolved", done, now, resolved=True, id_col="notified_resolved_at")
    return out


def settings_enabled(plugin_id: str = "hyperv-dashboard"):
    """enabled(event) for the real appliance: is email on, and is this event ticked on the Notifications page?"""
    from uapp.core import notifications

    def enabled(event: str) -> bool:
        try:
            s = notifications.load_settings()
            return bool(s["enabled"] and s["events"].get(f"{plugin_id}.{event}"))
        except Exception:  # noqa: BLE001 - an unreadable settings file means "do not send", never "crash the collector"
            return False
    return enabled
