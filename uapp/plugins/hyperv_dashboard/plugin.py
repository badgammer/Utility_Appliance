from uapp.core import plugin_manager, system
from uapp.core.plugin import BasePlugin
from uapp.plugins.hyperv_dashboard import config, db, fmt, queries

STALE_HEARTBEAT = 60            # the collector writes one every 10 seconds
UNIT_PLUGIN, UNIT_SERVICE = "hyperv-dashboard", "collector"


class Plugin(BasePlugin):
    """No install()/upgrade() work is needed, and none must touch the database: those hooks run as root, and a SQLite
    file created by root could not be written by the collector or the web UI (see db.py). The database is created on
    first use by the service account. pypsrp is installed by `plugin enable` from the manifest's requirements."""

    def health(self, ctx):
        unit = plugin_manager.service_unit_name(UNIT_PLUGIN, UNIT_SERVICE)
        if not system.unit_active(unit):
            return {"status": "fail", "detail": f"The collector service is not running. Start it with: sudo systemctl start {unit}"}
        try:
            conn = db.connect(ctx)
        except db.HvError as exc:
            return {"status": "fail", "detail": str(exc)}
        try:
            hb = db.read_heartbeat(conn)
            t = queries.totals(conn)
            cfg = config.load(ctx)
            listed = queries.nodes(conn, cfg["nodes"])
            down = [r for r in listed if r["attention"]]
        finally:
            conn.close()
        if hb is None:
            return {"status": "warn", "detail": "The collector has just started and has not reported yet."}
        if hb["age"] > STALE_HEARTBEAT:
            return {"status": "fail", "detail": f"The collector has not reported for {fmt.duration(hb['age'])}. See the plugin log."}
        if hb.get("problem"):
            return {"status": "warn", "detail": hb["problem"]}
        if down:
            first = down[0]
            what = {"unreachable": "not answering", "no_data": "answering but sending no data", "degraded": "answering but with failing collectors"}[first["state"]]
            why = f" ({first['reason'][:140]})" if first["reason"] else ""
            more = f" and {len(down) - 1} more" if len(down) > 1 else ""
            return {"status": "warn", "detail": f"{len(down)} of {len(cfg['nodes'])} node(s) need attention: {first['host_name'] or first['node']} {what}{why}{more}."}
        bad = t["alerts"]["critical"]
        if bad:
            return {"status": "warn", "detail": f"{bad} critical alert(s) open."}
        return {"status": "ok", "detail": f"{len(cfg['nodes'])} node(s) answering, {t['vms_running']} of {t['vms']} VM(s) running."}

    def widget(self, ctx):
        try:
            conn = db.connect(ctx)
        except db.HvError as exc:
            return {"title": "Hyper-V", "stats": [], "note": str(exc), "link": "hyperv_dashboard.overview"}
        try:
            t = queries.totals(conn)
            hosts = queries.hosts(conn)
            cfg = config.load(ctx)
        finally:
            conn.close()
        problem = config.ready(cfg)
        stats = [{"label": "Hosts up", "value": f"{sum(1 for h in hosts if h['status'] == 'up')}/{len(hosts)}"},
                 {"label": "VMs running", "value": f"{t['vms_running']}/{t['vms']}"},
                 {"label": "Alerts", "value": t["alerts"]["critical"] + t["alerts"]["warning"]}]
        note = problem or (f"Fullest volume: {fmt.pct(100 - t['worst_free_pct'])} used." if t["worst_free_pct"] is not None else "")
        return {"title": "Hyper-V", "stats": stats, "note": note, "link": "hyperv_dashboard.overview", "link_text": "Open dashboard"}
