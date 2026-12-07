import time

from uapp.core.plugin import BasePlugin
from uapp.plugins.ping_monitor import db, engine, probes

STALE_SECONDS = 180          # three missed one-minute sweeps


class Plugin(BasePlugin):
    """No install()/upgrade() work is needed, and none must touch the database: those hooks run as root, and a
    SQLite file created by root could not be written by the sweep or the web UI (see db.py). The database is created
    on first use by the service account."""

    def health(self, ctx):
        try:
            conn = db.connect(ctx)
        except db.MonitorError as exc:
            return {"status": "fail", "detail": str(exc)}
        try:
            c = db.counts(conn)
            last = db.meta_get(conn, "last_sweep_at")
            err = db.meta_get(conn, "monitor_error", "")
            down = db.down_names(conn)
            ping_devices = conn.execute("SELECT COUNT(*) FROM devices WHERE enabled=1 AND check_type='ping'").fetchone()[0]
        finally:
            conn.close()
        problems = []
        if err:
            problems.append(err)
        elif ping_devices:
            ok, why = probes.icmp_permitted()
            if not ok:
                problems.append(why)
        if c["enabled"] and last is not None and time.time() - float(last) > STALE_SECONDS:
            problems.append(f"No sweep has completed for {engine.fmt_duration(time.time() - float(last))}. Is the job "
                            "worker running? (sudo uappctl jobs status)")
        if problems:
            return {"status": "fail", "detail": " ".join(problems)}
        if not c["enabled"]:
            return {"status": "warn", "detail": "No devices are being monitored yet. Add some under Monitor."}
        if last is None:
            return {"status": "warn", "detail": "Waiting for the first sweep (it runs once a minute)."}
        if c["down"]:
            more = f" and {c['down'] - len(down)} more" if c["down"] > len(down) else ""
            return {"status": "warn", "detail": f"{c['down']} device(s) down: {', '.join(down)}{more}."}
        return {"status": "ok", "detail": f"{c['up']} of {c['enabled']} device(s) up."}

    def widget(self, ctx):
        try:
            conn = db.connect(ctx)
        except db.MonitorError as exc:
            return {"title": "Monitor", "stats": [], "note": str(exc), "link": "ping_monitor.overview"}
        try:
            c = db.counts(conn)
            down = db.down_names(conn, 3)
        finally:
            conn.close()
        stats = [{"label": "Monitored", "value": c["enabled"]}, {"label": "Up", "value": c["up"]},
                 {"label": "Down", "value": c["down"]}]
        if c["unreachable"]:
            stats.append({"label": "Unreachable", "value": c["unreachable"]})
        note = ""
        if down:
            note = "Down: " + ", ".join(down) + (f" and {c['down'] - len(down)} more" if c["down"] > len(down) else "")
        elif not c["enabled"]:
            note = "Add devices to start monitoring."
        return {"title": "Monitor", "stats": stats, "note": note, "link": "ping_monitor.overview",
                "link_text": "Open monitor"}
