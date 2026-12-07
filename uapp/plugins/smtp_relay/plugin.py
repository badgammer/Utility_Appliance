
from uapp.core import plugin_manager, system
from uapp.core.plugin import BasePlugin
from uapp.plugins.smtp_relay import config, delivery, spool

STALE_HEARTBEAT = 60            # the daemon writes one every 10 seconds


class Plugin(BasePlugin):
    """No install()/upgrade() work is needed, and none must touch the database: those hooks run as root, and a SQLite
    file created by root could not be written by the daemon or the web UI (see spool.py). The daemon creates it."""

    def _unit(self, ctx) -> str:
        return plugin_manager.service_unit_name(ctx.id, "daemon")

    def health(self, ctx):
        try:
            conn = spool.connect(ctx)
        except spool.SpoolError as exc:
            return {"status": "fail", "detail": str(exc)}
        try:
            hb, st = spool.read_heartbeat(conn), spool.stats(conn)
        finally:
            conn.close()
        unit = self._unit(ctx)
        if not system.unit_active(unit):
            return {"status": "fail", "detail": f"The relay daemon is not running. Start it with: sudo systemctl start {unit} "
                    f"(why it stopped: sudo journalctl -u {unit} -n 30)."}
        if hb is None or hb["age"] > STALE_HEARTBEAT:
            if hb is None:
                return {"status": "warn", "detail": "The daemon has just started and has not reported yet."}
            return {"status": "fail", "detail": f"The daemon is running but has not reported for {int(hb['age'])} seconds."}
        if hb.get("auth_error"):
            return {"status": "fail", "detail": "Microsoft 365 rejected the relay's credentials, so mail is being held: "
                    + hb["auth_error"]}
        if not hb.get("ready"):
            return {"status": "warn", "detail": "Not accepting mail yet: " + (hb.get("problem") or "not configured") }
        cfg = config.load(ctx)
        if not cfg["allowed_networks"]:
            return {"status": "warn", "detail": "No networks are allowed to use the relay, so every client is refused. "
                    "Add your devices' networks under Settings."}
        if st["failed"]:
            return {"status": "warn", "detail": f"{st['failed']} message(s) could not be delivered. See Queue."}
        if st["oldest_age"] is not None and st["oldest_age"] >= delivery.BACKLOG_SECONDS:
            return {"status": "warn", "detail": f"{st['waiting']} message(s) are waiting; the oldest for {int(st['oldest_age'] // 60)} minutes."}
        return {"status": "ok", "detail": f"Accepting mail on port {hb.get('port')}; {st['sent_24h']} sent in the last 24 hours, "
                f"{st['waiting']} waiting."}

    def widget(self, ctx):
        try:
            conn = spool.connect(ctx)
        except spool.SpoolError as exc:
            return {"title": "Mail relay", "stats": [], "note": str(exc), "link": "smtp_relay.overview"}
        try:
            st = spool.stats(conn)
        finally:
            conn.close()
        stats = [{"label": "Waiting", "value": st["waiting"]}, {"label": "Sent (24h)", "value": st["sent_24h"]},
                 {"label": "Failed", "value": st["failed"]}]
        note = ""
        if not config.load(ctx)["allowed_networks"]:
            note = "No networks are allowed yet: add them under Settings."
        return {"title": "Mail relay", "stats": stats, "note": note, "link": "smtp_relay.overview",
                "link_text": "Open the relay"}


