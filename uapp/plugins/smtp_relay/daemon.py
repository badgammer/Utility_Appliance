"""
`uapp-plugin-smtp-relay-daemon.service` runs `serve` below: the SMTP listener and the delivery loop in one process.

  main thread      waits for SIGTERM, then shuts down in order (stop listening, finish the item in flight, close)
  listener         aiosmtpd in its own thread (smtpd.py); settings are read live through Watcher.current
  delivery thread  takes queued items out and sends them (delivery.py), with its own database connection
  housekeeping     every second: pick up a changed config, a changed Microsoft 365 secret or a renewed web
                   certificate; write a heartbeat for the status page; once an hour, prune old records

Nothing here needs root. Port 25 is below 1024, so the generated unit gives the daemon exactly one capability,
CAP_NET_BIND_SERVICE, as an ambient capability (see uapp.core.plugin_manager.render_service_unit).
"""
import argparse
import logging
import os
import signal
import socket
import sys
import threading
import time

from uapp.core import notifications, paths, webcert
from uapp.plugins.smtp_relay import config, delivery, graph, smtpd, spool

log = logging.getLogger("smtp-relay")
HEARTBEAT_EVERY = 10.0
PRUNE_EVERY = 3600.0
DEFAULT_PORT = 25


def _stat(path: str):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


class Watcher:
    """The current settings, refreshed when the files behind them change. `current` is replaced as a whole, so a reader
    never sees a half-updated state."""

    def __init__(self, ctx):
        self.ctx = ctx
        self._sigs = None
        self._m365 = {}
        self.creds_version = 0              # bumped when the Microsoft 365 credentials change
        self.current = smtpd.Runtime(cfg=dict(config.DEFAULTS), problem="starting")
        self.refresh(force=True)

    def _signature(self):
        return (_stat(self.ctx.config_path()), _stat(paths.core_config()))

    def refresh(self, force: bool = False) -> bool:
        sig = self._signature()
        if not force and sig == self._sigs:
            return False
        self._sigs = sig
        cfg = config.load(self.ctx)
        try:
            core = notifications.load_settings()
        except Exception as exc:  # noqa: BLE001 - an unreadable core.yaml must not take the relay down
            log.error("cannot read the appliance email settings: %s", exc)
            core = notifications.default_settings()
        m = core.get("m365") or {}
        creds = {"tenant_id": (m.get("tenant_id") or "").strip(), "client_id": (m.get("client_id") or "").strip(),
                 "client_secret": m.get("client_secret") or ""}
        if creds != self._m365:
            self._m365 = creds
            self.creds_version += 1
        own = cfg["default_sender"] or (core.get("from_address") or "").strip().lower()
        own = own if config.valid_email(own) else ""
        problem = ""
        if not (self._m365["tenant_id"] and self._m365["client_id"] and self._m365["client_secret"]):
            problem = "The Microsoft 365 app credentials are not set on the Notifications page."
        elif not own:
            problem = "No sender mailbox: set the sender on the Notifications page or a default sender in the relay settings."
        self.current = smtpd.Runtime(cfg=cfg, own_mailbox=own, ready=not problem, problem=problem)
        return True

    def credentials(self) -> dict:
        return self._m365

    def cfg(self) -> dict:
        return self.current.cfg


def _attach_log(ctx) -> None:
    path = paths.plugin_log(ctx.id)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fh = logging.FileHandler(path)
        fh.setFormatter(logging.Formatter("%(asctime)s smtp-relay %(levelname)s %(message)s"))
        log.addHandler(fh)
    except OSError:
        pass
    log.setLevel(logging.INFO)
    if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler) for h in log.handlers):
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(logging.Formatter("smtp-relay %(levelname)s %(message)s"))
        log.addHandler(sh)


# Kept here as well, for callers that already import the daemon module.
write_heartbeat = spool.write_heartbeat
read_heartbeat = spool.read_heartbeat


def serve(ctx, argv: list) -> int:
    p = argparse.ArgumentParser(prog="uappctl serve smtp-relay daemon")
    p.add_argument("--port", type=int, default=int(os.environ.get("UAPP_RELAY_PORT") or DEFAULT_PORT))
    p.add_argument("--bind", default="0.0.0.0")
    args = p.parse_args(argv)
    if os.geteuid() == 0:
        print("The relay must not run as root (its unit runs it as the service account).", file=sys.stderr)
        return 1
    _attach_log(ctx)

    watcher = Watcher(ctx)
    tls_ctx = smtpd.make_tls_context(webcert.cert_path(), webcert.key_path())
    tls_sig = (_stat(webcert.cert_path()), _stat(webcert.key_path()))
    counters = smtpd.Counters()
    handler = smtpd.RelayHandler(ctx, lambda: watcher.current, counters)
    try:
        conn = spool.connect(ctx)                 # fails early, with a clear message, if the queue cannot be used
        n = spool.recover_all(conn)
        if n:
            log.warning("%d message(s) were being sent when the previous run stopped; they are queued again", n)
        ctrl = smtpd.start(handler, args.bind, args.port, tls_ctx)
    except spool.SpoolError as exc:
        log.error("%s", exc)
        return 1
    except OSError as exc:
        hint = ""
        if exc.errno == 13 and args.port < 1024:
            hint = (" The service needs CAP_NET_BIND_SERVICE to use a port below 1024: run "
                    "'sudo uappctl plugin upgrade smtp-relay' to rewrite its unit.")
        elif exc.errno == 98:
            hint = " Another program (a mail server?) is already listening on that port."
        log.error("cannot listen on %s:%d: %s.%s", args.bind, args.port, exc.strerror or exc, hint)
        return 1
    log.info("listening on %s:%d (%s); %d allowed network(s); %s", args.bind, args.port,
             "STARTTLS available" if tls_ctx else "no TLS certificate, plain SMTP only",
             len(watcher.current.cfg["allowed_networks"]),
             "ready" if watcher.current.ready else "NOT READY: " + watcher.current.problem)

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    client = graph.GraphClient(watcher.credentials)
    holder = {}                                   # the Deliverer, for the heartbeat to read (set by its own thread)

    def delivery_main() -> None:
        # A SQLite connection belongs to the thread that made it, so the delivery thread makes its own.
        dconn = spool.connect(ctx)
        try:
            holder["d"] = delivery.Deliverer(dconn, client, watcher.cfg, notify=ctx.notify, hostname=handler.hostname)
            holder["d"].run(stop)
        finally:
            dconn.close()

    dthread = threading.Thread(target=delivery_main, name="relay-delivery", daemon=True)
    dthread.start()

    started = time.time()
    next_beat = next_prune = 0.0
    code = 0
    seen_creds = watcher.creds_version
    try:
        while not stop.wait(1.0):
            now = time.time()
            if watcher.refresh():
                log.info("settings reloaded: %d allowed network(s), sender policy %s, %s",
                         len(watcher.current.cfg["allowed_networks"]), watcher.current.cfg["sender_policy"],
                         "ready" if watcher.current.ready else "NOT READY: " + watcher.current.problem)
            if watcher.creds_version != seen_creds:
                seen_creds = watcher.creds_version
                if holder.get("d") is not None:
                    holder["d"].poke()
            if tls_ctx is not None:
                sig = (_stat(webcert.cert_path()), _stat(webcert.key_path()))
                if sig != tls_sig:
                    tls_sig = sig
                    if smtpd.reload_tls(tls_ctx, webcert.cert_path(), webcert.key_path()):
                        log.info("the web certificate changed; STARTTLS now uses the new one")
            if not dthread.is_alive():
                log.error("the delivery thread died; stopping so systemd restarts the relay")
                code = 1
                break
            if now >= next_beat:
                next_beat = now + HEARTBEAT_EVERY
                d = holder.get("d")
                try:
                    write_heartbeat(conn, {
                        "ts": now, "pid": os.getpid(), "started": started, "port": args.port, "bind": args.bind,
                        "tls": tls_ctx is not None, "ready": watcher.current.ready, "problem": watcher.current.problem,
                        "auth_error": (d.auth_error if d else "") or "", "paused": bool(d and d.pause_until > now),
                        "counters": counters.snapshot(), "host": socket.gethostname()})
                except spool.SpoolError as exc:
                    log.error("heartbeat failed: %s", exc)
            if now >= next_prune:
                next_prune = now + PRUNE_EVERY
                try:
                    removed = spool.prune(conn, watcher.cfg()["keep_days"])
                    if removed:
                        log.info("pruned %d old record(s)", removed)
                except spool.SpoolError as exc:
                    log.error("pruning failed: %s", exc)
    finally:
        log.info("stopping: no longer accepting mail")
        stop.set()
        try:
            ctrl.stop()
        except Exception:  # noqa: BLE001
            pass
        dthread.join(timeout=25)
        if dthread.is_alive():
            log.warning("a delivery was still in progress at shutdown; it will be tried again at the next start")
        handler.close()
        conn.close()
        log.info("stopped")
    return code

