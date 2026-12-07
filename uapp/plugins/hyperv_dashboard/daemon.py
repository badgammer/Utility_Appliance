"""
`uapp-plugin-hyperv-dashboard-collector.service` runs `serve` below: the collector runtime (collector.py) in the
foreground until it receives SIGTERM.

It idles, and says why in its heartbeat, when it has nothing to do yet (no nodes listed, or no connect account): a service
that exited instead would be restarted by systemd in a loop. It re-reads its settings whenever the file changes, so
adding a node or changing an interval from the web page takes effect within a couple of seconds with no restart.

Nothing here needs root and nothing here listens on a port: the collector only makes outbound connections.
"""
import logging
import os
import signal
import socket
import sys
import threading
import time

from uapp.core import paths
from uapp.plugins.hyperv_dashboard import alerts, collector, config, transport
from uapp.plugins.hyperv_dashboard import db as hvdb

log = logging.getLogger("hyperv-dashboard")
HEARTBEAT_EVERY = 10.0


def _stat(path: str):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def attach_log(ctx) -> None:
    path = paths.plugin_log(ctx.id)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fh = logging.FileHandler(path)
        fh.setFormatter(logging.Formatter("%(asctime)s hyperv-dashboard %(levelname)s %(message)s"))
        log.addHandler(fh)
    except OSError:
        pass
    log.setLevel(logging.INFO)
    if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler) for h in log.handlers):
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(logging.Formatter("hyperv-dashboard %(levelname)s %(message)s"))
        log.addHandler(sh)


def serve(ctx, argv: list) -> int:
    if os.geteuid() == 0:
        print("The collector must not run as root (its unit runs it as the service account).", file=sys.stderr)
        return 1
    attach_log(ctx)
    try:
        conn = hvdb.connect(ctx)
    except hvdb.HvError as exc:
        log.error("%s", exc)
        return 1
    cfg = config.load(ctx)
    rt = collector.Runtime(ctx, conn, cfg, transport.make_transport, notify=ctx.notify, enabled=alerts.settings_enabled())
    rt.start_mailer()
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    problem = config.ready(cfg)
    log.info("collector started: %d node(s)%s", len(cfg["nodes"]), f"; idle: {problem}" if problem else "")
    started, cfg_sig, next_beat = time.time(), _stat(ctx.config_path()), 0.0
    try:
        while not stop.wait(1.0):
            now = time.time()
            sig = _stat(ctx.config_path())
            if sig != cfg_sig:
                cfg_sig = sig
                cfg = config.load(ctx)
                rt.reload(cfg)
                problem = config.ready(cfg)
                log.info("settings reloaded: %d node(s)%s", len(cfg["nodes"]), f"; idle: {problem}" if problem else "")
            if not problem:
                rt.tick(now)
            else:
                rt.housekeeping(now)               # keep alerts and history tidy even while there is nothing to poll
            if now >= next_beat:
                next_beat = now + HEARTBEAT_EVERY
                try:
                    hvdb.write_heartbeat(conn, {"ts": now, "pid": os.getpid(), "started": started, "host": socket.gethostname(),
                                                "problem": problem, "nodes": len(cfg["nodes"]), **rt.status()})
                except Exception as exc:  # noqa: BLE001
                    log.error("heartbeat failed: %s", exc)
    finally:
        log.info("stopping")
        rt.shutdown()
        conn.close()
        log.info("stopped")
    return 0
