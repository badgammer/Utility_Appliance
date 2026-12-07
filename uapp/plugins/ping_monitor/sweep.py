"""
`sweep`: the command the worker runs once a minute (manifest: every 60s, routine). It

  1. checks every enabled device, many at once, with a hard deadline for the whole sweep,
  2. applies the results to the database in one transaction (engine.apply_results),
  3. sends the emails that are owed (engine.deliver_alerts),
  4. does housekeeping now and then (engine.maintenance).

A CHECK THE APPLIANCE CANNOT RUN IS NOT A DEVICE OUTAGE. If the appliance is not allowed to send ICMP, or is out of
file descriptors, every result would say "failed" and every device would be reported DOWN. Results of kind "error"
(see probes.py) are therefore kept out of the state machine entirely, and the problem is reported as a monitor
problem instead (the monitor_error alert, the plugin's health, the job's exit code).

Another sweep cannot run at the same time: the queue's key ("sweep") already prevents it, and a lock file protects
against a person starting one by hand while a scheduled one is running.
"""
import argparse
import contextlib
import fcntl
import logging
import os
import queue
import sys
import threading
import time

from uapp.core import paths
from uapp.plugins.ping_monitor import config, db, engine, probes

log = logging.getLogger("ping-monitor")
ERROR_REPEAT_SECONDS = 3600


@contextlib.contextmanager
def sweep_lock(ctx):
    """Non-blocking exclusive lock; yields True if we hold it, False if another sweep does."""
    os.makedirs(ctx.var_dir, exist_ok=True)
    fd = os.open(os.path.join(ctx.var_dir, "sweep.lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def probe_all(devices: list, cfg: dict, probe_fn, *, workers: int = 48, deadline_s: float = 45.0,
              clock=time.monotonic) -> tuple:
    """Check devices concurrently. Returns ({device_id: Result}, [devices not finished before the deadline]).
    Worker threads are daemons that stop taking work at the deadline, so a probe stuck in a slow name lookup cannot
    keep the process (and the sweep job) alive."""
    todo = queue.Queue()
    for d in devices:
        todo.put(d)
    results, lock, stop = {}, threading.Lock(), threading.Event()

    def worker():
        while not stop.is_set():
            try:
                d = todo.get_nowait()
            except queue.Empty:
                return
            res = probe_fn(d, cfg)
            with lock:
                results[d["id"]] = res

    threads = [threading.Thread(target=worker, daemon=True, name="ping-probe")
               for _ in range(max(1, min(workers, len(devices))))] if devices else []
    end = clock() + deadline_s
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, end - clock()))
    stop.set()
    with lock:
        done = dict(results)
    return done, [d for d in devices if d["id"] not in done]


def run_sweep(ctx, *, notify=None, probe_fn=None, at: float = None, dry_run: bool = False,
              deadline_s: float = 45.0, workers: int = 48, alert_budget_s: float = 30.0) -> dict:
    """Do one sweep. Returns a summary dict; see the keys at the bottom. Raises db.MonitorError if the database
    cannot be used."""
    probe_fn = probe_fn or probes.probe
    conn = db.connect(ctx)
    try:
        with sweep_lock(ctx) as held:
            if not held and not dry_run:
                return {"skipped_lock": True, "checked": 0, "up": 0, "down": 0, "transitions": [], "alerts": [],
                        "errors": [], "not_finished": 0, "exit_code": 0, "seconds": 0.0, "rows": []}
            return _sweep(ctx, conn, notify, probe_fn, at, dry_run, deadline_s, workers, alert_budget_s)
    finally:
        conn.close()


def _sweep(ctx, conn, notify, probe_fn, at, dry_run, deadline_s, workers, alert_budget_s) -> dict:
    started = time.monotonic()
    cfg = config.load(ctx)
    devices = [d for d in db.list_devices(conn) if d["enabled"]]
    results, unfinished = probe_all(devices, cfg, probe_fn, workers=workers, deadline_s=deadline_s)
    by_id = {d["id"]: d for d in devices}
    errors = {}                                          # message -> [device names]
    judged = {}
    for did, res in results.items():
        if res.kind == "error":
            errors.setdefault(res.error, []).append(by_id[did]["name"])
        else:
            judged[did] = res
    summary = {"skipped_lock": False, "checked": len(results), "up": sum(1 for r in judged.values() if r.ok),
               "down": sum(1 for r in judged.values() if not r.ok), "not_finished": len(unfinished),
               "errors": [(msg, sorted(names)) for msg, names in sorted(errors.items())],
               "transitions": [], "alerts": [], "exit_code": 0, "seconds": 0.0,
               "rows": [(by_id[i]["name"], r) for i, r in sorted(results.items(), key=lambda kv: by_id[kv[0]]["name"].lower())]}
    if dry_run:
        summary["seconds"] = round(time.monotonic() - started, 2)
        return summary

    at = at if at is not None else time.time()
    summary["transitions"] = engine.apply_results(conn, judged, cfg, at)
    if notify is not None:
        summary["alerts"] = engine.deliver_alerts(conn, notify, at, budget_s=alert_budget_s)
    engine.maintenance(conn, cfg, at)
    summary["exit_code"] = _record_errors(conn, summary["errors"], notify, at)
    summary["seconds"] = round(time.monotonic() - started, 2)
    db.meta_set(conn, "last_sweep_at", at)
    db.meta_set(conn, "last_sweep_seconds", summary["seconds"])
    db.meta_set(conn, "last_sweep_devices", len(devices))
    db.meta_set(conn, "last_sweep_not_finished", len(unfinished))
    for _did, name, old, new in summary["transitions"]:
        log.warning("%s: %s -> %s", name, old, new)
    return summary


def _record_errors(conn, errors: list, notify, at: float) -> int:
    """Remember a monitor-side problem for health(), and decide whether THIS sweep should fail its job (and send the
    monitor_error alert). That happens when the problem is new or changed, then at most once an hour, so a permanent
    problem is not 1440 failed jobs a day."""
    if not errors:
        db.meta_set(conn, "monitor_error", "")
        db.meta_set(conn, "monitor_error_fp", "")
        return 0
    text = " | ".join(f"{msg} (affects {len(names)} device(s))" for msg, names in errors)
    db.meta_set(conn, "monitor_error", text)
    fp = "|".join(msg for msg, _ in errors)
    last_fp = db.meta_get(conn, "monitor_error_fp", "")
    last_at = float(db.meta_get(conn, "monitor_error_at", 0) or 0)
    if fp == last_fp and at - last_at < ERROR_REPEAT_SECONDS:
        return 0
    db.meta_set(conn, "monitor_error_fp", fp)
    db.meta_set(conn, "monitor_error_at", at)
    if notify is not None:
        try:
            notify("monitor_error", "ping-monitor", text)
        except Exception:  # noqa: BLE001
            pass
    return 1


# ------------------------------------------------------------------ commands

def _attach_plugin_log(ctx) -> None:
    """State changes and problems go to the plugin's own log (Logs page > ping-monitor); a quiet sweep writes nothing."""
    path = paths.plugin_log(ctx.id)
    if any(getattr(h, "baseFilename", None) == os.path.abspath(path) for h in log.handlers):
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fh = logging.FileHandler(path)
        fh.setFormatter(logging.Formatter("%(asctime)s ping-monitor %(levelname)s %(message)s"))
        log.addHandler(fh)
        log.setLevel(logging.INFO)
    except OSError:
        pass


def _guard_root() -> bool:
    from uapp.core import system
    return os.geteuid() == 0 and not system.simulated()


def command(ctx, argv: list) -> int:
    """`uappctl run ping-monitor sweep [--dry-run]` (also what the worker runs for the timer's job)."""
    p = argparse.ArgumentParser(prog="uappctl run ping-monitor sweep")
    p.add_argument("--dry-run", action="store_true", help="Check every device and print the results; change nothing, send nothing")
    args = p.parse_args(argv)
    if _guard_root():
        print("Run this as the service account (sudo -u uapp uappctl run ping-monitor sweep), or queue it with "
              "sudo uappctl jobs enqueue ping-monitor sweep.", file=sys.stderr)
        return 2
    _attach_plugin_log(ctx)
    try:
        s = run_sweep(ctx, notify=None if args.dry_run else ctx.notify, dry_run=args.dry_run)
    except db.MonitorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if s["skipped_lock"]:
        print("Another sweep is already running; nothing to do.")
        return 0
    if args.dry_run:
        for name, r in s["rows"]:
            print(f"  {name:<30} {'up' if r.ok else 'DOWN' if r.kind == 'fail' else 'ERROR':<6} "
                  f"{(str(r.rtt_ms) + ' ms') if r.rtt_ms is not None else r.error}")
    print(f"sweep: {s['checked']} checked, {s['up']} answering, {s['down']} not answering in {s['seconds']}s"
          + (f", {s['not_finished']} not finished before the deadline" if s["not_finished"] else "")
          + (" (dry run: nothing saved or sent)" if args.dry_run else ""))
    for did, name, old, new in s["transitions"]:
        print(f"  {name}: {old} -> {new}")
    for name, event, outcome in s["alerts"]:
        print(f"  alert {event} for {name}: {outcome}")
    for msg, names in s["errors"]:
        print(f"MONITOR PROBLEM ({len(names)} device(s)): {msg}", file=sys.stderr)
    return s["exit_code"]


def status_command(ctx, argv: list) -> int:
    """`uappctl run ping-monitor status`: every device and its state."""
    if _guard_root():
        print("Run this as the service account: sudo -u uapp uappctl run ping-monitor status", file=sys.stderr)
        return 2
    try:
        conn = db.connect(ctx)
    except db.MonitorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    try:
        devs = db.list_devices(conn)
        last = db.meta_get(conn, "last_sweep_at")
        err = db.meta_get(conn, "monitor_error", "")
    finally:
        conn.close()
    if not devs:
        print("No devices configured yet. Add some in the web UI: Monitor > Add device (or Bulk add).")
    else:
        print(f"{'DEVICE':<28} {'STATE':<12} {'FOR':<9} {'CHECK':<14} {'LAST':<10} HOST")
        t = time.time()
        for d in devs:
            state = "paused" if not d["enabled"] else d["state"]
            held = engine.fmt_duration(t - d["since"]) if d["since"] and d["enabled"] else "-"
            rtt = f"{d['last_rtt_ms']:.1f} ms" if d["last_rtt_ms"] is not None else "-"
            check = f"tcp/{d['port']}" if d["check_type"] == "tcp" else "ping"
            print(f"{d['name'][:28]:<28} {state:<12} {held:<9} {check:<14} {rtt:<10} {d['host']}"
                  + (f"   (parent {d['parent_name']})" if d["parent_name"] else ""))
    print(f"Last sweep: {engine.fmt_duration(time.time() - float(last)) + ' ago' if last else 'never'}")
    if err:
        print(f"MONITOR PROBLEM: {err}")
    return 0
