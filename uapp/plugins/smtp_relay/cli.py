"""`uappctl run smtp-relay <command>`: look at and manage the relay from the console. They run as the service account
(manifest run_as: service), because the queue database must never be created by root."""
import argparse
import os
import sys
import time

from uapp.core import system
from uapp.plugins.smtp_relay import actions, config, spool


def _refuse_root() -> bool:
    if os.geteuid() == 0 and not system.simulated():
        print("Run this through uappctl (it switches to the service account): sudo uappctl run smtp-relay <command>",
              file=sys.stderr)
        return True
    return False


def _age(seconds) -> str:
    s = int(max(0, seconds))
    if s < 90:
        return f"{s}s"
    if s < 5400:
        return f"{s // 60}m"
    if s < 172800:
        return f"{s // 3600}h"
    return f"{s // 86400}d"


def _conn(ctx):
    try:
        return spool.connect(ctx), None
    except spool.SpoolError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None, 1


def status(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    conn, bad = _conn(ctx)
    if bad:
        return bad
    try:
        hb = spool.read_heartbeat(conn)
        st = spool.stats(conn)
        cfg = config.load(ctx)
    finally:
        conn.close()
    unit = f"uapp-plugin-{ctx.id}-daemon.service"
    active = system.unit_active(unit)
    print(f"Daemon:   {'running' if active else 'NOT RUNNING'} ({unit})"
          + (f", last heartbeat {_age(hb['age'])} ago, listening on {hb['bind']}:{hb['port']}"
             f"{', STARTTLS available' if hb.get('tls') else ''}" if hb else ", no heartbeat yet"))
    if hb and not hb.get("ready"):
        print(f"NOT READY: {hb.get('problem')}")
    if hb and hb.get("auth_error"):
        print(f"MICROSOFT REJECTED THE CREDENTIALS: {hb['auth_error']}")
    print(f"Queue:    {st['queued']} queued, {st['sending']} sending, {st['failed']} failed; "
          f"{st['sent_24h']} sent and {st['failed_24h']} failed in the last 24 hours"
          + (f"; oldest waiting {_age(st['oldest_age'])}" if st["oldest_age"] is not None else ""))
    nets = cfg["allowed_networks"]
    print(f"Allowed networks: {', '.join(nets) if nets else 'NONE (every client is refused until you add some)'}")
    print(f"Sender policy: {cfg['sender_policy']}; allowed senders: {', '.join(cfg['allowed_senders']) or '(only the relay mailbox)'}")
    if hb:
        c = hb.get("counters") or {}
        refused = sum((c.get("refused") or {}).values())
        print(f"Since the daemon started: {c.get('accepted', 0)} accepted, {refused} refused"
              + (f" ({', '.join(f'{k}: {v}' for k, v in sorted(c['refused'].items()))})" if refused else ""))
    return 0


def queue(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    p = argparse.ArgumentParser(prog="uappctl run smtp-relay queue")
    p.add_argument("--state", choices=spool.STATES)
    p.add_argument("-n", type=int, default=30)
    args = p.parse_args(argv)
    conn, bad = _conn(ctx)
    if bad:
        return bad
    try:
        rows = spool.list_items(conn, args.state, args.n)
    finally:
        conn.close()
    if not rows:
        print("The queue is empty." if not args.state else f"No {args.state} messages.")
        return 0
    print(f"{'ID':>6} {'STATE':<8} {'AGE':>5} {'TRIES':>5}  {'FROM':<28} {'TO':<28} SUBJECT / ERROR")
    t = time.time()
    for r in rows:
        to = ", ".join(r["rcpts"])
        print(f"{r['id']:>6} {r['state']:<8} {_age(t - r['created']):>5} {r['attempts']:>5}  {r['mailbox'][:28]:<28} {to[:28]:<28} "
              f"{r['subject'][:40]}" + (f"\n{'':>7}{r['last_error'][:140]}" if r["last_error"] and r["state"] in ("failed", "queued") else ""))
    return 0


def retry(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    p = argparse.ArgumentParser(prog="uappctl run smtp-relay retry")
    p.add_argument("id", nargs="?", type=int)
    p.add_argument("--failed", action="store_true", help="retry every failed message")
    args = p.parse_args(argv)
    if args.id is None and not args.failed:
        print("Give a message id, or --failed for all of them.", file=sys.stderr)
        return 2
    conn, bad = _conn(ctx)
    if bad:
        return bad
    try:
        n = spool.retry_failed(conn, None if args.failed else args.id, config.load(ctx)["retry_hours"])
    finally:
        conn.close()
    print(f"Queued {n} message(s) again." if n else "Nothing to retry (a message can only be retried while its body is kept).")
    return 0 if n or args.failed else 1


def delete(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    p = argparse.ArgumentParser(prog="uappctl run smtp-relay delete")
    p.add_argument("id", type=int)
    args = p.parse_args(argv)
    conn, bad = _conn(ctx)
    if bad:
        return bad
    try:
        ok = spool.delete(conn, args.id)
    finally:
        conn.close()
    print(f"Deleted #{args.id}." if ok else f"No message #{args.id} that can be deleted (it may be sending right now).")
    return 0 if ok else 1


def send_test(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    p = argparse.ArgumentParser(prog="uappctl run smtp-relay send-test")
    p.add_argument("recipient")
    args = p.parse_args(argv)
    ok, msg = actions.send_test(ctx, args.recipient)
    print(msg, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1
