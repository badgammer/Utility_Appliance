"""
uappctl run hyperv-dashboard <command>: look at and exercise the collector from the console. They run as the service
account (manifest run_as: service), because the database must never be created by root.

    status              is the collector running, which nodes answer, how long each collector takes
    poll [--only ...]   run every collector once against every node, now, and print the timing of each call
    test-node <name>    one call to one node: does the sign-in work, is the endpoint there
    alerts              the open alerts
    findings            orphan disk files and hidden checkpoint chains, tab-separated

`poll` is the first thing to run on a new setup: it uses the same transport, ingest and settings as the daemon, one call
at a time, and says exactly what failed and why. Its timings also answer the open question of whether the fast tier can
really run every few seconds on your hardware.
"""
import argparse
import os
import sys
import time

from uapp.core import plugin_manager, system
from uapp.plugins.hyperv_dashboard import collector, config, fmt, queries, transport
from uapp.plugins.hyperv_dashboard import db as hvdb
from uapp.plugins.hyperv_dashboard.model import COLLECTORS

PLUGIN_ID = "hyperv-dashboard"


def _refuse_root() -> bool:
    if os.geteuid() == 0 and not system.simulated():
        print("Run this through uappctl (it switches to the service account): sudo uappctl run hyperv-dashboard <command>", file=sys.stderr)
        return True
    return False


def _open(ctx):
    try:
        return hvdb.connect(ctx), None
    except hvdb.HvError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None, 1


def status(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    conn, bad = _open(ctx)
    if bad:
        return bad
    cfg = config.load(ctx)
    try:
        hb = hvdb.read_heartbeat(conn)
        nodes = queries.nodes(conn, cfg["nodes"])
        stats = queries.collector_stats(conn)
        t = queries.totals(conn)
    finally:
        conn.close()
    unit = plugin_manager.service_unit_name(PLUGIN_ID, "collector")
    print(f"Collector: {'running' if system.unit_active(unit) else 'NOT RUNNING'} ({unit})"
          + (f", last heartbeat {fmt.duration(hb['age'])} ago" if hb else ", no heartbeat yet"))
    problem = config.ready(cfg)
    if problem:
        print(f"IDLE: {problem}")
    print(f"Data: {t['hosts']} host(s), {t['vms']} VM(s) ({t['vms_running']} running), {t['csvs']} volume(s); alerts: "
          f"{t['alerts']['critical']} critical, {t['alerts']['warning']} warning, {t['alerts']['info']} info")
    if nodes:
        print(f"\n{'NODE':<28} {'STATE':<36} {'LAST DATA':<12} WHAT IS WRONG")
        for n in nodes:
            print(f"{n['node'][:28]:<28} {n['label'].upper() if n['attention'] else n['label']:<36} {fmt.ago(n['last_ok']):<12} {n['reason'][:110]}")
    if stats:
        print(f"\n{'NODE':<20} {'COLLECTOR':<16} {'LAST':>8} {'AVG':>8} {'NODE-SIDE':>10} {'OK':>6} {'FAIL':>5}  TARGET / ERROR")
        for s in stats:
            print(f"{s['node'][:20]:<20} {s['collector']:<16} {fmt.ms(s['last_ms']):>8} {fmt.ms(s['avg_ms']):>8} {fmt.ms(s['node_ms']):>10} "
                  f"{s['ok_count']:>6} {s['fail_count']:>5}  {s['target'] or ''}{(' ' + s['last_error'][:80]) if s['last_error'] else ''}")
    return 0


def poll(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    p = argparse.ArgumentParser(prog="uappctl run hyperv-dashboard poll")
    p.add_argument("--only", help="comma-separated collectors to run: " + ", ".join(COLLECTORS))
    args = p.parse_args(argv)
    only = None
    if args.only:
        only = {x.strip() for x in args.only.split(",") if x.strip()}
        unknown = only - set(COLLECTORS)
        if unknown:
            print(f"Unknown collector(s): {', '.join(sorted(unknown))}. Choose from: {', '.join(COLLECTORS)}", file=sys.stderr)
            return 2
    cfg = config.load(ctx)
    problem = config.ready(cfg)
    if problem:
        print(problem, file=sys.stderr)
        return 1
    conn, bad = _open(ctx)
    if bad:
        return bad
    rt = collector.Runtime(ctx, conn, cfg, transport.make_transport, notify=None)
    failed = 0

    def show(res):
        nonlocal failed
        t = res.task
        what = f"{t.collector}{' ' + t.target if t.target else ''}"
        if res.ok:
            print(f"  ok      {t.node:<20} {what:<28} {fmt.ms(res.ms):>8}  (node-side {fmt.ms(res.env.get('duration_ms'))}, {res.env.get('bytes', 0) // 1024} KB)")
        else:
            failed += 1
            print(f"  FAILED  {t.node:<20} {what:<28} {fmt.ms(res.ms):>8}  [{res.error.kind}] {res.error.message}")
            if res.error.detail:
                print(f"          detail: {res.error.detail[:300]}")
    try:
        print(f"Polling {len(cfg['nodes'])} node(s) once...")
        results = rt.poll_once(only=only, progress=show)
        # A report the data layer refused is recorded as a failure too: say so.
        refused = [r for r in conn.execute("SELECT node, collector, last_error FROM collector_stat WHERE error_kind='data' AND last_start >= ?",
                                           (int(time.time()) - 120,))]
        for r in refused:
            print(f"  REFUSED {r['node']:<20} {r['collector']:<28} {r['last_error']}")
            failed += 1
        t = queries.totals(conn)
        print(f"\n{len(results)} call(s), {failed} problem(s). Now known: {t['hosts']} host(s), {t['vms']} VM(s), {t['csvs']} volume(s).")
    finally:
        rt.shutdown()
        conn.close()
    return 1 if failed else 0


def test_node(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    p = argparse.ArgumentParser(prog="uappctl run hyperv-dashboard test-node")
    p.add_argument("node", nargs="?", help="a node name (default: the first one in the list)")
    args = p.parse_args(argv)
    cfg = config.load(ctx)
    node = args.node or (cfg["nodes"][0] if cfg["nodes"] else "")
    if not node:
        print("Give a node name, or add nodes to the list first.", file=sys.stderr)
        return 2
    if not cfg["username"] or not cfg["password"]:
        print("The connect account is not set. Enter it under Nodes in the web UI.", file=sys.stderr)
        return 1
    tr = transport.make_transport(ctx, cfg)
    try:
        r = transport.test_node(tr, node)
    finally:
        tr.close()
    if r["ok"]:
        print(r["message"])
        return 0
    print(f"FAILED [{r['kind']}]: {r['message']}", file=sys.stderr)
    if r.get("detail"):
        print(f"  ({r['detail']})", file=sys.stderr)
    return 1


def alerts_cmd(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    conn, bad = _open(ctx)
    if bad:
        return bad
    try:
        rows = queries.alerts_open(conn)
    finally:
        conn.close()
    if not rows:
        print("No open alerts.")
        return 0
    now = time.time()
    for a in rows:
        print(f"[{a['severity']:<8}] {fmt.ago(a['first_seen'], now):<12} {a['label'] or a['entity_id']}: {a['message']}"
              + ("  (acknowledged)" if a["acknowledged"] else ""))
    return 0


def findings(ctx, argv: list) -> int:
    if _refuse_root():
        return 2
    conn, bad = _open(ctx)
    if bad:
        return bad
    try:
        f = queries.findings(conn)
    finally:
        conn.close()
    for c in f["clusters"]:
        if not c["complete"]:
            print(f"# {c['name']}: findings withheld, {c['why']}", file=sys.stderr)
        for g in c.get("scan_gaps", []):
            print(f"# {c['name']}: {g['label']} was not scanned ({g['why']}): an empty result for it does not mean nothing is wrong", file=sys.stderr)
    print("kind\tvolume\tsize\tmodified\tpath")
    for key, kind in (("orphans", "orphan-disk"), ("cbt", "orphan-cbt")):
        for r in f[key]:
            print(f"{kind}\t{r['csv']}\t{fmt.bytes_(r['file_size_bytes'])}\t{fmt.when(r['modified_at'])}\t{r['path']}")
    for r in f["hidden"]:
        print(f"hidden-chain\t\t{r['diff_files']} differencing file(s)\t\t{r['name']}")
    for r in f["split"]:
        print(f"split-storage\t\t{r['csv_count']} volumes\t\t{r['name']}")
    return 0
