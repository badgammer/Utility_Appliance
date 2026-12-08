"""
uappctl: the appliance console.

    uappctl plugin list
    uappctl plugin enable <id>        install requirements, create dirs, install timers, open ports
    uappctl plugin disable <id>       remove timers, close ports; configuration and data are kept
    uappctl plugin upgrade <id>       re-apply after the code on disk changed
    uappctl plugin uninstall <id> [--purge --yes]
    uappctl plugin status [<id>]      health check
    uappctl plugin refresh-units      re-render every enabled plugin's timers (after updating the code)
    uappctl run <id> <command> [args]   run a plugin command right now, in this terminal (as the service account
                                      when the command's manifest says run_as: service)
    uappctl serve <id> <service>        run a plugin's long-running service in this terminal (what its systemd unit
                                      runs; stop the real one first: sudo systemctl stop uapp-plugin-<id>-<service>)
    uappctl jobs list|show|cancel|retry|enqueue|status|worker   the job queue (timers and the web UI use it)
    uappctl webcert status|rollback   the appliance's own web UI certificate
    uappctl network status|revert     a pending IP-address change from the System page (revert needs root)
    uappctl notify test | event ...   exercise the email sender
    uappctl --dry-run <anything>      print the OS commands instead of running them
"""
import argparse
import logging
import os
import sys

from uapp import __version__


def _setup_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s uappctl %(levelname)s %(message)s",
                        stream=sys.stderr)
    if os.environ.get("UAPP_DRY_RUN") == "1":
        return
    try:
        from uapp.core import paths
        os.makedirs(os.path.dirname(paths.core_log()), exist_ok=True)
        fh = logging.FileHandler(paths.core_log())
        fh.setFormatter(logging.Formatter("%(asctime)s uappctl %(levelname)s %(message)s"))
        logging.getLogger().addHandler(fh)
    except OSError:
        pass


def _cmd_plugin_list(args) -> int:
    from uapp.core import plugin_manager as pm
    state = pm.load_state()["enabled"]
    found = pm.discover()
    if not found:
        print("No plugins found.")
    print(f"{'ID':<16} {'VERSION':<9} {'STATE':<10} NAME")
    for pid, m in sorted(found.items()):
        st = "enabled" if pid in state else "available"
        if pid in state and state[pid].get("version") != m.version:
            st = "upgrade"
        print(f"{pid:<16} {m.version:<9} {st:<10} {m.name}")
    for pkg, probs in pm.problems().items():
        print(f"!! plugin package '{pkg}' skipped: {'; '.join(probs)}")
    return 0


def _cmd_plugin_status(args) -> int:
    from uapp.core import plugin_manager as pm
    ids = [args.id] if args.id else pm.enabled_ids()
    worst = 0
    for pid in ids:
        m = pm.get(pid)
        h = pm.safe_health(m)
        print(f"{pid:<16} {h['status']:<8} {h.get('detail', '')}")
        worst = max(worst, {"ok": 0, "unknown": 0, "warn": 1, "fail": 2}.get(h["status"], 2))
    return worst


def _lifecycle(fn_name):
    def run(args) -> int:
        from uapp.core import plugin_manager as pm
        from uapp.core import system
        try:
            fn = getattr(pm, fn_name)
            if fn_name == "uninstall":
                if args.purge and not args.yes:
                    print("--purge deletes this plugin's configuration, credentials and data. Add --yes to confirm.",
                          file=sys.stderr)
                    return 2
                fn(args.id, purge=args.purge, progress=lambda m: print(f"  {m}"))
            else:
                fn(args.id, progress=lambda m: print(f"  {m}"))
        except (pm.PluginError, system.SystemError_) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(f"Plugin '{args.id}': {fn_name} complete.")
        return 0
    return run


def _cmd_run(args) -> int:
    from uapp.core import plugin_manager as pm
    try:
        return pm.run_command(args.plugin, args.command, args.args)
    except pm.PluginError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def _cmd_serve(args) -> int:
    from uapp.core import plugin_manager as pm
    try:
        return pm.run_service(args.plugin, args.service, args.args)
    except pm.PluginError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def _cmd_notify(args) -> int:
    from uapp.core import notifications
    if args.notify_cmd == "test":
        try:
            s = notifications.load_settings()
            print(notifications.send_test_email(s))
            return 0
        except notifications.NotificationError as exc:
            print(f"FAILED: {exc}", file=sys.stderr)
            return 1
    detail = args.detail
    if args.detail_file:
        try:
            with open(args.detail_file, "r", errors="replace") as f:
                detail = f.read()[-4000:]
        except OSError as exc:
            detail = f"(could not read {args.detail_file}: {exc})"
    sent = notifications.notify_event(args.event, args.key, detail, label=args.label)
    print("sent" if sent else "not sent (disabled, rate-limited, or failed -- see log)")
    return 0     # never fail a renewal because an alert could not be sent


def _cmd_refresh_units(args) -> int:
    from uapp.core import plugin_manager as pm, system
    try:
        done = pm.refresh_units(progress=lambda m: print(f"  {m}"))
    except (pm.PluginError, system.SystemError_) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Refreshed the scheduled tasks of {len(done)} plugin(s)." if done else "No enabled plugin has scheduled tasks.")
    return 0


def _fmt_time(ts) -> str:
    import time
    return time.strftime("%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"


def _cmd_jobs(args) -> int:
    from uapp.core import jobs, worker
    try:
        if args.jobs_cmd == "worker":
            return worker.main()
        if args.jobs_cmd == "list":
            rows = jobs.list_jobs(plugin=args.plugin, state=args.state, limit=args.n)
            if not rows:
                print("No jobs.")
            else:
                print(f"{'ID':>5}  {'STATE':<10} {'PLUGIN':<12} {'COMMAND':<14} {'KEY':<26} {'STARTED':<14} MESSAGE")
                for j in rows:
                    print(f"{j['id']:>5}  {j['state']:<10} {j['plugin']:<12} {j['command']:<14} {(j['key'] or '-')[:26]:<26} "
                          f"{_fmt_time(j['started_at']):<14} {j['message']}")
            return 0
        if args.jobs_cmd == "show":
            j = jobs.get(args.id)
            if j is None:
                print(f"No job #{args.id}.", file=sys.stderr)
                return 1
            for k in ("id", "plugin", "command", "args", "key", "state", "source", "requested_by", "attempt",
                      "max_attempts", "timeout_s", "grp", "exit_code", "message"):
                print(f"{k:<14} {j[k]}")
            for k in ("created_at", "started_at", "finished_at"):
                print(f"{k:<14} {_fmt_time(j[k])}")
            if args.log:
                print("\n--- output ---")
                print(jobs.log_tail(args.id))
            return 0
        if args.jobs_cmd == "cancel":
            ok, msg = jobs.cancel(args.id)
        elif args.jobs_cmd == "retry":
            ok, msg = jobs.retry(args.id, requested_by="console")
            if ok:
                msg = f"Queued as job #{msg}."
        elif args.jobs_cmd == "enqueue":
            ok, msg = jobs.enqueue(args.plugin, args.command, args.args, args.key, source=args.source,
                                   requested_by="console" if args.source == "manual" else "")
            if ok:
                msg = f"Queued job #{msg}."
            elif "already queued or running" in str(msg):
                print(msg)                      # a timer firing while its last run is still going: not an error
                return 0
        else:   # status
            h = jobs.queue_health()
            if not h["ok"]:
                print(f"Queue unavailable: {h['error']}", file=sys.stderr)
                return 1
            w = jobs.worker_status()
            print(f"Worker: {'running' if w['alive'] else 'NOT RUNNING'}"
                  f"{' (pid %s, heartbeat %.0fs ago)' % (w['pid'], w['age']) if w['age'] is not None else ''}"
                  f"{' - ' + w['note'] if w['note'] else ''}")
            print(f"Jobs: {h['running']} running, {h['queued']} queued")
            return 0 if w["alive"] else 1
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    except jobs.JobError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def _cmd_webcert(args) -> int:
    from uapp.core import system, webcert
    try:
        if args.webcert_cmd == "status":
            info = webcert.read_info()
            if info is None:
                print(f"No web certificate at {webcert.cert_path()}")
            else:
                kind = "self-signed" if info["self_signed"] else f"issued by {info['issuer_name']}"
                print(f"Web UI certificate: {info['subject_cn'] or info['subject']} ({kind})")
                print(f"  names:   {', '.join(info['sans']) or '(none)'}")
                print(f"  expires: {info['not_after']:%Y-%m-%d} ({info['days_left']:.0f} days)")
                print(f"  sha256:  {info['fingerprint']}")
            last = webcert.last_apply()
            if last:
                print(f"Last apply: {last.get('result')} at {last.get('at')}: {last.get('detail', '')}")
            prev = webcert.prev_paths()[0]
            print(f"Previous certificate kept for rollback: {'yes' if os.path.exists(prev) else 'no'}")
            ok, msg = webcert.probe(expect_file=webcert.cert_path() if info else None)
            print(f"Live listener: {'OK' if ok else 'NOT OK'}: {msg}")
            return 0
        if args.webcert_cmd == "rollback":
            info = webcert.rollback()
            print(f"Restored the previous certificate ({info['subject_cn'] or info['subject']}).")
            if system.is_root() or system.simulated():
                system.systemctl("restart", "uapp-web.service", check=False)
                print("Restarted uapp-web.service.")
            else:
                print("Now restart the web UI: sudo systemctl restart uapp-web")
            return 0
        ok, msg = webcert.probe_wait(args.wait, expect_file=args.expect_file)
        if args.record:
            webcert.record("ok" if ok else "probe_failed", msg)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    except webcert.WebCertError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def _cmd_network(args) -> int:
    from uapp.core import network_action, system
    if args.network_cmd == "status":
        print(network_action.status_text())
        return 0
    if not system.simulated() and not system.is_root():
        print("Reverting a network change needs root. Re-run with sudo.", file=sys.stderr)
        return 2
    ok, message = network_action.console_revert()
    print(message, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="uappctl", description="Utility appliance console.")
    p.add_argument("--version", action="version", version=f"uapp {__version__}")
    p.add_argument("--dry-run", action="store_true", help="Show OS commands instead of running them")
    sub = p.add_subparsers(dest="cmd", required=True)

    pl = sub.add_parser("plugin", help="Manage plugins")
    plsub = pl.add_subparsers(dest="plugin_cmd", required=True)
    plsub.add_parser("list").set_defaults(fn=_cmd_plugin_list)
    st = plsub.add_parser("status")
    st.add_argument("id", nargs="?")
    st.set_defaults(fn=_cmd_plugin_status)
    for name in ("enable", "disable", "upgrade"):
        sp = plsub.add_parser(name)
        sp.add_argument("id")
        sp.set_defaults(fn=_lifecycle(name))
    un = plsub.add_parser("uninstall")
    un.add_argument("id")
    un.add_argument("--purge", action="store_true")
    un.add_argument("--yes", action="store_true")
    un.set_defaults(fn=_lifecycle("uninstall"))

    plsub.add_parser("refresh-units", help="Re-render the timers of every enabled plugin").set_defaults(fn=_cmd_refresh_units)

    j = sub.add_parser("jobs", help="The job queue")
    jsub = j.add_subparsers(dest="jobs_cmd", required=True)
    jl = jsub.add_parser("list")
    jl.add_argument("--plugin")
    jl.add_argument("--state", help="queued, running, succeeded, failed, cancelled, timeout, or active")
    jl.add_argument("-n", type=int, default=30)
    js = jsub.add_parser("show")
    js.add_argument("id", type=int)
    js.add_argument("--log", action="store_true", help="also print the job's output")
    for name in ("cancel", "retry"):
        jc = jsub.add_parser(name)
        jc.add_argument("id", type=int)
    je = jsub.add_parser("enqueue", help="Queue a plugin command (timers use this; always safe to repeat)")
    je.add_argument("plugin")
    je.add_argument("command")
    je.add_argument("--key", help="while a job with this key is queued or running, another is refused")
    je.add_argument("--source", default="manual")
    je.add_argument("args", nargs=argparse.REMAINDER)
    jsub.add_parser("status", help="Is the worker running? Exit code 1 if not")
    jsub.add_parser("worker", help="Run the worker loop (what uapp-worker.service runs)")
    j.set_defaults(fn=_cmd_jobs)

    r = sub.add_parser("run", help="Run a plugin command")
    r.add_argument("plugin")
    r.add_argument("command")
    r.add_argument("args", nargs=argparse.REMAINDER)
    r.set_defaults(fn=_cmd_run)

    sv = sub.add_parser("serve", help="Run a plugin's long-running service in the foreground")
    sv.add_argument("plugin")
    sv.add_argument("service")
    sv.add_argument("args", nargs=argparse.REMAINDER)
    sv.set_defaults(fn=_cmd_serve)

    w = sub.add_parser("webcert", help="The appliance's own web UI certificate")
    wsub = w.add_subparsers(dest="webcert_cmd", required=True)
    wsub.add_parser("status", help="Show the installed certificate and check the live listener")
    wsub.add_parser("rollback", help="Restore the previous web certificate and restart the web UI")
    pr = wsub.add_parser("probe", help="Check the live HTTPS listener (used by the restart watcher)")
    pr.add_argument("--wait", type=float, default=0, help="seconds to keep retrying")
    pr.add_argument("--expect-file", help="the listener must serve exactly this certificate")
    pr.add_argument("--record", action="store_true", help="remember the result for the web UI")
    w.set_defaults(fn=_cmd_webcert)

    nw = sub.add_parser("network", help="A pending IP-address change from the web UI's System page")
    nwsub = nw.add_subparsers(dest="network_cmd", required=True)
    nwsub.add_parser("status", help="Is a change waiting for confirmation, and how long is left?")
    nwsub.add_parser("revert", help="Undo a change that has not been confirmed yet, now (root)")
    nw.set_defaults(fn=_cmd_network)

    n = sub.add_parser("notify", help="Email sender tools")
    nsub = n.add_subparsers(dest="notify_cmd", required=True)
    nsub.add_parser("test")
    ev = nsub.add_parser("event", help="Raise an alert (hooks use this; always exits 0)")
    ev.add_argument("event", help="<plugin-id>.<event>, e.g. pa-acme.renewal_failed")
    ev.add_argument("--key", default="")
    ev.add_argument("--detail", default="")
    ev.add_argument("--detail-file")
    ev.add_argument("--label")
    n.set_defaults(fn=_cmd_notify)
    return p


def _needs_service_account(args) -> bool:
    """Commands that read or write the appliance's own databases run as the service account, even under sudo:
    `jobs ...`, `plugin status` (it asks plugins for their health, which may open their databases), and any plugin
    command that declares `run_as: service` in its manifest."""
    if args.cmd in ("jobs", "serve"):
        return True                      # a service runs as the service account, never as root
    if args.cmd == "plugin" and getattr(args, "plugin_cmd", "") == "status":
        return True
    if args.cmd == "run":
        from uapp.core import plugin_manager as pm
        try:
            return (pm.get(args.plugin).commands.get(args.command) or {}).get("run_as") == "service"
        except pm.PluginError:
            return False
    return False


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.dry_run:
        os.environ["UAPP_DRY_RUN"] = "1"
    if _needs_service_account(args):
        # Before anything else touches a file: databases and status files must only ever be opened by the service
        # account, or root would create them root-owned and the web UI and worker could no longer write them.
        from uapp.core import jobs as _jobs
        try:
            _jobs.drop_privileges()
        except _jobs.JobError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
    _setup_logging()
    from uapp.core import plugin_manager
    try:
        rc = args.fn(args)
    except plugin_manager.PluginError as exc:      # e.g. an unreadable plugins.yaml: a message, not a traceback
        print(f"ERROR: {exc}", file=sys.stderr)
        rc = 1
    if args.dry_run:
        from uapp.core import system
        for call in system.CALLS:
            print("  [dry-run] " + " ".join(call))
    return rc


if __name__ == "__main__":
    sys.exit(main())
