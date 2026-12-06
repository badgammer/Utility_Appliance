"""
uappctl: the appliance console.

    uappctl plugin list
    uappctl plugin enable <id>        install requirements, create dirs, install timers, open ports
    uappctl plugin disable <id>       remove timers, close ports; configuration and data are kept
    uappctl plugin upgrade <id>       re-apply after the code on disk changed
    uappctl plugin uninstall <id> [--purge --yes]
    uappctl plugin status [<id>]      health check
    uappctl run <id> <command> [args]   run a command a plugin declares (this is what its timers run)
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

    r = sub.add_parser("run", help="Run a plugin command")
    r.add_argument("plugin")
    r.add_argument("command")
    r.add_argument("args", nargs=argparse.REMAINDER)
    r.set_defaults(fn=_cmd_run)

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


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.dry_run:
        os.environ["UAPP_DRY_RUN"] = "1"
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
