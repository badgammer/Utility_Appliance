"""
Daily certificate-expiry scan for the pa-acme plugin.

This used to live in the standalone appliance's notifications.py. It is plugin logic (it knows about
certbot lineages and domains[]), so it moved here; the alert plumbing it uses -- sender settings,
rate-limit state, the SMTP/Graph transports -- is the core's uapp.core.notifications.

Reads every certbot lineage under letsencrypt/live/, keeps only certificates that match a domain
currently in appliance.yaml (a lineage left over from a deleted domain must not alert forever), and
sends ONE digest email for those within `alerts.expiry_warn_days` of expiry. Re-alerts every 3 days,
and daily once 3 days or less remain.
"""
import argparse
import logging
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

from uapp.core import notifications, paths

from . import config

log = logging.getLogger("pa_acme.expiry")

EVENT = "pa-acme.cert_expiring"


def default_live_dir() -> str:
    base = os.environ.get("ACME_APPLIANCE_LE_CONFIG_DIR") or os.path.join(paths.plugin_etc("pa-acme"), "letsencrypt")
    return os.path.join(base, "live")


def _norm_name(n: str) -> str:
    n = (n or "").strip().lower().rstrip(".")
    return n[2:] if n.startswith("*.") else n


def configured_names(cfg: dict) -> set:
    names = set()
    for d in (cfg or {}).get("domains", []) or []:
        names.add(_norm_name(d.get("name", "")))
        for item in d.get("additional_names", []) or []:
            names.add(_norm_name(item["name"] if isinstance(item, dict) else item))
    names.discard("")
    return names


def _parse_cert(path: str):
    """(not_after UTC datetime, [dns names]) for a PEM certificate, using the openssl CLI."""
    try:
        out = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-enddate", "-ext", "subjectAltName"],
                             capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        raise notifications.NotificationError(f"openssl failed on {path}: {exc}") from exc
    if out.returncode != 0:
        raise notifications.NotificationError(f"openssl could not read {path}: {out.stderr.strip()[:160]}")
    m = re.search(r"notAfter=(.+)", out.stdout)
    if not m:
        raise notifications.NotificationError(f"no expiry date found in {path}")
    not_after = datetime.strptime(m.group(1).replace("GMT", "").strip(), "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    return not_after, re.findall(r"DNS:([^,\s]+)", out.stdout)


def scan_certificates(live_dir: str, only_names: set = None, now: datetime = None) -> list:
    """
    Read every certbot lineage under live_dir/. If only_names is given, keep
    only certs covering at least one of those names (so a lineage left over
    from a deleted domain does not alert forever).
    """
    now = now or datetime.now(timezone.utc)
    certs = []
    if not os.path.isdir(live_dir):
        return certs
    for lineage in sorted(os.listdir(live_dir)):
        pem = os.path.join(live_dir, lineage, "cert.pem")
        if not os.path.isfile(pem):
            continue
        try:
            not_after, names = _parse_cert(pem)
        except notifications.NotificationError as exc:
            log.warning("scan: %s", exc)
            continue
        if only_names is not None and not ({_norm_name(n) for n in names} & only_names):
            continue
        certs.append({"lineage": lineage, "names": names or [lineage], "not_after": not_after,
                      "days_left": (not_after - now).total_seconds() / 86400.0})
    return certs


def check_expiry(config_path: str = None, live_dir: str = None, *, now: datetime = None, send: bool = True,
                 core_config: str = None, state_path: str = None) -> dict:
    """Returns a summary dict: {config, scanned, expiring, sent, skipped}."""
    live_dir = live_dir or default_live_dir()
    now = now or datetime.now(timezone.utc)
    cfg = config.load_config(config_path)
    summary = {"config": config_path or config.config_path(), "scanned": 0, "expiring": [], "sent": False, "skipped": ""}
    certs = scan_certificates(live_dir, configured_names(cfg), now)
    summary["scanned"] = len(certs)
    warn = int(cfg.get("alerts", {}).get("expiry_warn_days", 14))
    expiring = [c for c in certs if c["days_left"] <= warn]
    summary["expiring"] = [{"lineage": c["lineage"], "days_left": round(c["days_left"], 1)} for c in expiring]
    if not expiring:
        return summary
    s = notifications.load_settings(core_config)
    if not s["enabled"] or not s["events"].get(EVENT):
        summary["skipped"] = "expiry notifications are disabled"
        return summary
    ts = now.timestamp()
    with notifications.state(state_path) as st:
        due = []
        for c in expiring:
            key = f"{EVENT}:{c['lineage']}:{c['not_after']:%Y%m%d}"
            interval_h = 24 if c["days_left"] <= 3 else 72
            if notifications.due(st, key, interval_h, ts):
                due.append((key, c))
        if not due:
            summary["skipped"] = "already alerted recently"
            return summary
        due.sort(key=lambda kc: kc[1]["days_left"])
        lines = []
        for _, c in due:
            when = "EXPIRED" if c["days_left"] < 0 else f"{int(c['days_left'])} day(s) left"
            lines.append(f"  {c['names'][0]}{' (+%d more)' % (len(c['names']) - 1) if len(c['names']) > 1 else ''}"
                         f" - {when} (expires {c['not_after']:%Y-%m-%d})")
        soonest = due[0][1]
        head = "EXPIRED" if soonest["days_left"] < 0 else f"{int(soonest['days_left'])}d left"
        subject = f"{s['subject_prefix']} {len(due)} certificate(s) expiring soon ({head})".strip()
        body = ("These certificates are close to expiry. Renewal normally happens at 30 days, so something "
                "is stopping it. Check the pa-acme log and run a renewal.\n\n" + "\n".join(lines) + notifications.footer())
        if send:
            notifications.send_message(s, subject, body, s["recipients"])
            for key, _ in due:
                st[key] = ts
            summary["sent"] = True
        summary["expiring"] = [{"lineage": c["lineage"], "days_left": round(c["days_left"], 1)} for _, c in due]
    return summary


def command(ctx, argv: list) -> int:
    """`uappctl run pa-acme check-expiry [--dry-run]` (also what the daily timer runs)."""
    p = argparse.ArgumentParser(prog="uappctl run pa-acme check-expiry")
    p.add_argument("--dry-run", action="store_true", help="Report only; send nothing")
    args = p.parse_args(argv)
    try:
        res = check_expiry(send=not args.dry_run)
    except notifications.NotificationError as exc:
        ctx.log.error("check-expiry failed: %s", exc)
        print(f"FAILED: {exc}", file=sys.stderr)
        return 1
    ctx.log.info("check-expiry: scanned=%d expiring=%d sent=%s %s", res["scanned"], len(res["expiring"]),
                 res["sent"], res["skipped"])
    if args.dry_run or res["expiring"]:
        print(f"scanned {res['scanned']}, expiring {len(res['expiring'])}"
              f"{' (' + res['skipped'] + ')' if res['skipped'] else ''}"
              + "".join(f"\n  {x['lineage']}: {x['days_left']} days" for x in res["expiring"]))
    return 0
