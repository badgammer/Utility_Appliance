"""
One-time import from a standalone PA-LE-APP appliance (single-instance profile).

    uappctl run pa-acme import-legacy --from /etc/acme-appliance [--dry-run] [--force]

What it brings over:
  appliance.yaml    DNS providers, deploy targets, domains and ACME account settings -> this plugin
                    (legacy panos_firewalls/panos_targets shapes are migrated on the way in)
  letsencrypt/      certbot accounts, issued certificates and renewal configs -> the plugin's own
                    certbot directory. renewal/*.conf contain absolute paths, so they are rewritten
                    to the new location; without that certbot would still point at the old directory.
  notifications:    the email sender and recipients -> core.yaml (shared by all plugins), events
                    renamed to their namespaced form, expiry_warn_days -> this plugin's alerts block.
                    Skipped if the core already has a sender configured (use --force to overwrite).
  users.yaml        web UI admin accounts (bcrypt hashes) -> core, only if the core has none yet.
  webui-tls/        the old self-signed web UI certificate -> core web-tls, only if absent.

It never modifies or deletes anything under the source directory, so the old appliance keeps working
until you decommission it. Do not run both appliances' renewal timers against the same certificates.
"""
import argparse
import copy
import datetime
import os
import shutil
import sys

import yaml

from uapp.core import notifications, paths, system, yamlstore

from . import config

OLD_EVENT_MAP = {
    "cert_expiring": "pa-acme.cert_expiring",
    "dns_failure": "pa-acme.dns_failure",
    "renewal_failed": "pa-acme.renewal_failed",
    "deploy_failed": "pa-acme.deploy_failed",
    "renewal_success": "pa-acme.renewal_success",
    "deploy_success": "pa-acme.deploy_success",
}


class ImportError_(Exception):
    pass


def _read_yaml(path: str) -> dict:
    with open(path) as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ImportError_(f"{path} is empty or not a YAML mapping")
    return data


def convert_notifications(old: dict) -> tuple:
    """(core_notifications_block, expiry_warn_days) from a legacy `notifications:` block."""
    old = copy.deepcopy(old or {})
    warn = int(old.pop("expiry_warn_days", 14) or 14)
    new = {k: v for k, v in old.items() if k != "events"}
    if new.get("transport") == "inherit":      # MSP-only value; no equivalent here
        new.pop("transport")
    events = {}
    for k, v in (old.get("events") or {}).items():
        if k in OLD_EVENT_MAP:
            events[OLD_EVENT_MAP[k]] = bool(v)
    new["events"] = events
    return new, warn


def rewrite_renewal_paths(le_dir: str, old_prefix: str, new_prefix: str) -> int:
    """Point certbot renewal configs at the new directory. Returns the number of files changed."""
    changed = 0
    rdir = os.path.join(le_dir, "renewal")
    if not os.path.isdir(rdir):
        return 0
    old_prefix = old_prefix.rstrip("/")
    new_prefix = new_prefix.rstrip("/")
    for name in os.listdir(rdir):
        if not name.endswith(".conf"):
            continue
        p = os.path.join(rdir, name)
        with open(p) as f:
            text = f.read()
        updated = text.replace(old_prefix, new_prefix)
        if updated != text:
            with open(p, "w") as f:
                f.write(updated)
            changed += 1
    return changed


def plan_and_run(src: str, *, dry_run: bool, force: bool, say=print) -> int:
    src = os.path.abspath(src)
    if os.path.isfile(src):
        yaml_path, src_dir = src, os.path.dirname(src)
    else:
        yaml_path, src_dir = os.path.join(src, "appliance.yaml"), src
    if not os.path.isfile(yaml_path):
        raise ImportError_(f"No appliance.yaml found at {yaml_path}")

    old_cfg = _read_yaml(yaml_path)
    dest_cfg_path = config.config_path()
    if os.path.exists(dest_cfg_path) and not force:
        raise ImportError_(f"{dest_cfg_path} already exists. Use --force to overwrite it (a backup is kept).")

    new_cfg = copy.deepcopy(config.DEFAULT_CONFIG)
    notif_old = old_cfg.pop("notifications", None)
    config._migrate_legacy_config(old_cfg)
    for key in ("acme", "dns_providers", "deploy_providers", "domains"):
        if key in old_cfg and old_cfg[key] is not None:
            new_cfg[key] = old_cfg[key]
    notif_new, warn = convert_notifications(notif_old)
    new_cfg["alerts"]["expiry_warn_days"] = warn

    say(f"Source: {src_dir}")
    say(f"  {len(new_cfg['domains'])} domain(s), {len(new_cfg['dns_providers'])} DNS provider(s), "
        f"{len(new_cfg['deploy_providers'])} deploy target(s)")
    say(f"-> {dest_cfg_path}")

    # --- notifications -> core
    core_path = paths.core_config()
    core_cfg = yamlstore.load(core_path, {})
    core_has_sender = bool((core_cfg.get("notifications") or {}).get("from_address"))
    do_notif = bool(notif_old) and (force or not core_has_sender)
    if notif_old and not do_notif:
        say("Notifications: core already has a sender configured; leaving it alone (use --force to overwrite).")
    elif do_notif:
        say(f"Notifications: sender/recipients -> {core_path} (events renamed, expiry_warn_days={warn} kept in pa-acme)")

    # --- certbot state
    old_le = os.path.join(src_dir, "letsencrypt")
    new_le = os.environ.get("ACME_APPLIANCE_LE_CONFIG_DIR") or os.path.join(paths.plugin_etc("pa-acme"), "letsencrypt")
    copy_le = os.path.isdir(old_le)
    le_occupied = copy_le and os.path.isdir(new_le) and bool(os.listdir(new_le))
    if le_occupied and not force:
        raise ImportError_(f"{new_le} is not empty. Use --force to replace it (the old one is kept as a .bak copy).")
    say(f"Certbot state: {'copy ' + old_le + ' -> ' + new_le if copy_le else 'none found (certificates will be issued fresh)'}")
    if le_occupied:
        say("  (the existing certbot directory will be moved aside first)")

    # --- users, TLS
    old_users = os.path.join(src_dir, "users.yaml")
    do_users = os.path.isfile(old_users) and not os.path.exists(paths.users_file())
    old_tls = os.path.join(src_dir, "webui-tls")
    do_tls = os.path.isdir(old_tls) and not os.path.exists(paths.web_tls_dir())
    say(f"Web UI accounts: {'copy users.yaml' if do_users else 'leaving existing/none'}")
    say(f"Web UI TLS cert: {'copy webui-tls' if do_tls else 'leaving existing/none'}")

    if dry_run:
        say("Dry run: nothing was written.")
        return 0

    yamlstore.save(dest_cfg_path, new_cfg)
    if do_notif:
        merged = notifications.get_config({"notifications": notif_new})
        notifications.save_settings(merged)
    if copy_le:
        if le_occupied:
            # certbot live/ entries are symlinks, which copytree cannot merge over; move the old tree aside instead.
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            os.rename(new_le, f"{new_le}.bak-{stamp}")
        shutil.copytree(old_le, new_le, symlinks=True)
        n = rewrite_renewal_paths(new_le, old_le, new_le)
        say(f"  rewrote paths in {n} certbot renewal config(s)")
    if do_users:
        yamlstore.save(paths.users_file(), _read_yaml(old_users), backup=False)
    if do_tls:
        shutil.copytree(old_tls, paths.web_tls_dir(), symlinks=True)
    # We run as root; the web UI and timers run as the service account and must be able to write
    # everything we just created (including yamlstore's .lock files).
    system.chown_service(paths.etc(), recursive=True)
    say("Done. Review the Certificates pages in the web UI, then try: uappctl run pa-acme renew")
    return 0


def command(ctx, argv: list) -> int:
    p = argparse.ArgumentParser(prog="uappctl run pa-acme import-legacy",
                                description="Import a standalone PA-LE-APP appliance's configuration.")
    p.add_argument("--from", dest="src", default="/etc/acme-appliance",
                   help="old config directory (or appliance.yaml). Default /etc/acme-appliance")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true", help="overwrite existing destination files")
    args = p.parse_args(argv)
    try:
        return plan_and_run(args.src, dry_run=args.dry_run, force=args.force)
    except ImportError_ as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
