import os
import shutil

from uapp.core import system
from uapp.core.plugin import BasePlugin

from . import config, expiry

PLACEHOLDER_DOMAINS = {"example.com", "example.org", "example.net", "example.edu", "test.com", "localhost", "invalid"}


def letsencrypt_dirs(ctx):
    """certbot's own config/work/logs directories, private to this plugin (never /etc/letsencrypt)."""
    base = os.environ.get("ACME_APPLIANCE_LE_CONFIG_DIR") or os.path.join(ctx.etc_dir, "letsencrypt")
    work = os.environ.get("ACME_APPLIANCE_LE_WORK_DIR") or os.path.join(ctx.var_dir, "letsencrypt")
    logs = os.environ.get("ACME_APPLIANCE_LE_LOGS_DIR") or os.path.join(os.path.dirname(ctx.log_file), "pa-acme", "letsencrypt")
    return base, work, logs


class Plugin(BasePlugin):
    def install(self, ctx):
        for d in letsencrypt_dirs(ctx):
            system.ensure_dir(d, 0o700)
        if not os.path.exists(config.config_path()):
            config.save_config(config.load_config())
            system.chown_service(config.config_path())

    def health(self, ctx):
        problems, warns = [], []
        if shutil.which("certbot") is None:
            problems.append("certbot is not installed")
        try:
            cfg = config.load_config()
        except Exception as exc:  # noqa: BLE001
            return {"status": "fail", "detail": f"Cannot read appliance.yaml: {exc}"}
        email = (cfg["acme"].get("email") or "").strip()
        if not email:
            warns.append("ACME account email is not set")
        elif email.rsplit("@", 1)[-1].lower() in PLACEHOLDER_DOMAINS:
            problems.append(f"ACME account email '{email}' is a placeholder address")
        if not cfg["domains"]:
            warns.append("no domains configured yet")
        else:
            try:
                names = expiry.configured_names(cfg)
                certs = expiry.scan_certificates(expiry.default_live_dir(), names)
                warn_days = int(cfg["alerts"]["expiry_warn_days"])
                soon = [c for c in certs if c["days_left"] <= warn_days]
                if soon:
                    problems.append(f"{len(soon)} certificate(s) within {warn_days} days of expiry")
            except Exception as exc:  # noqa: BLE001
                warns.append(f"could not scan certificates: {exc}")
        if problems:
            return {"status": "fail", "detail": "; ".join(problems + warns)}
        if warns:
            return {"status": "warn", "detail": "; ".join(warns)}
        return {"status": "ok", "detail": f"{len(cfg['domains'])} domain(s) managed"}

    def widget(self, ctx):
        cfg = config.load_config()
        note = ""
        if not (cfg["acme"].get("email") or "").strip():
            note = "Set the ACME account email before the first renewal."
        return {
            "title": "Certificates",
            "stats": [
                {"label": "Managed domains", "value": len(cfg["domains"])},
                {"label": "DNS providers", "value": len(cfg["dns_providers"])},
                {"label": "Deploy targets", "value": len(cfg["deploy_providers"])},
            ],
            "note": note,
            "link": "pa_acme.overview",
            "link_text": "Open certificates",
        }
