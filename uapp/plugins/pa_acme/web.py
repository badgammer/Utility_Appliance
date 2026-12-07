"""
Web UI of the pa-acme plugin, mounted by the core at /p/pa-acme/.

Ported from the standalone appliance's webui/app.py. What changed: routes hang off a Blueprint, login
is enforced by the core on every route of this blueprint (login_required below is belt and braces),
background renewals go through uapp.core.jobs, and the pieces that are not about certificates
(accounts, logs, email settings, OS updates) are core pages now.
"""
import io
import os
import re
import socket
import zipfile
from datetime import datetime, timezone

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, send_file, url_for

from uapp.core import jobs, paths, webcert
from uapp.core.web.security import check_csrf, current_user, login_required

from . import config as store
from . import domain_logic, test_connections
from .cert_naming import safe_cert_name
from .deploy_providers import INSTANCE_FIELDS, TARGET_FIELDS
from .dns_providers import PROVIDER_FIELDS

PLUGIN_ID = "pa-acme"
SCRIPTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts")

PLACEHOLDER_EMAIL_DOMAINS = {
    "example.com", "example.org", "example.net", "example.edu",
    "test.com", "localhost", "invalid",
}
PRODUCTION_ACME_SERVER = "https://acme-v02.api.letsencrypt.org/directory"
STAGING_ACME_SERVER = "https://acme-staging-v02.api.letsencrypt.org/directory"

APPLIANCE_TARGET = "this-appliance"          # name of the deploy target instance the "This appliance" page manages
APPLIANCE_TYPE = "uapp-web"
HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")

bp = Blueprint("pa_acme", __name__, template_folder="templates")


def _live_dir() -> str:
    base = os.environ.get("ACME_APPLIANCE_LE_CONFIG_DIR") or os.path.join(paths.plugin_etc(PLUGIN_ID), "letsencrypt")
    return os.path.join(base, "live")


def _audit(message: str) -> None:
    """Append a line to this plugin's log (same format the shell scripts use)."""
    try:
        path = paths.plugin_log(PLUGIN_ID)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(path, "a") as f:
            f.write(f"{stamp} webui: {message}\n")
    except OSError:
        pass


def mask(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 4:
        return "****"
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


# --------------------------------------------------------------- background jobs

def _start(lock_name: str, script_name: str, args: list) -> None:
    jobs.start_background(PLUGIN_ID, lock_name, [os.path.join(SCRIPTS_DIR, script_name), *args])


def _active_lock_labels() -> list:
    labels = []
    for name in jobs.active(PLUGIN_ID):
        if name == "renew-ALL":
            labels.append("All domains (renew)")
        elif name.startswith("renew-"):
            labels.append(name[len("renew-"):] + " (renew)")
        elif name.startswith("redeploy-"):
            labels.append(name[len("redeploy-"):] + " (redeploy)")
    return labels


def _renewal_in_progress(domain=None) -> bool:
    if jobs.is_busy(PLUGIN_ID, "renew-ALL"):
        return True
    return domain is not None and jobs.is_busy(PLUGIN_ID, f"renew-{domain}")


def _redeploy_in_progress(domain: str) -> bool:
    return jobs.is_busy(PLUGIN_ID, f"redeploy-{domain}")


def _domain_busy(domain: str) -> bool:
    return _renewal_in_progress(domain) or _redeploy_in_progress(domain)


# --------------------------------------------------------------- overview

@bp.route("/")
@login_required
def overview():
    cfg = store.load_config()
    log_path = paths.plugin_log(PLUGIN_ID)
    lines = []
    if os.path.exists(log_path):
        with open(log_path, "r", errors="replace") as f:
            lines = f.readlines()[-20:]
    return render_template(
        "pa_acme/overview.html", cfg=cfg,
        domain_count=len(cfg["domains"]), provider_count=len(cfg["dns_providers"]),
        deploy_provider_count=len(cfg["deploy_providers"]),
        last_lines=lines, active_renewals=_active_lock_labels(),
    )


@bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page():
    cfg = store.load_config()
    if request.method == "POST":
        check_csrf()
        email = request.form.get("acme_email", "").strip()
        server_choice = request.form.get("acme_server_choice", "production")
        custom_server = request.form.get("acme_server_custom", "").strip()
        try:
            warn_days = int(request.form.get("expiry_warn_days", "").strip())
        except ValueError:
            warn_days = None

        error = None
        if warn_days is None or not 1 <= warn_days <= 60:
            error = "Expiry warning threshold must be a whole number of days between 1 and 60."
        elif not email or "@" not in email or email.startswith("@") or email.endswith("@"):
            error = "Enter a valid email address."
        else:
            domain_part = email.rsplit("@", 1)[-1].lower()
            if domain_part in PLACEHOLDER_EMAIL_DOMAINS:
                error = (
                    f"'{domain_part}' is a reserved/placeholder domain -- Let's Encrypt "
                    "will reject account registration with this address. Use a real, "
                    "monitored email address (this is where certificate expiration "
                    "warnings will be sent)."
                )

        if server_choice == "production":
            server = PRODUCTION_ACME_SERVER
        elif server_choice == "staging":
            server = STAGING_ACME_SERVER
        else:
            server = custom_server
            if not error and not server.startswith("https://"):
                error = "Custom ACME server URL must start with https://"

        if error:
            flash(error, "error")
        else:
            cfg["acme"]["email"] = email
            cfg["acme"]["server"] = server
            cfg["alerts"]["expiry_warn_days"] = warn_days
            store.save_config(cfg)
            flash("ACME settings updated.", "success")
            return redirect(url_for(".settings_page"))

    current_server = cfg["acme"].get("server", "")
    if current_server == PRODUCTION_ACME_SERVER:
        server_choice = "production"
    elif current_server == STAGING_ACME_SERVER:
        server_choice = "staging"
    else:
        server_choice = "custom"

    return render_template(
        "pa_acme/settings.html", cfg=cfg, server_choice=server_choice,
        production_server=PRODUCTION_ACME_SERVER, staging_server=STAGING_ACME_SERVER,
    )


@bp.route("/renew-now", methods=["POST"])
@login_required
def renew_now():
    check_csrf()
    if _active_lock_labels():
        flash(
            "One or more renewals or redeploys are currently running; "
            "wait for them to finish before renewing all domains.", "error",
        )
        return redirect(url_for("logs", source=PLUGIN_ID))
    try:
        _start("renew-ALL", "acme-renew.sh", [])
        flash(
            "Renewal started for all domains in the background. "
            "Refresh the log below to follow progress.", "success",
        )
    except Exception as exc:  # noqa: BLE001
        flash(f"Could not start renewal: {exc}", "error")
    return redirect(url_for("logs", source=PLUGIN_ID))


@bp.route("/domains/<path:name>/renew", methods=["POST"])
@login_required
def domain_renew(name):
    check_csrf()
    cfg = store.load_config()
    if not store.get_domain(cfg, name):
        abort(404)
    if _domain_busy(name):
        flash(f"A renewal or redeploy is already in progress for '{name}' (or for all domains).", "error")
        return redirect(url_for("logs", source=PLUGIN_ID))
    force = request.form.get("force") == "on"
    try:
        args = [name] + (["--force"] if force else [])
        _start(f"renew-{name}", "acme-renew.sh", args)
        suffix = " (forcing renewal outside the normal 30-day window)" if force else ""
        flash(
            f"Renewal started for '{name}' in the background{suffix}. "
            "Refresh the log below to follow progress.", "success",
        )
    except Exception as exc:  # noqa: BLE001
        flash(f"Could not start renewal for '{name}': {exc}", "error")
    return redirect(url_for("logs", source=PLUGIN_ID))


@bp.route("/domains/<path:name>/redeploy", methods=["POST"])
@login_required
def domain_redeploy(name):
    check_csrf()
    cfg = store.load_config()
    if not store.get_domain(cfg, name):
        abort(404)
    if not domain_logic.cert_lineage_dir(name, _live_dir()):
        flash(
            f"No certificate has been issued yet for '{name}' -- nothing to redeploy. "
            "Use 'Renew now' first.", "error",
        )
        return redirect(url_for(".domains_list"))
    if _domain_busy(name):
        flash(f"A renewal or redeploy is already in progress for '{name}' (or for all domains).", "error")
        return redirect(url_for("logs", source=PLUGIN_ID))
    try:
        _start(f"redeploy-{name}", "redeploy-cert.sh", [name])
        flash(
            f"Redeploy started for '{name}' in the background -- re-importing the existing "
            "certificate and committing it to the configured firewall target(s). No new "
            "ACME issuance is performed. Refresh the log below to follow progress.", "success",
        )
    except Exception as exc:  # noqa: BLE001
        flash(f"Could not start redeploy for '{name}': {exc}", "error")
    return redirect(url_for("logs", source=PLUGIN_ID))


@bp.route("/domains")
@login_required
def domains_list():
    cfg = store.load_config()
    rows = []
    for d in cfg["domains"]:
        rows.append({
            "entry": d,
            "additional_names_display": domain_logic.additional_names_display(d),
            "deploy_targets_display": domain_logic.deploy_targets_display(d, cfg["deploy_providers"]),
            "cert_expiry": domain_logic.cert_expiry(d["name"], _live_dir()),
            "renewal_in_progress": _renewal_in_progress(d["name"]),
            "redeploy_in_progress": _redeploy_in_progress(d["name"]),
            "has_cert": domain_logic.cert_lineage_dir(d["name"], _live_dir()) is not None,
        })
    return render_template("pa_acme/domains.html", rows=rows, any_renewal_in_progress=bool(_active_lock_labels()))


@bp.route("/domains/<path:name>/download")
@login_required
def domain_download(name):
    cfg = store.load_config()
    if not store.get_domain(cfg, name):
        abort(404)
    lineage_dir = domain_logic.cert_lineage_dir(name, _live_dir())
    if not lineage_dir:
        flash(f"No certificate has been issued yet for '{name}'.", "error")
        return redirect(url_for(".domains_list"))

    buf = io.BytesIO()
    included = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for fname in ("fullchain.pem", "cert.pem", "chain.pem", "privkey.pem"):
            fpath = os.path.join(lineage_dir, fname)
            if os.path.exists(fpath):
                zf.write(fpath, arcname=fname)
                included.append(fname)
    buf.seek(0)

    _audit(
        f"user '{current_user()}' downloaded certificate files for '{name}' "
        f"({', '.join(included)}) from {request.remote_addr}"
    )

    zip_name = f"{safe_cert_name(name)}-certs.zip"
    return send_file(buf, mimetype="application/zip", as_attachment=True, download_name=zip_name)


@bp.route("/domains/new", methods=["GET", "POST"])
@login_required
def domain_new():
    cfg = store.load_config()
    if request.method == "POST":
        check_csrf()
        name, entry, error = domain_logic.domain_from_form(cfg, request.form, TARGET_FIELDS)
        if error:
            flash(error, "error")
        elif store.get_domain(cfg, name):
            flash(f"A domain entry for '{name}' already exists.", "error")
        else:
            store.upsert_domain(cfg, name, entry)
            store.save_config(cfg)
            flash(f"Added domain {name}.", "success")
            return redirect(url_for(".domains_list"))
    return render_template(
        "pa_acme/domain_form.html", mode="new", entry=None, has_cert=False, redeploy_in_progress=False,
        additional_names_for_form=[], deploy_targets_for_form=[],
        providers=cfg["dns_providers"], deploy_providers=cfg["deploy_providers"],
        target_fields_schema=TARGET_FIELDS,
    )


@bp.route("/domains/<path:name>/edit", methods=["GET", "POST"])
@login_required
def domain_edit(name):
    cfg = store.load_config()
    entry = store.get_domain(cfg, name)
    if not entry:
        abort(404)
    if request.method == "POST":
        check_csrf()
        new_name, new_entry, error = domain_logic.domain_from_form(cfg, request.form, TARGET_FIELDS)
        if error:
            flash(error, "error")
        else:
            store.delete_domain(cfg, name)
            store.upsert_domain(cfg, new_name, new_entry)
            store.save_config(cfg)
            flash(f"Updated domain {new_name}.", "success")
            return redirect(url_for(".domains_list"))
    return render_template(
        "pa_acme/domain_form.html", mode="edit", entry=entry,
        has_cert=domain_logic.cert_lineage_dir(name, _live_dir()) is not None,
        redeploy_in_progress=_redeploy_in_progress(name),
        additional_names_for_form=domain_logic.additional_names_for_form(entry),
        deploy_targets_for_form=entry.get("deploy_targets", []),
        providers=cfg["dns_providers"], deploy_providers=cfg["deploy_providers"],
        target_fields_schema=TARGET_FIELDS,
    )


@bp.route("/domains/<path:name>/delete", methods=["POST"])
@login_required
def domain_delete(name):
    check_csrf()
    cfg = store.load_config()
    store.delete_domain(cfg, name)
    store.save_config(cfg)
    flash(f"Deleted domain {name}.", "success")
    return redirect(url_for(".domains_list"))


@bp.route("/deploy-providers/<name>/options")
@login_required
def deploy_provider_options(name):
    cfg = store.load_config()
    instance = cfg["deploy_providers"].get(name)
    if instance is None:
        return jsonify({"ok": False, "error": f"Unknown deploy target '{name}'"}), 404
    kwargs = {}
    if request.args.get("vsys"):
        kwargs["vsys"] = request.args.get("vsys")
    ok, result = test_connections.list_target_options(instance["type"], instance.get("settings", {}), **kwargs)
    if ok:
        return jsonify({"ok": True, "options": result})
    return jsonify({"ok": False, "error": result})


@bp.route("/dns-providers")
@login_required
def dns_providers_list():
    cfg = store.load_config()
    provider_labels = {k: v["label"] for k, v in PROVIDER_FIELDS.items()}
    return render_template(
        "pa_acme/dns_providers.html", providers=cfg["dns_providers"],
        provider_labels=provider_labels, mask=mask,
    )


@bp.route("/dns-providers/new", methods=["GET", "POST"])
@login_required
def dns_provider_new():
    cfg = store.load_config()
    selected_type = request.values.get("type", next(iter(PROVIDER_FIELDS)))
    if request.method == "POST":
        check_csrf()
        instance_name = request.form.get("instance_name", "").strip()
        provider_type = request.form.get("type", "").strip()
        if not instance_name or provider_type not in PROVIDER_FIELDS:
            flash("A unique name and a valid provider type are required.", "error")
        elif instance_name in cfg["dns_providers"]:
            flash(f"A DNS provider named '{instance_name}' already exists.", "error")
        else:
            settings = domain_logic.settings_from_form(PROVIDER_FIELDS, provider_type, existing_settings={}, form=request.form)
            store.upsert_dns_provider(cfg, instance_name, provider_type, settings)
            store.save_config(cfg)
            flash(f"Added DNS provider '{instance_name}'.", "success")
            return redirect(url_for(".dns_providers_list"))
        selected_type = provider_type or selected_type
    return render_template(
        "pa_acme/dns_provider_form.html", mode="new", instance_name="",
        provider_fields=PROVIDER_FIELDS, selected_type=selected_type,
        existing_settings={},
    )


@bp.route("/dns-providers/<instance_name>/edit", methods=["GET", "POST"])
@login_required
def dns_provider_edit(instance_name):
    cfg = store.load_config()
    instance = cfg["dns_providers"].get(instance_name)
    if not instance:
        abort(404)
    provider_type = instance["type"]
    if request.method == "POST":
        check_csrf()
        settings = domain_logic.settings_from_form(PROVIDER_FIELDS, provider_type, existing_settings=instance.get("settings", {}), form=request.form)
        store.upsert_dns_provider(cfg, instance_name, provider_type, settings)
        store.save_config(cfg)
        flash(f"Updated DNS provider '{instance_name}'.", "success")
        return redirect(url_for(".dns_providers_list"))
    return render_template(
        "pa_acme/dns_provider_form.html", mode="edit", instance_name=instance_name,
        provider_fields=PROVIDER_FIELDS, selected_type=provider_type,
        existing_settings=instance.get("settings", {}),
    )


@bp.route("/dns-providers/<instance_name>/delete", methods=["POST"])
@login_required
def dns_provider_delete(instance_name):
    check_csrf()
    cfg = store.load_config()
    used_by = store.dns_provider_in_use(cfg, instance_name)
    if used_by:
        flash(f"Cannot delete '{instance_name}' -- still used by domain(s): {', '.join(used_by)}.", "error")
    else:
        store.delete_dns_provider(cfg, instance_name)
        store.save_config(cfg)
        flash(f"Deleted DNS provider '{instance_name}'.", "success")
    return redirect(url_for(".dns_providers_list"))


@bp.route("/dns-providers/<instance_name>/test", methods=["POST"])
@login_required
def dns_provider_test(instance_name):
    check_csrf()
    cfg = store.load_config()
    instance = cfg["dns_providers"].get(instance_name)
    if not instance:
        abort(404)
    ok, message = test_connections.test_dns_provider(instance["type"], instance.get("settings", {}), instances=cfg["dns_providers"])
    if ok is True:
        flash(f"'{instance_name}': {message}", "success")
    elif ok is False:
        flash(f"'{instance_name}' test failed: {message}", "error")
    else:
        flash(f"'{instance_name}': {message}", "error")
    return redirect(url_for(".dns_providers_list"))





@bp.route("/deploy-providers")
@login_required
def deploy_providers_list():
    cfg = store.load_config()
    provider_labels = {k: v["label"] for k, v in INSTANCE_FIELDS.items()}
    return render_template(
        "pa_acme/deploy_providers.html", providers=cfg["deploy_providers"],
        provider_labels=provider_labels, mask=mask,
    )


@bp.route("/deploy-providers/new", methods=["GET", "POST"])
@login_required
def deploy_provider_new():
    cfg = store.load_config()
    selected_type = request.values.get("type", next(iter(INSTANCE_FIELDS)))
    if request.method == "POST":
        check_csrf()
        instance_name = request.form.get("instance_name", "").strip()
        provider_type = request.form.get("type", "").strip()
        if not instance_name or provider_type not in INSTANCE_FIELDS:
            flash("A unique name and a valid deploy target type are required.", "error")
        elif instance_name in cfg["deploy_providers"]:
            flash(f"A deploy target named '{instance_name}' already exists.", "error")
        else:
            settings = domain_logic.settings_from_form(INSTANCE_FIELDS, provider_type, existing_settings={}, form=request.form)
            store.upsert_deploy_provider(cfg, instance_name, provider_type, settings)
            store.save_config(cfg)
            flash(f"Added deploy target '{instance_name}'.", "success")
            return redirect(url_for(".deploy_providers_list"))
        selected_type = provider_type or selected_type
    return render_template(
        "pa_acme/deploy_provider_form.html", mode="new", instance_name="",
        provider_fields=INSTANCE_FIELDS, selected_type=selected_type,
        existing_settings={},
    )


@bp.route("/deploy-providers/<instance_name>/edit", methods=["GET", "POST"])
@login_required
def deploy_provider_edit(instance_name):
    cfg = store.load_config()
    instance = cfg["deploy_providers"].get(instance_name)
    if not instance:
        abort(404)
    provider_type = instance["type"]
    if request.method == "POST":
        check_csrf()
        settings = domain_logic.settings_from_form(INSTANCE_FIELDS, provider_type, existing_settings=instance.get("settings", {}), form=request.form)
        store.upsert_deploy_provider(cfg, instance_name, provider_type, settings)
        store.save_config(cfg)
        flash(f"Updated deploy target '{instance_name}'.", "success")
        return redirect(url_for(".deploy_providers_list"))
    return render_template(
        "pa_acme/deploy_provider_form.html", mode="edit", instance_name=instance_name,
        provider_fields=INSTANCE_FIELDS, selected_type=provider_type,
        existing_settings=instance.get("settings", {}),
    )


@bp.route("/deploy-providers/<instance_name>/delete", methods=["POST"])
@login_required
def deploy_provider_delete(instance_name):
    check_csrf()
    cfg = store.load_config()
    used_by = store.deploy_provider_in_use(cfg, instance_name)
    if used_by:
        flash(f"Cannot delete '{instance_name}' -- still used by domain(s): {', '.join(used_by)}.", "error")
    else:
        store.delete_deploy_provider(cfg, instance_name)
        store.save_config(cfg)
        flash(f"Deleted deploy target '{instance_name}'.", "success")
    return redirect(url_for(".deploy_providers_list"))


@bp.route("/deploy-providers/<instance_name>/test", methods=["POST"])
@login_required
def deploy_provider_test(instance_name):
    check_csrf()
    cfg = store.load_config()
    instance = cfg["deploy_providers"].get(instance_name)
    if not instance:
        abort(404)
    ok, message = test_connections.test_deploy_provider(instance["type"], instance.get("settings", {}))
    if ok is True:
        flash(f"'{instance_name}': {message}", "success")
    elif ok is False:
        flash(f"'{instance_name}' test failed: {message}", "error")
    else:
        flash(f"'{instance_name}': {message}", "error")
    return redirect(url_for(".deploy_providers_list"))




# --------------------------------------------------------------- this appliance's own web certificate

def _appliance_instances(cfg: dict) -> set:
    return {n for n, p in cfg["deploy_providers"].items() if p.get("type") == APPLIANCE_TYPE}


def _appliance_domains(cfg: dict) -> list:
    inst = _appliance_instances(cfg)
    return [d for d in cfg["domains"] if any(t.get("target") in inst for t in d.get("deploy_targets", []))]


def _default_hostname() -> str:
    fqdn = socket.getfqdn()
    return fqdn.lower() if HOSTNAME_RE.match(fqdn.lower()) else ""


@bp.route("/appliance")
@login_required
def appliance_cert():
    cfg = store.load_config()
    try:
        info, info_error = webcert.read_info(), None
    except webcert.WebCertError as exc:
        info, info_error = None, str(exc)
    managed = _appliance_domains(cfg)
    domain = managed[0]["name"] if managed else None
    server = cfg["acme"].get("server", "")
    return render_template(
        "pa_acme/appliance.html", info=info, info_error=info_error, last=webcert.last_apply(),
        domain=domain, dns_provider=managed[0]["dns_provider"] if managed else None,
        has_cert=bool(domain and domain_logic.cert_lineage_dir(domain, _live_dir())),
        busy=bool(domain and _domain_busy(domain)), dns_providers=sorted(cfg["dns_providers"]),
        acme_email=(cfg["acme"].get("email") or "").strip(), staging="staging" in server,
        suggested=_default_hostname(), watcher_active=webcert.restart_watcher_active(),
        web_port=webcert.web_port(),
    )


@bp.route("/appliance/setup", methods=["POST"])
@login_required
def appliance_setup():
    check_csrf()
    cfg = store.load_config()
    hostname = request.form.get("hostname", "").strip().lower().rstrip(".")
    dns_provider = request.form.get("dns_provider", "").strip()
    managed = _appliance_domains(cfg)
    error = None
    if managed:
        error = (f"This appliance's certificate is already managed through '{managed[0]['name']}'. "
                 "Remove that first to use a different hostname.")
    elif hostname.startswith("*."):
        error = "A wildcard name cannot be used here; enter the single hostname you browse to."
    elif not HOSTNAME_RE.match(hostname):
        error = "Enter a fully qualified hostname such as uapp.corp.example.com (not an IP address)."
    elif dns_provider not in cfg["dns_providers"]:
        error = "Select the DNS provider that hosts this name's zone."
    elif not (cfg["acme"].get("email") or "").strip():
        error = "Set the ACME account email first (Settings tab); Let's Encrypt requires it."
    elif APPLIANCE_TARGET in cfg["deploy_providers"] and cfg["deploy_providers"][APPLIANCE_TARGET].get("type") != APPLIANCE_TYPE:
        error = f"A different deploy target is already named '{APPLIANCE_TARGET}'. Rename it first."
    elif store.get_domain(cfg, hostname) is not None:
        error = (f"A domain entry for '{hostname}' already exists. Add the '{APPLIANCE_TARGET}' deploy target to it "
                 "on the Domains page instead.")
    if error:
        flash(error, "error")
        return redirect(url_for(".appliance_cert"))

    store.upsert_deploy_provider(cfg, APPLIANCE_TARGET, APPLIANCE_TYPE, {})
    store.upsert_domain(cfg, hostname, {
        "name": hostname, "dns_provider": dns_provider, "cert_name_prefix": "uapp-web",
        "deploy_targets": [{"target": APPLIANCE_TARGET}],
    })
    store.save_config(cfg)
    _audit(f"user '{current_user()}' set up automatic certificates for this appliance as '{hostname}'")
    try:
        _start(f"renew-{hostname}", "acme-renew.sh", [hostname])
        flash(f"Set up '{hostname}' and started issuing its certificate. The web UI restarts for a few seconds "
              "when the certificate is applied; then browse to the hostname.", "success")
    except Exception as exc:  # noqa: BLE001
        flash(f"Saved, but could not start issuance: {exc}", "error")
    return redirect(url_for(".appliance_cert"))


@bp.route("/appliance/remove", methods=["POST"])
@login_required
def appliance_remove():
    check_csrf()
    cfg = store.load_config()
    managed = _appliance_domains(cfg)
    if not managed:
        flash("This appliance's certificate is not managed here.", "error")
        return redirect(url_for(".appliance_cert"))
    inst = _appliance_instances(cfg)
    for d in managed:
        if _domain_busy(d["name"]):
            flash(f"A renewal or redeploy is in progress for '{d['name']}'; wait for it to finish.", "error")
            return redirect(url_for(".appliance_cert"))
    for d in managed:
        others = [t for t in d.get("deploy_targets", []) if t.get("target") not in inst]
        if others:
            d["deploy_targets"] = others          # the domain also feeds other targets: only detach this one
        else:
            store.delete_domain(cfg, d["name"])
    for name in list(inst):
        if not store.deploy_provider_in_use(cfg, name):
            store.delete_deploy_provider(cfg, name)
    store.save_config(cfg)
    _audit(f"user '{current_user()}' stopped managing this appliance's web certificate")
    flash("Automatic management removed. The certificate currently in use stays installed until it expires; "
          "its Let's Encrypt files are kept.", "success")
    return redirect(url_for(".appliance_cert"))
