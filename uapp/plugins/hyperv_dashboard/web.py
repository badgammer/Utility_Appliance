"Web UI of the hyperv-dashboard plugin, mounted by the core at /p/hyperv-dashboard/ (login is enforced by the core)."
import contextlib
import csv
import io
import ipaddress
import time

from flask import Blueprint, Response, abort, flash, redirect, render_template, request, url_for

from uapp.core import plugin_manager, system
from uapp.core.web.security import check_csrf, current_user, login_required
from uapp.plugins.hyperv_dashboard import alerts, certs, charts, config, fmt, history, installer, localscan, queries, transport
from uapp.plugins.hyperv_dashboard import db as hvdb
from uapp.plugins.hyperv_dashboard.model import COLLECTORS, is_address

PLUGIN_ID = "hyperv-dashboard"
bp = Blueprint("hyperv_dashboard", __name__, template_folder="templates")
RANGES = {"6h": 6, "24h": 24, "7d": 168, "30d": 720}

for _name, _fn in (("hv_bytes", fmt.bytes_), ("hv_mb", fmt.mb), ("hv_pct", fmt.pct), ("hv_dur", fmt.duration), ("hv_ago", fmt.ago),
                   ("hv_when", fmt.when), ("hv_ms", fmt.ms), ("hv_day", fmt.day)):
    bp.add_app_template_filter(_fn, _name)


def _ctx():
    return plugin_manager.context(PLUGIN_ID)


@contextlib.contextmanager
def _db():
    conn = hvdb.connect(_ctx())
    try:
        yield conn
    finally:
        conn.close()


@bp.errorhandler(hvdb.HvError)
def _unavailable(exc):
    return render_template("hyperv_dashboard/error.html", message=str(exc)), 503


@bp.app_template_global("hv_spark")
def _spark(points, **kw):
    return charts.spark(points, **kw)


@bp.app_template_global("hv_chart")
def _chart(points, **kw):
    return charts.chart(points, **kw)


@bp.context_processor
def _nav():
    """Counts for the tabs. A broken database must not take the page's frame down with it."""
    try:
        with _db() as conn:
            return {"hv_open_alerts": sum(v for k, v in queries.alert_counts(conn).items() if k != "info")}
    except Exception:  # noqa: BLE001
        return {"hv_open_alerts": None}


def _since() -> tuple:
    key = request.args.get("range", "6h")
    key = key if key in RANGES else "6h"
    return key, RANGES[key]


def vm_css(state: str) -> str:
    s = state or ""
    if s == "Running":
        return "ok"
    if "Critical" in s:
        return "err"
    if s in ("Off", ""):
        return ""
    return "warn"


bp.add_app_template_global(vm_css, "hv_vm_css")


def _int_arg(name: str, default: int = 0) -> int:
    try:
        return max(0, int(request.args.get(name, default)))
    except ValueError:
        return default


# ------------------------------------------------------------------ overview
@bp.route("/")
@login_required
def overview():
    cfg = config.load(_ctx())
    with _db() as conn:
        now = time.time()
        return render_template(
            "hyperv_dashboard/overview.html", t=queries.totals(conn), clusters=queries.clusters(conn), hosts=queries.hosts(conn),
            alerts=queries.alerts_open(conn)[:10], problem=config.ready(cfg), unlisted=queries.unlisted_hosts(conn),
            nodes=queries.nodes(conn, cfg["nodes"]), hb=hvdb.read_heartbeat(conn), now=now,
            running=system.unit_active(plugin_manager.service_unit_name(PLUGIN_ID, "collector")))


# ------------------------------------------------------------------ hosts
@bp.route("/hosts")
@login_required
def hosts_page():
    cluster = request.args.get("cluster", "")
    with _db() as conn:
        rows = queries.hosts(conn, cluster or None)
        spark = {h["host_id"]: history.points(conn, "host", h["host_id"], "cpu_pct", 6, int(time.time()), 60) for h in rows}
        return render_template("hyperv_dashboard/hosts.html", hosts=rows, spark=spark, cluster=cluster, clusters=queries.clusters(conn),
                               nodes=queries.nodes(conn, config.load(_ctx())["nodes"]))


@bp.route("/hosts/<host_id>")
@login_required
def host_page(host_id):
    rkey, hours = _since()
    with _db() as conn:
        h = queries.host(conn, host_id)
        if h is None:
            abort(404)
        now = int(time.time())
        vm_rows, _total = queries.vms(conn, host_id=host_id, per_page=500)
        return render_template(
            "hyperv_dashboard/host.html", h=h, nics=queries.host_nics(conn, host_id), vms=vm_rows, rkey=rkey, ranges=list(RANGES),
            cpu=history.points(conn, "host", host_id, "cpu_pct", hours, now), mem=history.points(conn, "host", host_id, "mem_used_pct", hours, now),
            alerts=[a for a in queries.alerts_open(conn) if a["entity_id"] == host_id],
            stats=[s for s in queries.collector_stats(conn) if h.get("node") and s["node"] == h["node"]])


# ------------------------------------------------------------------ VMs
@bp.route("/vms")
@login_required
def vms_page():
    args = {k: request.args.get(k, "") for k in ("q", "state", "host", "cluster", "flag", "sort")}
    page = _int_arg("page")
    with _db() as conn:
        rows, total = queries.vms(conn, args["q"].strip(), args["state"], args["host"], args["cluster"], args["flag"], args["sort"] or "name", page)
        now = int(time.time())
        spark = {v["vm_id"]: history.points(conn, "vm", v["vm_id"], "cpu_pct", 6, now, 40) for v in rows if v["state"] == "Running"}
        return render_template("hyperv_dashboard/vms.html", vms=rows, total=total, page=page, per_page=queries.PER_PAGE, f=args, spark=spark,
                               hosts=queries.hosts(conn), clusters=queries.clusters(conn))


@bp.route("/vms/<vm_id>")
@login_required
def vm_page(vm_id):
    rkey, hours = _since()
    with _db() as conn:
        v = queries.vm(conn, vm_id)
        if v is None:
            abort(404)
        now = int(time.time())
        return render_template(
            "hyperv_dashboard/vm.html", v=v, disks=queries.vm_disks(conn, vm_id), nics=queries.vm_nics(conn, vm_id), rkey=rkey, ranges=list(RANGES),
            cpu=history.points(conn, "vm", vm_id, "cpu_pct", hours, now), assigned=history.points(conn, "vm", vm_id, "mem_assigned_mb", hours, now),
            demand=history.points(conn, "vm", vm_id, "mem_demand_mb", hours, now), alerts=[a for a in queries.alerts_open(conn) if a["entity_id"] == vm_id])


# ------------------------------------------------------------------ storage and findings
@bp.route("/storage")
@login_required
def storage_page():
    with _db() as conn:
        now = int(time.time())
        rows = queries.csvs(conn)
        spark = {c["csv_id"]: history.points(conn, "csv", c["csv_id"], "free_pct", 24 * 7, now, 80) for c in rows}
        return render_template("hyperv_dashboard/storage.html", csvs=rows, spark=spark, s=queries.storage(conn),
                               warn=config.load(_ctx())["csv_warn_pct"], crit=config.load(_ctx())["csv_crit_pct"])


@bp.route("/findings")
@login_required
def findings_page():
    with _db() as conn:
        return render_template("hyperv_dashboard/findings.html", f=queries.findings(conn), hours=config.load(_ctx())["finding_hours"])


def _csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@bp.route("/findings/export.csv")
@login_required
def findings_export():
    kind = request.args.get("kind", "orphans")
    if kind not in ("orphans", "cbt"):
        abort(400)
    with _db() as conn:
        rows = queries.findings(conn)[kind]
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["volume", "path", "size_bytes", "file_size_bytes", "modified_utc", "kind"])
    for r in rows:
        w.writerow([_csv_safe(r["csv"]), _csv_safe(r["path"]), r["size_bytes"] or "", r["file_size_bytes"] or "", fmt.when(r["modified_at"]), r["file_kind"]])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=hyperv-{kind}.csv"})


# ------------------------------------------------------------------ alerts
@bp.route("/alerts")
@login_required
def alerts_page():
    with _db() as conn:
        return render_template("hyperv_dashboard/alerts.html", open_=queries.alerts_open(conn), recent=queries.alerts_recent(conn, 60))


@bp.route("/alerts/<int:alert_id>/ack", methods=["POST"])
@login_required
def alert_ack(alert_id):
    check_csrf()
    with _db() as conn:
        ok = alerts.acknowledge(conn, alert_id, current_user() or "", int(time.time()))
        if ok:
            hvdb.audit(conn, current_user() or "", "alert.acknowledge", str(alert_id), True, request.remote_addr or "")
    flash("Acknowledged." if ok else "That alert is no longer open.", "success" if ok else "error")
    return redirect(url_for(".alerts_page"))


# ------------------------------------------------------------------ nodes and collectors
@bp.route("/collectors")
@login_required
def collectors_page():
    cfg = config.load(_ctx())
    with _db() as conn:
        stats = queries.collector_stats(conn)
        return render_template("hyperv_dashboard/collectors.html", nodes=queries.nodes(conn, cfg["nodes"]), stats=stats,
                               failures=queries.recent_failures(conn, 40), cfg=cfg, specs=COLLECTORS, hb=hvdb.read_heartbeat(conn),
                               running=system.unit_active(plugin_manager.service_unit_name(PLUGIN_ID, "collector")))


def _listed_host(cfg: dict) -> dict:
    """What to pre-fill in the installer form: when exactly one host is listed, the address or name the appliance uses for it. The certificate
    must carry exactly what the appliance connects to, so the form should start from it rather than from a blank."""
    nodes = cfg.get("nodes") or []
    if len(nodes) != 1:
        return {"dns": "", "ip": ""}
    return {"dns": "", "ip": nodes[0]} if is_address(nodes[0]) else {"dns": nodes[0], "ip": ""}


@bp.route("/nodes", methods=["GET", "POST"])
@login_required
def nodes_page():
    ctx = _ctx()
    cfg = config.load(ctx)
    form_vals = None
    if request.method == "POST":
        check_csrf()
        new, errors = config.from_form(request.form, cfg)
        if errors:
            for e in errors:
                flash(e, "error")
            form_vals = config.echo(request.form, cfg)
        else:
            config.save(ctx, new)
            with _db() as conn:
                hvdb.audit(conn, current_user() or "", "settings.save", f"{len(new['nodes'])} node(s)", True, request.remote_addr or "")
            flash("Saved. The collector picks the new settings up within a couple of seconds; nothing is restarted.", "success")
            return redirect(url_for(".nodes_page"))
    shown = form_vals or cfg
    with _db() as conn:
        singles = [(h["name"], localscan.suggest(conn, h["host_id"])) for h in queries.hosts(conn) if not h["is_clustered"]]
        return render_template("hyperv_dashboard/nodes.html", cfg=shown, limits=config.LIMITS, auths=config.AUTHS, has_password=bool(cfg["password"]),
                               nodes=queries.nodes(conn, cfg["nodes"]), unlisted=queries.unlisted_hosts(conn), problem=config.ready(cfg),
                               single_hosts=[(n, f) for n, f in singles], max_folders=config.MAX_SCAN_FOLDERS, appliance_ip=appliance_address(),
                               listed_host=_listed_host(cfg),
                               ca_certs=[certs.describe(d) for d in certs.pem_to_ders(cfg['ca_pem'])])


@bp.route("/nodes/test", methods=["POST"])
@login_required
def node_test():
    check_csrf()
    cfg = config.load(_ctx())
    node = (request.form.get("node") or "").strip()
    if node not in cfg["nodes"]:
        flash("That node is not in the saved list. Save the list first.", "error")
    elif not cfg["username"] or not cfg["password"]:
        flash("Enter and save the connect account's username and password first.", "error")
    else:
        tr = transport.make_transport(_ctx(), cfg)
        try:
            r = transport.test_node(tr, node)
        finally:
            tr.close()
        if r["ok"]:
            flash(r["message"], "success")
        else:
            flash(f"{node}: {r['message']}" + (f" ({r['detail']})" if r.get("detail") else ""), "error")
    return redirect(url_for(".nodes_page"))


def _cert_node():
    """(node, cfg, None) for a valid certificate request, else (None, cfg, flash message). The node must be one that is in the SAVED list: this
    page makes the appliance open a connection, so it is never pointed at an address typed into the request."""
    cfg = config.load(_ctx())
    node = (request.form.get("node") or "").strip()
    if node not in cfg["nodes"]:
        return None, cfg, "That node is not in the saved list. Save the list first."
    if not cfg["ssl"]:
        return None, cfg, "HTTPS is switched off for the connection, so there is no certificate to check. Tick 'Use HTTPS' and save first."
    return node, cfg, None


@bp.route("/nodes/cert", methods=["POST"])
@login_required
def node_cert():
    """What certificate does this host present, and why does the appliance accept or refuse it?"""
    check_csrf()
    node, cfg, problem = _cert_node()
    if problem:
        flash(problem, "error")
        return redirect(url_for(".nodes_page"))
    rep = certs.inspect(node, cfg["port"], cfg["ca_pem"])
    return render_template("hyperv_dashboard/cert.html", rep=rep, node=node, verify_on=cfg["verify_tls"])


@bp.route("/nodes/cert/trust", methods=["POST"])
@login_required
def node_cert_trust():
    """Save the certificate the host presents as trusted. It is fetched AGAIN here and refused if it is not the one the operator was shown
    (same fingerprint), is not self-signed, does not cover the host's name or address, or is outside its dates."""
    check_csrf()
    node, cfg, problem = _cert_node()
    if problem:
        flash(problem, "error")
        return redirect(url_for(".nodes_page"))
    shown = (request.form.get("fingerprint") or "").strip().upper()
    if request.form.get("confirm") != "1":
        flash("Tick the box to confirm the fingerprint matches the one on the host.", "error")
        return redirect(url_for(".nodes_page"))
    rep = certs.inspect(node, cfg["port"], cfg["ca_pem"])
    if not rep["connected"]:
        flash(rep["error"], "error")
    elif rep["fingerprint"] != shown:
        flash("The certificate the host presents is not the one you were shown (its fingerprint changed). Nothing was saved. Check it again.", "error")
    elif not rep["can_trust"]:
        flash("That certificate cannot be trusted this way: " + (rep["findings"][0] if rep["findings"] else "it does not qualify."), "error")
    else:
        try:
            cfg["ca_pem"] = certs.append_pem(cfg["ca_pem"], rep["pem"])
            config.save(_ctx(), cfg)
        except certs.CertError as exc:
            flash(str(exc), "error")
            return redirect(url_for(".nodes_page"))
        with _db() as conn:
            hvdb.audit(conn, current_user() or "", "certificate.trust", f"{node} {rep['fingerprint']}", True, request.remote_addr or "")
        flash(f"Trusted. The appliance will now accept the certificate of {node} (SHA-256 {rep['fingerprint'][:23]}...)."
              + ("" if cfg["verify_tls"] else " Certificate checking is still off: tick \"Check the node's TLS certificate\" and save to use it."), "success")
    return redirect(url_for(".nodes_page"))


@bp.route("/nodekit.zip")
@login_required
def nodekit():
    """The node kit (module, installer, probe, setup notes) as one download. The same bytes the one-file installer carries."""
    return Response(installer.kit_zip(), mimetype="application/zip", headers={"Content-Disposition": "attachment; filename=HvDash-NodeKit.zip"})


def appliance_address() -> str:
    """The address the browser used to reach this appliance, if it is an IP address (so the install form can suggest it as the only
    address the host's firewall should accept). A name, or anything unusual, gives ''. The operator sees and can change it."""
    host = (request.host or "").strip()
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return ""


@bp.route("/installer.ps1")
@login_required
def installer_script():
    """A one-file installer for a host, with the kit inside it and the form's settings filled in. Contains no secret."""
    params, errors = installer.parse(request.args)
    if errors:
        for e in errors:
            flash(e, "error")
        return redirect(url_for(".nodes_page") + "#install")
    data = installer.build(params, plugin_version=_plugin_version())
    try:
        with _db() as conn:
            hvdb.audit(conn, current_user() or "", "installer.download", params.mode + (" https" if params.mode == "local" and params.https else ""),
                       True, request.remote_addr or "")
    except hvdb.HvError:
        pass                                                      # the download does not depend on the database being healthy
    return Response(data, mimetype="text/plain", headers={
        "Content-Disposition": f"attachment; filename={installer.FILENAME}", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


def _plugin_version() -> str:
    try:
        return plugin_manager.get(PLUGIN_ID).version
    except plugin_manager.PluginError:
        return ""


# ------------------------------------------------------------------ search
@bp.route("/search")
@login_required
def search_page():
    q = (request.args.get("q") or "").strip()
    with _db() as conn:
        rows = queries.search(conn, q) if q else []
    return render_template("hyperv_dashboard/search.html", q=q, rows=rows)
