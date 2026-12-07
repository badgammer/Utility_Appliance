"""Web UI of the ping-monitor plugin, mounted by the core at /p/ping-monitor/ (login is enforced by the core)."""
import time

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for

from uapp.core import jobs, plugin_manager
from uapp.core.web.security import check_csrf, current_user, login_required
from uapp.plugins.ping_monitor import config, db, engine, validate
from uapp.plugins.ping_monitor.plugin import Plugin
from uapp.plugins.ping_monitor.validate import ValidationError

PLUGIN_ID = "ping-monitor"
bp = Blueprint("ping_monitor", __name__, template_folder="templates")

_ORDER = {"down": 0, "unreachable": 1, "unknown": 2, "up": 3}


def _ctx():
    return plugin_manager.context(PLUGIN_ID)


def _conn():
    return db.connect(_ctx())


@bp.errorhandler(db.MonitorError)
def _db_unavailable(exc):
    return render_template("ping_monitor/error.html", message=str(exc)), 503


def present(d: dict, at: float) -> dict:
    """The display fields for a device row (everything is plain text; the template escapes it)."""
    d = dict(d)
    if not d["enabled"]:
        label, badge = "paused", ""
    elif d["state"] == "up":
        label, badge = ("up", "badge-ok") if not d["fail_streak"] else (f"up ({d['fail_streak']} missed)", "badge-warn")
    elif d["state"] == "down":
        label, badge = "DOWN", "badge-err"
    elif d["state"] == "unreachable":
        label, badge = "unreachable", "badge-warn"
    else:
        label, badge = ("checking" + (f" ({d['fail_streak']} missed)" if d["fail_streak"] else "")), ""
    d.update(label=label, badge=badge,
             held=engine.fmt_duration(at - d["since"]) if d["since"] and d["enabled"] else "",
             checked=(engine.fmt_duration(at - d["last_check"]) + " ago") if d["last_check"] else "never",
             rtt=f"{d['last_rtt_ms']:.1f} ms" if d["last_rtt_ms"] is not None else "",
             check=f"TCP {d['port']}" if d["check_type"] == "tcp" else "ping")
    return d


def _health():
    try:
        return Plugin().health(_ctx())
    except Exception as exc:  # noqa: BLE001
        return {"status": "fail", "detail": f"{type(exc).__name__}: {exc}"}


# ------------------------------------------------------------------ overview

@bp.route("/")
@login_required
def overview():
    conn = _conn()
    try:
        at = time.time()
        rows = [present(d, at) for d in db.list_devices(conn)]
        stats = db.overview_stats(conn, at)
        counts = db.counts(conn)
        last = db.meta_get(conn, "last_sweep_at")
        sig = db.signature(conn)
    finally:
        conn.close()
    for r in rows:
        r["strip"] = (stats.get(r["id"]) or {}).get("strip") or []
        r["uptime24"] = (stats.get(r["id"]) or {}).get("uptime24")
    rows.sort(key=lambda r: (99 if not r["enabled"] else _ORDER.get(r["state"], 9), r["name"].lower()))
    return render_template("ping_monitor/overview.html", rows=rows, counts=counts, health=_health(), signature=sig,
                           last_sweep_age=(at - float(last)) if last else None,
                           last_sweep_text=(engine.fmt_duration(at - float(last)) + " ago") if last else "never")


@bp.route("/status.json")
@login_required
def status_json():
    conn = _conn()
    try:
        last = db.meta_get(conn, "last_sweep_at")
        out = {"signature": db.signature(conn), "counts": db.counts(conn),
               "last_sweep_age": (time.time() - float(last)) if last else None}
    finally:
        conn.close()
    return jsonify(out)


@bp.route("/sweep-now", methods=["POST"])
@login_required
def sweep_now():
    check_csrf()
    ok, result = jobs.enqueue(PLUGIN_ID, "sweep", [], "sweep", source="web", requested_by=current_user() or "")
    flash("A sweep was queued; the results appear here within a few seconds." if ok
          else f"Not queued: {result}", "success" if ok else "error")
    return redirect(url_for(".overview"))


# ------------------------------------------------------------------ one device

@bp.route("/devices/<int:device_id>")
@login_required
def device_page(device_id):
    conn = _conn()
    try:
        d = db.device_with_state(conn, device_id)
        if d is None:
            abort(404)
        at = time.time()
        info = present(d, at)
        strip = db.strip(conn, device_id, at)
        events = db.recent_events(conn, device_id, 50)
        up24, up30 = db.uptime_24h(conn, device_id, at), db.uptime_days(conn, device_id, 30, at)
    finally:
        conn.close()
    for e in events:
        e["when"] = engine.fmt_time(e["ts"])
    return render_template("ping_monitor/device.html", d=info, strip=strip, events=events, up24=up24, up30=up30)


def _form_values(form, d=None) -> dict:
    return {
        "name": form.get("name", d["name"] if d else ""), "host": form.get("host", d["host"] if d else ""),
        "check_type": form.get("check_type", d["check_type"] if d else "ping"),
        "port": form.get("port", (d["port"] or "") if d else ""),
        "parent": form.get("parent", (d["parent_id"] or "") if d else ""),
        "down_after": form.get("down_after", (d["down_after"] or "") if d else ""),
        "notes": form.get("notes", d["notes"] if d else ""),
        "enabled": (form.get("enabled") == "on") if form else (d["enabled"] if d else True),
    }


def _parent_choices(conn, exclude_id=None):
    return [{"id": r["id"], "name": r["name"]} for r in db.list_devices(conn) if r["id"] != exclude_id]


@bp.route("/devices/new", methods=["GET", "POST"])
@login_required
def device_new():
    conn = _conn()
    try:
        if request.method == "POST":
            check_csrf()
            v = _form_values(request.form)
            try:
                did = db.add_device(conn, name=v["name"], host=v["host"], check_type=v["check_type"], port=v["port"],
                                    enabled=v["enabled"], parent=v["parent"], down_after=v["down_after"],
                                    notes=v["notes"])
                flash(f"Added {validate.clean_name(v['name'])}. It is checked on the next sweep (within a minute).", "success")
                return redirect(url_for(".device_page", device_id=did))
            except ValidationError as exc:
                flash(str(exc), "error")
        else:
            v = {"name": "", "host": "", "check_type": "ping", "port": "", "parent": "", "down_after": "",
                 "notes": "", "enabled": True}
        return render_template("ping_monitor/device_form.html", mode="new", v=v, parents=_parent_choices(conn),
                               d=None)
    finally:
        conn.close()


@bp.route("/devices/<int:device_id>/edit", methods=["GET", "POST"])
@login_required
def device_edit(device_id):
    conn = _conn()
    try:
        d = db.get_device(conn, device_id)
        if d is None:
            abort(404)
        if request.method == "POST":
            check_csrf()
            v = _form_values(request.form, d)
            try:
                db.update_device(conn, device_id, name=v["name"], host=v["host"], check_type=v["check_type"],
                                 port=v["port"], enabled=v["enabled"], parent=v["parent"],
                                 down_after=v["down_after"], notes=v["notes"])
                flash("Saved.", "success")
                return redirect(url_for(".device_page", device_id=device_id))
            except ValidationError as exc:
                flash(str(exc), "error")
        else:
            v = _form_values({}, d)
        return render_template("ping_monitor/device_form.html", mode="edit", v=v, d=d,
                               parents=_parent_choices(conn, device_id))
    finally:
        conn.close()


@bp.route("/devices/<int:device_id>/delete", methods=["POST"])
@login_required
def device_delete(device_id):
    check_csrf()
    conn = _conn()
    try:
        d = db.get_device(conn, device_id)
        if d is None:
            abort(404)
        db.delete_device(conn, device_id)
    finally:
        conn.close()
    flash(f"Deleted {d['name']}.", "success")
    return redirect(url_for(".overview"))


@bp.route("/devices/<int:device_id>/toggle", methods=["POST"])
@login_required
def device_toggle(device_id):
    check_csrf()
    conn = _conn()
    try:
        d = db.get_device(conn, device_id)
        if d is None:
            abort(404)
        db.set_enabled(conn, device_id, not d["enabled"])
    finally:
        conn.close()
    flash(f"{d['name']} {'paused' if d['enabled'] else 'resumed'}.", "success")
    return redirect(url_for(".device_page", device_id=device_id))


# ------------------------------------------------------------------ bulk add / settings

@bp.route("/bulk", methods=["GET", "POST"])
@login_required
def bulk():
    text, errors = "", []
    if request.method == "POST":
        check_csrf()
        text = request.form.get("devices", "")
        rows, errors = validate.parse_bulk(text)
        if not errors and not rows:
            errors = ["Nothing to add: paste at least one device."]
        if not errors:
            conn = _conn()
            try:
                db.add_many(conn, rows)
                flash(f"Added {len(rows)} device(s). They are checked on the next sweep (within a minute).", "success")
                return redirect(url_for(".overview"))
            except ValidationError as exc:
                errors = [str(exc)]
            finally:
                conn.close()
    return render_template("ping_monitor/bulk.html", text=text, errors=errors, max_lines=validate.MAX_BULK_LINES)


@bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    ctx = _ctx()
    cfg = config.load(ctx)
    if request.method == "POST":
        check_csrf()
        new, errors = config.parse_form(request.form)
        if errors:
            for e in errors:
                flash(e, "error")
            cfg = {**cfg, **{k: request.form.get(k, cfg[k]) for k in cfg}}
        else:
            config.save(ctx, new)
            flash("Settings saved. They apply from the next sweep.", "success")
            return redirect(url_for(".settings"))
    return render_template("ping_monitor/settings.html", cfg=cfg, limits=config.LIMITS)
