"""Web UI of the smtp-relay plugin, mounted by the core at /p/smtp-relay/ (login is enforced by the core)."""
import time

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for

from uapp.core import notifications, plugin_manager, system
from uapp.core.web.security import check_csrf, login_required
from uapp.plugins.smtp_relay import actions, config, spool
from uapp.plugins.smtp_relay.plugin import Plugin

PLUGIN_ID = "smtp-relay"
bp = Blueprint("smtp_relay", __name__, template_folder="templates")


def _ctx():
    return plugin_manager.context(PLUGIN_ID)


def _conn():
    return spool.connect(_ctx())


@bp.errorhandler(spool.SpoolError)
def _spool_unavailable(exc):
    return render_template("smtp_relay/error.html", message=str(exc)), 503


def age_text(seconds) -> str:
    if seconds is None:
        return "-"
    s = int(max(0, seconds))
    if s < 90:
        return f"{s}s"
    if s < 5400:
        return f"{s // 60}m"
    if s < 172800:
        return f"{s // 3600}h"
    return f"{s // 86400}d"


def present(item: dict, at: float) -> dict:
    d = dict(item)
    d["age"] = age_text(at - d["created"])
    d["to_text"] = ", ".join(d["rcpts"][:3]) + (f" and {len(d['rcpts']) - 3} more" if len(d["rcpts"]) > 3 else "")
    d["when"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(d["created"]))
    d["next_in"] = age_text(d["next_try"] - at) if d["state"] == "queued" and d["next_try"] > at + 1 else ""
    d["badge"] = {"queued": "badge-warn", "sending": "", "sent": "badge-ok", "failed": "badge-err"}.get(d["state"], "")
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
    ctx = _ctx()
    conn = _conn()
    try:
        at = time.time()
        hb, st = spool.read_heartbeat(conn), spool.stats(conn, at)
        recent = [present(i, at) for i in spool.list_items(conn, None, 10)]
        sig = spool.signature(conn)
    finally:
        conn.close()
    cfg = config.load(ctx)
    return render_template("smtp_relay/overview.html", hb=hb, st=st, recent=recent, cfg=cfg, health=_health(),
                           signature=sig, running=system.unit_active(plugin_manager.service_unit_name(PLUGIN_ID, "daemon")),
                           mailbox=actions.own_mailbox(ctx), unit=plugin_manager.service_unit_name(PLUGIN_ID, "daemon"),
                           oldest=age_text(st["oldest_age"]),
                           refused=sum(((hb or {}).get("counters") or {}).get("refused", {}).values()))


@bp.route("/status.json")
@login_required
def status_json():
    conn = _conn()
    try:
        hb = spool.read_heartbeat(conn)
        out = {"signature": spool.signature(conn), "heartbeat_age": hb["age"] if hb else None}
    finally:
        conn.close()
    return jsonify(out)


@bp.route("/test", methods=["POST"])
@login_required
def send_test():
    check_csrf()
    ok, message = actions.send_test(_ctx(), request.form.get("recipient", ""))
    flash(message, "success" if ok else "error")
    return redirect(url_for(".overview"))


# ------------------------------------------------------------------ queue

QUEUE_STATES = ("queued", "sending", "failed", "sent")


@bp.route("/queue")
@login_required
def queue():
    state = request.args.get("state") or None
    if state and state not in QUEUE_STATES:
        abort(400)
    try:
        page = max(0, int(request.args.get("page", 0)))
    except ValueError:
        page = 0
    conn = _conn()
    try:
        at = time.time()
        rows = [present(i, at) for i in spool.list_items(conn, state, 51, page * 50)]
        st = spool.stats(conn, at)
    finally:
        conn.close()
    return render_template("smtp_relay/queue.html", rows=rows[:50], more=len(rows) > 50, page=page, state=state,
                           states=QUEUE_STATES, st=st)


def _act(fn, ok_text: str, bad_text: str, redirect_to):
    conn = _conn()
    try:
        done = fn(conn)
    finally:
        conn.close()
    flash(ok_text if done else bad_text, "success" if done else "error")
    return redirect(redirect_to)


@bp.route("/queue/<int:item_id>/retry", methods=["POST"])
@login_required
def item_retry(item_id):
    check_csrf()
    cfg = config.load(_ctx())

    def fn(conn):
        item = spool.get(conn, item_id)
        if item is None:
            abort(404)
        if item["state"] == "failed":
            return spool.retry_failed(conn, item_id, cfg["retry_hours"]) > 0
        return spool.retry_now(conn, item_id)
    return _act(fn, f"Message #{item_id} will be tried again now.",
                f"Message #{item_id} cannot be retried (it is sending, already sent, or its body is no longer kept).",
                url_for(".queue", state=request.form.get("back") or None))


@bp.route("/queue/<int:item_id>/delete", methods=["POST"])
@login_required
def item_delete(item_id):
    check_csrf()

    def fn(conn):
        if spool.get(conn, item_id) is None:
            abort(404)
        return spool.delete(conn, item_id)
    return _act(fn, f"Deleted #{item_id}.", f"#{item_id} is being sent right now; try again in a moment.",
                url_for(".queue", state=request.form.get("back") or None))


@bp.route("/queue/retry-failed", methods=["POST"])
@login_required
def retry_all_failed():
    check_csrf()
    cfg = config.load(_ctx())
    conn = _conn()
    try:
        n = spool.retry_failed(conn, None, cfg["retry_hours"])
    finally:
        conn.close()
    flash(f"Queued {n} failed message(s) again." if n else "There are no failed messages that can be retried.",
          "success" if n else "error")
    return redirect(url_for(".queue", state="failed"))


# ------------------------------------------------------------------ settings

@bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    ctx = _ctx()
    cfg = config.load(ctx)
    list_keys = ("allowed_networks", "allowed_senders", "allowed_recipient_domains")
    lists = {k: "\n".join(cfg[k]) for k in list_keys}
    if request.method == "POST":
        check_csrf()
        new, errors = config.from_form(request.form)
        if errors:
            for e in errors:
                flash(e, "error")
            cfg = {**cfg, **{k: v for k, v in new.items() if k not in list_keys}}
            for k in ("sender_policy", "default_sender"):
                cfg[k] = request.form.get(k, cfg.get(k, ""))
            cfg["require_tls"] = request.form.get("require_tls") == "on"
            for k in config.LIMITS:
                cfg[k] = request.form.get(k, cfg[k])
            lists = {k: request.form.get(k, "") for k in list_keys}           # exactly what they typed, not a re-split copy
        else:
            config.save(ctx, new)
            flash("Settings saved. The running relay picks them up within a second; nobody is disconnected.", "success")
            return redirect(url_for(".settings"))
    core = notifications.load_settings()
    return render_template("smtp_relay/settings.html", cfg=cfg, limits=config.LIMITS, lists=lists,
                           core_mailbox=(core.get("from_address") or "").strip(),
                           m365_ok=all((core.get("m365") or {}).get(k) for k in ("tenant_id", "client_id", "client_secret")))
