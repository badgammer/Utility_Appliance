"""
The web shell. create_app() builds a Flask app with the core pages (login, dashboard, plugins,
notifications, logs, system updates, account) and mounts the web blueprint of every ENABLED plugin at
/p/<plugin-id>/. A plugin that fails to import is skipped and reported on the Plugins page; it never
takes the whole UI down.

Run under gunicorn:   gunicorn "uapp.core.web:create_app()"
"""
import logging
import os
import secrets

from flask import Flask, request, url_for

from uapp.core import jobs, network_action, paths, plugin_manager
from uapp.core.web import security

log = logging.getLogger("uapp.web")


def _load_or_create_secret_key() -> bytes:
    path = paths.secret_key_file()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read()
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def _mount_plugins(app: Flask) -> None:
    app.config["PLUGIN_LOAD_ERRORS"] = {}
    plugin_blueprints = set()

    @app.before_request
    def _plugins_require_login():
        # Enforced here, at the app level, for EVERY route of every plugin blueprint, so a plugin author
        # cannot forget a decorator. (Not attached to the blueprint itself: that would mutate a module-level
        # object that outlives this app, which Flask rejects once the blueprint has been registered.)
        if request.blueprint in plugin_blueprints:
            return security.require_login()
        return None

    for pid in plugin_manager.enabled_ids():
        m = plugin_manager.get(pid)
        ref = m.raw.get("web")
        if not ref:
            continue
        try:
            bp = plugin_manager.resolve(m, ref)
            app.register_blueprint(bp, url_prefix=f"/p/{pid}")
            plugin_blueprints.add(bp.name)
        except Exception as exc:  # noqa: BLE001 - isolate a broken plugin
            log.exception("Plugin '%s' failed to load its web UI", pid)
            app.config["PLUGIN_LOAD_ERRORS"][pid] = f"{type(exc).__name__}: {exc}"


def _queue_warning() -> str:
    """One line for the banner on every page, or "" when the queue and worker are fine. Never raises."""
    h = jobs.queue_health()
    if not h["ok"]:
        return f"The job queue cannot be used: {h['error']}"
    if not h["worker_alive"]:
        waiting = h["queued"] + h["running"]
        lead = (f"{waiting} job(s) are waiting but the job worker is not running." if waiting
                else "The job worker is not running, so scheduled and queued work will not start.")
        return (lead + " Start it with: sudo systemctl start uapp-worker  "
                "(diagnose: sudo uappctl jobs status; sudo journalctl -u uapp-worker -n 30)")
    if h["note"]:
        return f"The job worker is paused: {h['note']}"
    return ""


def create_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = _load_or_create_secret_key()
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("UAPP_UI_TLS", "1") == "1",
    )

    @app.context_processor
    def inject_globals():
        nav = []
        if security.current_user():
            for pid in plugin_manager.enabled_ids():
                if pid in app.config["PLUGIN_LOAD_ERRORS"]:
                    continue
                spec = plugin_manager.get(pid).nav
                if spec.get("endpoint"):
                    try:
                        nav.append({"label": spec.get("label") or pid, "url": url_for(spec["endpoint"]), "id": pid})
                    except Exception:  # noqa: BLE001 - bad endpoint name in a manifest
                        continue
        return {
            "queue_warning": _queue_warning() if security.current_user() else "",
            "csrf_token": security.csrf_token,
            "current_user": security.current_user(),
            "plugin_nav": nav,
            "system_updates_enabled": True,
            # A network change that is waiting for confirmation is shown on EVERY page: whoever signs in at the new address lands on the
            # dashboard, not on the System page, and must be able to confirm from wherever they are.
            "net_pending": network_action.banner_status() if security.current_user() else {},
        }

    @app.template_filter("datetime")
    def _fmt_datetime(ts):
        import time
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"

    from uapp.core.web import views
    views.register(app)
    _mount_plugins(app)
    return app
