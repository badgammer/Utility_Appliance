"""
Session, login and CSRF helpers shared by the core UI and every plugin blueprint.

The plugin manager attaches require_login() to each plugin blueprint's before_request, so a plugin
author cannot forget to protect a route. Plugins still call check_csrf() in their POST handlers
(the core cannot know which routes mutate state) and put csrf_token() in their forms.
"""
import secrets
from urllib.parse import urlparse

from flask import abort, redirect, request, session, url_for


def current_user():
    return session.get("username")


def require_login():
    """before_request hook: redirect anonymous users to the login page."""
    if not current_user():
        return redirect(url_for("login", next=request.path))
    return None


def login_required(view):
    def wrapped(*args, **kwargs):
        resp = require_login()
        return resp if resp is not None else view(*args, **kwargs)
    wrapped.__name__ = view.__name__
    return wrapped


def csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def check_csrf() -> None:
    token = request.form.get("csrf_token", "")
    if not token or not secrets.compare_digest(token, session.get("csrf_token", "")):
        abort(400, "Invalid or missing CSRF token. Please retry.")


def safe_next(target: str, default: str) -> str:
    """Only allow same-site relative redirects after login (no open redirect)."""
    if not target:
        return default
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/") or target.startswith("//"):
        return default
    return target
