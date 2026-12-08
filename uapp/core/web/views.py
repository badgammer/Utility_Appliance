"""Core pages. Registered on the app directly (not a blueprint) so endpoint names stay short: 'dashboard', 'login'..."""
import os

from flask import abort, flash, jsonify, redirect, render_template, request, session, url_for

from uapp.core import auth, jobs, netcfg, network_action, notifications, paths, plugin_action, plugin_manager, system_updates
from uapp.core.web.security import check_csrf, current_user, login_required, safe_next


def tail_file(path: str, n: int) -> list:
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", errors="replace") as f:
            return f.readlines()[-n:]
    except OSError:
        return []


def register(app):
    # ------------------------------------------------------------------ auth
    @app.route("/setup", methods=["GET", "POST"])
    def setup():
        if auth.any_users_exist():
            return redirect(url_for("login"))
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            confirm = request.form.get("confirm", "")
            enable_totp = request.form.get("enable_totp") == "on"
            if not username or not password:
                flash("Username and password are required.", "error")
            elif password != confirm:
                flash("Passwords do not match.", "error")
            elif len(password) < 10:
                flash("Password must be at least 10 characters.", "error")
            else:
                totp_secret = auth.create_user(username, password, enable_totp)
                if enable_totp:
                    uri = auth.totp_provisioning_uri(username, totp_secret)
                    flash("Admin account created. Add this secret to your authenticator "
                          f"app before logging in: {totp_secret} ({uri})", "success")
                else:
                    flash("Admin account created. You can now log in.", "success")
                return redirect(url_for("login"))
        return render_template("setup.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not auth.any_users_exist():
            return redirect(url_for("setup"))
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if auth.verify_password(username, password):
                if auth.requires_totp(username):
                    session["pending_totp_user"] = username
                    return redirect(url_for("login_verify"))
                session["username"] = username
                return redirect(safe_next(request.args.get("next"), url_for("dashboard")))
            flash("Invalid username or password.", "error")
        return render_template("login.html")

    @app.route("/login/verify", methods=["GET", "POST"])
    def login_verify():
        username = session.get("pending_totp_user")
        if not username:
            return redirect(url_for("login"))
        if request.method == "POST":
            code = request.form.get("code", "").strip()
            if auth.verify_totp(username, code):
                session.pop("pending_totp_user", None)
                session["username"] = username
                return redirect(url_for("dashboard"))
            flash("Invalid authentication code.", "error")
        return render_template("login_verify.html")

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/account", methods=["GET", "POST"])
    @login_required
    def account():
        username = current_user()
        user = auth.load_users()["users"].get(username, {})
        if request.method == "POST":
            check_csrf()
            action = request.form.get("action")
            if action == "change_password":
                current_pw = request.form.get("current_password", "")
                new_pw = request.form.get("new_password", "")
                confirm = request.form.get("confirm_password", "")
                if not auth.verify_password(username, current_pw):
                    flash("Current password is incorrect.", "error")
                elif new_pw != confirm:
                    flash("New passwords do not match.", "error")
                elif len(new_pw) < 10:
                    flash("New password must be at least 10 characters.", "error")
                else:
                    auth.set_password(username, new_pw)
                    flash("Password updated.", "success")
            elif action == "enable_totp":
                secret = auth.set_totp(username, True)
                uri = auth.totp_provisioning_uri(username, secret)
                flash(f"MFA enabled. Add this secret to your authenticator app: {secret} ({uri})", "success")
            elif action == "disable_totp":
                auth.set_totp(username, False)
                flash("MFA disabled.", "success")
            return redirect(url_for("account"))
        return render_template("account.html", username=username, totp_enabled=user.get("totp_enabled", False))

    # ------------------------------------------------------------------ dashboard
    @app.route("/")
    @login_required
    def dashboard():
        cards = []
        for pid in plugin_manager.enabled_ids():
            if pid in app.config["PLUGIN_LOAD_ERRORS"]:
                continue
            m = plugin_manager.get(pid)
            try:
                w = plugin_manager.instance(m).widget(plugin_manager.context(m))
            except Exception as exc:  # noqa: BLE001 - one bad widget must not blank the dashboard
                w = {"title": m.name, "stats": [], "note": f"Widget failed: {type(exc).__name__}: {exc}"}
            if not w:
                continue
            link = None
            if w.get("link"):
                try:
                    link = url_for(w["link"])
                except Exception:  # noqa: BLE001
                    link = None
            cards.append({"id": pid, "title": w.get("title") or m.name, "stats": w.get("stats") or [],
                          "note": w.get("note") or "", "link": link,
                          "link_text": w.get("link_text") or "Open",
                          "health": plugin_manager.safe_health(m)})
        return render_template(
            "dashboard.html", cards=cards, load_errors=app.config["PLUGIN_LOAD_ERRORS"],
            state_problem=plugin_manager.state_problem(),
            any_available=bool(plugin_manager.discover()),
        )

    # ------------------------------------------------------------------ plugins
    @app.route("/plugins")
    @login_required
    def plugins_page():
        problem = plugin_manager.state_problem()
        state = {} if problem else plugin_manager.load_state()["enabled"]
        rows = []
        for pid, m in sorted(plugin_manager.discover().items()):
            enabled = pid in state
            rows.append({
                "m": m, "enabled": enabled, "since": state.get(pid, {}).get("enabled_at", ""),
                "installed_version": state.get(pid, {}).get("version", ""),
                "health": plugin_manager.safe_health(m) if enabled else None,
                "load_error": app.config["PLUGIN_LOAD_ERRORS"].get(pid),
                "tasks": [f"{t['command']} ({plugin_manager.task_schedule_text(t)})" for t in m.tasks],
                "services": plugin_manager.services_state(m) if enabled else [],
                "service_names": sorted(m.services),
            })
        st = plugin_action.get_status()
        running = plugin_action.is_running()
        if st.get("state") == "running" and not running:
            st = {**st, "state": "failed", "message": "The action stopped unexpectedly. See the log below."}
        return render_template("plugins.html", rows=rows, problems=plugin_manager.problems(), state_problem=problem, action_status=st,
                               action_running=running, action_log=plugin_action.get_log(),
                               sudo_group=system_updates.SUDO_GROUP)

    @app.route("/plugins/status")
    @login_required
    def plugin_action_status():
        st = plugin_action.get_status()
        running = plugin_action.is_running()
        if st.get("state") == "running" and not running:
            st = {**st, "state": "failed", "message": "The action stopped unexpectedly. See the log below."}
        return jsonify({"state": st.get("state", "idle"), "running": running})

    @app.route("/plugins/<plugin_id>/action", methods=["POST"])
    @login_required
    def plugin_action_route(plugin_id):
        check_csrf()
        action = request.form.get("action", "")
        username = request.form.get("sudo_username", "")
        password = request.form.get("sudo_password", "")
        try:
            system_updates.verify_step_up_credentials(username, password)
        except system_updates.StepUpAuthError as exc:
            flash(str(exc), "error")
            return redirect(url_for("plugins_page"))
        finally:
            password = None  # noqa: F841
        ok, message = plugin_action.request_action(action, plugin_id, current_user(), username.strip())
        flash(message, "success" if ok else "error")
        return redirect(url_for("plugins_page"))

    # ------------------------------------------------------------------ jobs
    JOB_STATES = ("active", "queued", "running", "succeeded", "failed", "timeout", "cancelled")

    @app.route("/jobs")
    @login_required
    def jobs_page():
        plugin = request.args.get("plugin") or None
        state = request.args.get("state") or None
        show_routine = request.args.get("routine") == "1"
        if state and state not in JOB_STATES:
            abort(400)
        if plugin and plugin not in plugin_manager.discover():
            abort(400)
        error, rows, worker = "", [], None
        try:
            rows = jobs.list_jobs(plugin=plugin, state=state, limit=100, include_routine=show_routine)
            worker = jobs.worker_status()
        except jobs.JobError as exc:
            error = str(exc)
        return render_template("jobs.html", rows=rows, worker=worker, error=error, plugin=plugin, state=state,
                               show_routine=show_routine,
                               states=JOB_STATES, plugins=sorted(plugin_manager.discover()))

    @app.route("/jobs/summary")
    @login_required
    def jobs_summary():
        h = jobs.queue_health()
        try:
            sig = jobs.summary()["signature"] if h["ok"] else ""
        except jobs.JobError:
            sig = ""
        return jsonify({"signature": sig, "queued": h["queued"], "running": h["running"],
                        "worker_alive": h["worker_alive"]})

    def _job_or_404(job_id):
        try:
            j = jobs.get(job_id)
        except jobs.JobError as exc:
            abort(503, str(exc))
        if j is None:
            abort(404)
        return j

    @app.route("/jobs/<int:job_id>")
    @login_required
    def job_detail(job_id):
        j = _job_or_404(job_id)
        return render_template("job_detail.html", j=j, output=jobs.log_tail(job_id))

    @app.route("/jobs/<int:job_id>/log")
    @login_required
    def job_log(job_id):
        j = _job_or_404(job_id)
        try:
            offset = int(request.args.get("offset", 0))
        except ValueError:
            offset = 0
        text, new_offset = jobs.read_log(job_id, offset)
        return jsonify({"text": text, "offset": new_offset, "state": j["state"], "active": j["active"],
                        "message": j["message"]})

    @app.route("/jobs/<int:job_id>/cancel", methods=["POST"])
    @login_required
    def job_cancel(job_id):
        check_csrf()
        _job_or_404(job_id)
        ok, message = jobs.cancel(job_id)
        flash(message, "success" if ok else "error")
        return redirect(url_for("job_detail", job_id=job_id))

    @app.route("/jobs/<int:job_id>/retry", methods=["POST"])
    @login_required
    def job_retry(job_id):
        check_csrf()
        _job_or_404(job_id)
        ok, result = jobs.retry(job_id, requested_by=current_user() or "")
        if ok:
            flash(f"Queued again as job #{result}.", "success")
            return redirect(url_for("job_detail", job_id=result))
        flash(str(result), "error")
        return redirect(url_for("job_detail", job_id=job_id))

    # ------------------------------------------------------------------ logs
    @app.route("/logs")
    @login_required
    def logs():
        n = max(1, min(int(request.args.get("n", 200) or 200), 5000))
        sources = {"core": paths.core_log()}
        for pid in plugin_manager.enabled_ids():
            sources[pid] = paths.plugin_log(pid)
        source = request.args.get("source", "core")
        if source not in sources:
            abort(404)
        try:
            active = [] if source == "core" else jobs.active(source)
        except jobs.JobError:
            active = []                      # the banner already says the queue is unusable
        return render_template("logs.html", lines=tail_file(sources[source], n), n=n, source=source,
                               sources=list(sources), log_path=sources[source], active=active)

    # ------------------------------------------------------------------ notifications
    def _notif_result(action: str, settings: dict):
        try:
            if action == "test_connection":
                return True, notifications.test_connection(settings)
            if action == "send_test":
                return True, notifications.send_test_email(settings)
            return False, "Unknown action."
        except notifications.NotificationError as exc:
            return False, str(exc)
        except Exception as exc:  # noqa: BLE001
            return False, f"Unexpected error: {exc}"

    @app.route("/notifications", methods=["GET", "POST"])
    @login_required
    def notifications_page():
        current = notifications.load_settings()
        settings = current
        if request.method == "POST":
            check_csrf()
            settings = notifications.settings_from_form(request.form, current)
            errors = notifications.validate(settings)
            if errors:
                for message in errors:
                    flash(message, "error")
            else:
                notifications.save_settings(settings)
                flash("Notification settings saved.", "success")
                return redirect(url_for("notifications_page"))
        return render_template("notifications.html", s=settings, groups=notifications.ui_events(),
                               test_url=url_for("notifications_test"))

    @app.route("/notifications/test", methods=["POST"])
    @login_required
    def notifications_test():
        check_csrf()
        current = notifications.load_settings()
        settings = notifications.settings_from_form(request.form, current)
        ok, message = _notif_result(request.form.get("action", ""), settings)
        return jsonify({"ok": ok, "message": message})

    # ------------------------------------------------------------------ system: network, host name, updates
    def _host_in_url() -> str:
        """The host part of the address the browser used (no port, no brackets)."""
        host = request.host or ""
        if host.startswith("["):
            return host[1:].split("]", 1)[0]
        return host.rsplit(":", 1)[0] if host.count(":") == 1 else host

    def _port_in_url() -> str:
        host = request.host or ""
        tail = host.rsplit(":", 1)[1] if (host.count(":") == 1 or "]:" in host) else ""
        return tail if tail.isdigit() else ""

    def _net_defaults(iface) -> dict:
        """What the network form starts from for one interface: the settings in force now, so switching DHCP to static begins with the
        address, gateway and DNS the appliance has right now instead of a blank."""
        p = iface.profile
        active = (iface.addresses[0] if iface.addresses else "")
        cidr = (p.addresses[0] if p and p.addresses else active)
        addr, _, prefix = cidr.partition("/")
        return {
            "interface": iface.name, "mode": "dhcp" if (p and p.method == "auto") else "static",
            "address": addr, "mask": prefix,
            "gateway": (p.gateway if p and p.gateway else iface.gateway),
            "dns": ", ".join(p.dns if p and p.dns else iface.dns),
            "search": ", ".join(p.search if p and p.search else iface.domains),
        }

    def _render_system(net_form: dict = None, hostname_value: str = None):
        net = netcfg.read_state()
        defaults = {i.name: _net_defaults(i) for i in net["interfaces"]}
        first = net["interfaces"][0].name if net["interfaces"] else ""
        form = net_form or defaults.get(first) or {"interface": "", "mode": "static", "address": "", "mask": "", "gateway": "", "dns": "", "search": ""}
        status = network_action.effective_status()
        return render_template(
            "system.html",
            check_status=system_updates.get_check_status(),
            apply_status=system_updates.get_last_apply_status(),
            check_in_progress=system_updates.is_check_in_progress(),
            update_in_progress=system_updates.is_update_in_progress(),
            sudo_group=system_updates.SUDO_GROUP,
            net=net, net_defaults=defaults, net_form=form, net_status=status,
            net_busy=status.get("state") in ("running", "pending"),
            hostname_value=hostname_value if hostname_value is not None else net["hostname"]["current"],
            connected_via=_host_in_url(), confirm_minutes=network_action.CONFIRM_SECONDS // 60,
        )

    @app.route("/system")
    @login_required
    def system_page():
        return _render_system()

    def _step_up_or_none():
        """None when the Linux sudo-user check passes, else the message to show. The password never leaves this function."""
        username = request.form.get("sudo_username", "")
        password = request.form.get("sudo_password", "")
        try:
            system_updates.verify_step_up_credentials(username, password)
            return None, username.strip()
        except system_updates.StepUpAuthError as exc:
            return str(exc), username.strip()
        finally:
            password = None  # noqa: F841

    @app.route("/system/hostname", methods=["POST"])
    @login_required
    def system_hostname():
        check_csrf()
        raw = request.form.get("hostname", "")
        try:
            netcfg.parse_hostname(raw)
        except netcfg.NetError as exc:
            flash(str(exc), "error")
            return _render_system(hostname_value=raw)
        problem, username = _step_up_or_none()
        if problem:
            flash(problem, "error")
            return _render_system(hostname_value=raw)
        ok, message = network_action.request_hostname(raw, current_user(), username)
        flash(message, "success" if ok else "error")
        return redirect(url_for("system_page")) if ok else _render_system(hostname_value=raw)

    @app.route("/system/network", methods=["POST"])
    @login_required
    def system_network():
        check_csrf()
        form = {k: request.form.get(k, "") for k in ("interface", "mode", "address", "mask", "gateway", "dns", "search")}
        try:
            req = netcfg.parse_network_request(form)
        except netcfg.NetError as exc:
            flash(str(exc), "error")
            return _render_system(net_form=form)
        problem, username = _step_up_or_none()
        if problem:
            flash(problem, "error")
            return _render_system(net_form=form)
        ok, message, queued = network_action.request_network(req, current_user(), username)
        if not ok:
            flash(message, "error")
            return _render_system(net_form=form)
        if queued:
            port = _port_in_url()
            if req.mode == "static":
                message += f" New address: https://{req.static.address}{':' + port if port else ''}/ . Open it, sign in, and press Confirm."
            else:
                message += " The new address comes from your DHCP server: find it there or on the VM console, open it, sign in, and press Confirm."
        flash(message, "success")
        return redirect(url_for("system_page"))

    @app.route("/system/network/confirm", methods=["POST"])
    @login_required
    def system_network_confirm():
        check_csrf()
        ok, message = network_action.confirm()
        flash(message, "success" if ok else "error")
        return redirect(url_for("system_page"))

    @app.route("/system/network/revert", methods=["POST"])
    @login_required
    def system_network_revert():
        check_csrf()
        ok, message = network_action.revert()
        flash(message, "success" if ok else "error")
        return redirect(url_for("system_page"))

    @app.route("/system/network/status.json")
    @login_required
    def system_network_status():
        st = network_action.effective_status(check_unit=False)
        body = {k: st.get(k) for k in ("state", "kind", "message", "seconds_left", "addresses", "step") if k in st}
        body.setdefault("state", "idle")
        resp = jsonify(body)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.route("/system/check", methods=["POST"])
    @login_required
    def system_check():
        check_csrf()
        ok, message = system_updates.trigger_check()
        flash(message, "success" if ok else "error")
        return redirect(url_for("system_page"))

    def _stepup(action_fn):
        username = request.form.get("sudo_username", "")
        password = request.form.get("sudo_password", "")
        try:
            ok, message = action_fn(username, password)
            flash(message, "success" if ok else "error")
        except system_updates.StepUpAuthError as exc:
            flash(str(exc), "error")
        finally:
            password = None  # noqa: F841
        return redirect(url_for("system_page"))

    @app.route("/system/apply", methods=["POST"])
    @login_required
    def system_apply():
        check_csrf()
        return _stepup(system_updates.trigger_apply_update)

    @app.route("/system/reboot", methods=["POST"])
    @login_required
    def system_reboot():
        check_csrf()
        return _stepup(system_updates.trigger_reboot)
