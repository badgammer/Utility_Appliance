"""The web shell: auth, plugin mounting and isolation, CSRF, notifications page, logs, and the pa-acme UI."""
import io
import json
import os
import sys
import zipfile

import pytest

from uapp.core import notifications, paths, plugin_manager as pm
from uapp.core.web import create_app
from plugin_factory import forget, make_plugin
from fakes import FakeSMTP
from qhelp import all_jobs, clear_queue, last_job

PW = "correct-horse-battery"


@pytest.fixture
def make_client():
    def build(logged_in=True):
        app = create_app()
        c = app.test_client()
        if logged_in:
            assert c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW}).status_code == 302
            assert c.post("/login", data={"username": "admin", "password": PW}).status_code == 302
        return app, c
    return build


def csrf(c, path="/account"):
    c.get(path)
    with c.session_transaction() as s:
        return s["csrf_token"]


def enable(pid, **env):
    pm.enable(pid, progress=lambda m: None)


@pytest.fixture
def demo_plugin(tmp_path, monkeypatch):
    root = tmp_path / "extra"
    root.mkdir()
    monkeypatch.setenv("UAPP_PLUGIN_PATH", str(root))
    monkeypatch.setenv("T_DEMO_LOG", str(tmp_path / "hooks.jsonl"))
    make_plugin(root)
    notifications.reset_registry()
    yield root
    forget()
    pth = sys.modules["uapp.plugins"].__path__
    if str(root) in pth:
        pth.remove(str(root))


# ------------------------------------------------------------------ auth

def test_anonymous_users_are_sent_to_login(make_client):
    app, c = make_client(logged_in=False)
    for path in ("/", "/plugins", "/logs", "/notifications", "/system", "/account"):
        r = c.get(path)
        assert r.status_code == 302 and "/setup" in r.headers["Location"] or "/login" in r.headers["Location"]


def test_setup_runs_once_and_validates_passwords(make_client):
    app, c = make_client(logged_in=False)
    assert c.post("/setup", data={"username": "a", "password": "short", "confirm": "short"}).status_code == 200
    assert c.post("/setup", data={"username": "a", "password": PW, "confirm": "different-one!"}).status_code == 200
    assert c.post("/setup", data={"username": "a", "password": PW, "confirm": PW}).status_code == 302
    assert c.get("/setup").status_code == 302                      # no second bootstrap
    assert c.post("/login", data={"username": "a", "password": "wrong-password"}).status_code == 200
    assert c.get("/", follow_redirects=False).status_code == 302   # failed login did not log in


@pytest.mark.parametrize("target,expected", [
    ("/plugins", "/plugins"), ("//evil.example", "/"), ("https://evil.example/x", "/"),
    ("javascript:alert(1)", "/"), ("", "/"),
])
def test_login_redirect_is_same_site_only(make_client, target, expected):
    app, c = make_client(logged_in=False)
    c.post("/setup", data={"username": "a", "password": PW, "confirm": PW})
    r = c.post("/login?next=" + target, data={"username": "a", "password": PW})
    assert r.status_code == 302 and r.headers["Location"] == expected


def test_account_password_change(make_client):
    app, c = make_client()
    tok = csrf(c, "/account")
    r = c.post("/account", data={"csrf_token": tok, "action": "change_password", "current_password": PW,
                                 "new_password": "another-long-password", "confirm_password": "another-long-password"},
               follow_redirects=True)
    assert b"Password updated" in r.data
    c.get("/logout")
    assert c.post("/login", data={"username": "admin", "password": "another-long-password"}).status_code == 302


def test_post_without_csrf_token_is_rejected(make_client):
    app, c = make_client()
    assert c.post("/account", data={"action": "disable_totp"}).status_code == 400
    assert c.post("/system/check", data={}).status_code == 400
    assert c.post("/notifications", data={}).status_code == 400


# ------------------------------------------------------------------ dashboard / plugins page / nav

def test_dashboard_without_plugins_explains_how_to_enable_one(make_client):
    app, c = make_client()
    r = c.get("/")
    assert r.status_code == 200 and b"No plugins enabled yet" in r.data and b"uappctl plugin enable pa-acme" in r.data


def test_enabled_plugin_appears_in_nav_dashboard_and_plugins_page(make_client):
    enable("pa-acme")
    app, c = make_client()
    r = c.get("/")
    assert b"Certificates" in r.data and b"Managed domains" in r.data and b'href="/p/pa-acme/"' in r.data
    page = c.get("/plugins").data.decode()
    assert "pa-acme" in page and "enabled" in page and "sudo uappctl plugin disable pa-acme" in page


def test_plugins_page_shows_available_and_invalid_plugins(make_client, demo_plugin):
    make_plugin(demo_plugin, pkg="t_bad", manifest_over={"id": "t-bad", "ports": ["nope"]})
    app, c = make_client()
    page = c.get("/plugins").data.decode()
    assert "t-demo" in page and "available" in page and "sudo uappctl plugin enable t-demo" in page
    assert "t_bad" in page and "was skipped" in page


def test_plugin_blueprint_only_mounted_when_enabled(make_client, demo_plugin):
    app, c = make_client()
    assert c.get("/p/t-demo/").status_code == 404
    enable("t-demo")
    app, c = make_client()                                   # the web service restarts on enable
    r = c.get("/p/t-demo/")
    assert r.status_code == 200 and b"DEMO-PAGE" in r.data
    assert b'href="/p/t-demo/"' in c.get("/").data           # nav entry
    assert b"Open demo" in c.get("/").data and b"things" in c.get("/").data   # widget card


def test_core_enforces_login_on_plugin_routes_even_if_plugin_forgot(make_client, demo_plugin):
    enable("t-demo")
    app, c = make_client(logged_in=False)
    c.post("/setup", data={"username": "a", "password": PW, "confirm": PW})
    r = c.get("/p/t-demo/")                                  # t-demo's index has no login_required decorator
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_plugin_post_routes_check_csrf(make_client, demo_plugin):
    enable("t-demo")
    app, c = make_client()
    assert c.post("/p/t-demo/mutate").status_code == 400
    assert c.post("/p/t-demo/mutate", data={"csrf_token": csrf(c)}).data == b"mutated"


def test_broken_plugin_is_isolated(make_client, demo_plugin):
    enable("pa-acme")
    enable("t-demo")
    (demo_plugin / "t_demo" / "web.py").write_text("raise ImportError('plugin web code is broken')\n")
    forget()
    app, c = make_client()
    assert c.get("/p/t-demo/").status_code == 404
    dash = c.get("/").data.decode()
    assert "t-demo" in dash and "failed to load" in dash and "plugin web code is broken" in dash
    assert "Managed domains" in dash                          # the healthy plugin still works
    assert c.get("/p/pa-acme/").status_code == 200
    assert "failed to load" in c.get("/plugins").data.decode()


def test_widget_failure_does_not_blank_the_dashboard(make_client, demo_plugin, monkeypatch):
    enable("t-demo")
    cls = pm.instance(pm.get("t-demo")).__class__
    monkeypatch.setattr(cls, "widget", lambda self, ctx: (_ for _ in ()).throw(RuntimeError("widget broke")))
    app, c = make_client()
    r = c.get("/")
    assert r.status_code == 200 and b"widget broke" in r.data


# ------------------------------------------------------------------ logs

def test_logs_pages_and_source_whitelist(make_client):
    enable("pa-acme")
    open(paths.plugin_log("pa-acme"), "w").write("line one\nline two\n")
    open(paths.core_log(), "w").write("core line\n") if os.path.isdir(paths.log_dir()) else None
    app, c = make_client()
    assert b"line two" in c.get("/logs?source=pa-acme").data
    assert c.get("/logs?source=../../etc/passwd").status_code == 404
    assert c.get("/logs?source=t-unknown").status_code == 404
    assert c.get("/logs?n=99999999").status_code == 200       # clamped, not an error


def test_the_home_page_has_no_log_window_but_the_logs_page_is_still_one_click_away(make_client):
    """The dashboard used to carry a "Recent appliance log activity" box. It was removed on request; the Logs page (top menu) is unchanged."""
    os.makedirs(paths.log_dir(), exist_ok=True)
    open(paths.core_log(), "w").write("a unique core log line\n")
    app, c = make_client()
    home = c.get("/").data.decode()
    assert c.get("/").status_code == 200
    assert "Recent appliance log activity" not in home and 'class="log-box"' not in home and "a unique core log line" not in home
    assert "no log entries yet" not in home
    assert f'href="{"/logs"}"' in home                                                   # the menu still links to the Logs page
    assert "a unique core log line" in c.get("/logs").data.decode()                       # and that page still shows the log


def test_the_home_page_does_not_read_the_log_file_at_all(make_client, monkeypatch):
    """With the box gone there is no reason to read the log on every dashboard load."""
    from uapp.core.web import views
    calls = []
    real = views.tail_file
    monkeypatch.setattr(views, "tail_file", lambda *a, **k: (calls.append(a), real(*a, **k))[1])
    app, c = make_client()
    assert c.get("/").status_code == 200 and calls == []
    c.get("/logs")
    assert len(calls) == 1                                                               # the Logs page still does


# ------------------------------------------------------------------ notifications

def test_notifications_page_lists_events_of_enabled_plugins_only(make_client):
    app, c = make_client()
    assert b"Certificate renewal failed" not in c.get("/notifications").data
    enable("pa-acme")
    app, c = make_client()
    page = c.get("/notifications").data.decode()
    assert "Certificate renewal failed" in page and 'name="event_pa-acme.renewal_failed"' in page


def test_notifications_save_and_test_buttons(make_client, tmp_path):
    enable("pa-acme")
    srv = FakeSMTP(tmp_path)
    try:
        app, c = make_client()
        tok = csrf(c, "/notifications")
        form = {"csrf_token": tok, "enabled": "on", "transport": "smtp", "recipients": "ops@x.com",
                "subject_prefix": "[T]", "smtp_host": "127.0.0.1", "smtp_port": str(srv.port), "smtp_security": "none",
                "from_address": "alerts@x.com", "event_pa-acme.renewal_failed": "on"}
        r = c.post("/notifications", data=form, follow_redirects=True)
        assert b"Notification settings saved" in r.data
        s = notifications.load_settings()
        assert s["enabled"] and s["recipients"] == ["ops@x.com"]
        assert s["events"]["pa-acme.renewal_failed"] is True and s["events"]["pa-acme.dns_failure"] is False
        r = c.post("/notifications/test", data={**form, "action": "send_test"})
        assert r.get_json()["ok"] is True and srv.messages and srv.messages[0][1]["Subject"] == "[T] Test message"
        bad = c.post("/notifications/test", data={**form, "smtp_port": "1", "action": "test_connection"})
        assert bad.get_json()["ok"] is False
        # invalid recipient is reported, not saved
        r = c.post("/notifications", data={**form, "recipients": "nope"}, follow_redirects=True)
        assert b"Not valid email addresses" in r.data and notifications.load_settings()["recipients"] == ["ops@x.com"]
    finally:
        srv.close()


def test_system_page_renders_without_systemd(make_client):
    app, c = make_client()
    assert c.get("/system").status_code == 200


# ------------------------------------------------------------------ pa-acme UI

@pytest.fixture
def acme(make_client, monkeypatch):
    enable("pa-acme")
    app, c = make_client()
    return c, all_jobs


def post(c, path, **data):
    return c.post("/p/pa-acme" + path, data={"csrf_token": csrf(c), **data}, follow_redirects=True)


def test_acme_settings_validation(acme):
    c, _ = acme
    r = post(c, "/settings", acme_email="me@example.com", acme_server_choice="production", expiry_warn_days="14")
    assert b"placeholder domain" in r.data
    r = post(c, "/settings", acme_email="ops@corp.test", acme_server_choice="custom",
             acme_server_custom="http://insecure", expiry_warn_days="14")
    assert b"must start with https://" in r.data
    r = post(c, "/settings", acme_email="ops@corp.test", acme_server_choice="staging", expiry_warn_days="0")
    assert b"between 1 and 60" in r.data
    r = post(c, "/settings", acme_email="ops@corp.test", acme_server_choice="staging", expiry_warn_days="21")
    assert b"ACME settings updated" in r.data
    from uapp.plugins.pa_acme import config
    cfg = config.load_config()
    assert cfg["acme"]["email"] == "ops@corp.test" and "staging" in cfg["acme"]["server"]
    assert cfg["alerts"]["expiry_warn_days"] == 21


def test_acme_provider_domain_flow(acme):
    c, started = acme
    from uapp.plugins.pa_acme import config
    r = post(c, "/dns-providers/new", instance_name="hook", type="generic_webhook",
             add_url="https://x/add", remove_url="https://x/rm", method="POST", propagation_seconds="5")
    assert b"Added DNS provider" in r.data
    r = post(c, "/deploy-providers/new", instance_name="fw1", type="panos", hostname="10.0.0.1", api_key="SECRETKEY123")
    assert b"Added deploy target" in r.data
    assert b"SECRETKEY123" not in c.get("/p/pa-acme/deploy-providers").data      # secrets are masked in the list
    r = post(c, "/domains/new", name="vpn.example.com", dns_provider="hook", cert_name_prefix="gp",
             **{"additional_name[]": ["vpn2.example.com", "other.example.org"],
                "additional_name_provider[]": ["", "hook"],
                "target_instance[]": ["fw1"],
                "target_config[]": [json.dumps({"cert_field_type": "ssl_tls_profile", "cert_field_value": "SSL-GP"})]})
    assert b"Added domain vpn.example.com" in r.data
    cfg = config.load_config()
    assert cfg["dns_providers"]["hook"]["type"] == "generic_webhook" and cfg["deploy_providers"]["fw1"]["type"] == "panos"
    dom = config.get_domain(cfg, "vpn.example.com")
    assert dom["deploy_targets"] == [{"target": "fw1", "cert_field_type": "ssl_tls_profile", "cert_field_value": "SSL-GP"}]
    assert dom["additional_names"] == ["vpn2.example.com", "other.example.org"]   # an override equal to the primary is stored plain
    r = post(c, "/domains/new", name="x.example.com", dns_provider="hook", cert_name_prefix="gp")
    assert b"At least one deploy target is required" in r.data
    r = post(c, "/domains/new", name="vpn.example.com", dns_provider="hook",
             **{"target_instance[]": ["fw1"], "target_config[]": [json.dumps({"cert_field_type": "ssl_tls_profile",
                                                                              "cert_field_value": "X"})]})
    assert b"already exists" in r.data
    # in-use protection
    r = post(c, "/dns-providers/hook/delete")
    assert b"still used by domain" in r.data
    r = post(c, "/deploy-providers/fw1/delete")
    assert b"still used by domain" in r.data
    assert b"vpn.example.com" in c.get("/p/pa-acme/domains").data
    # the renew buttons put a job in the REAL queue, keyed per domain; the worker (not the web process) runs it
    r = post(c, "/domains/vpn.example.com/renew")
    assert b"queued" in r.data and b"job #" in r.data
    j = last_job()
    assert (j["plugin"], j["command"], j["key"], j["args"], j["state"], j["source"]) == \
        ("pa-acme", "renew", "renew-vpn.example.com", ["vpn.example.com"], "queued", "web")
    assert j["requested_by"] == "admin" and j["grp"] == "certbot" and j["timeout_s"] == 7200
    r = post(c, "/domains/vpn.example.com/renew", force="on")               # same work again while it is still queued
    assert b"already in progress" in r.data and len(started()) == 1      # the route refuses a duplicate
    clear_queue()
    r = post(c, "/domains/vpn.example.com/renew", force="on")
    assert last_job()["args"] == ["vpn.example.com", "--force"]
    clear_queue()
    post(c, "/renew-now")
    j = last_job()
    assert j["key"] == "renew-ALL" and j["args"] == [] and j["command"] == "renew"
    assert post(c, "/domains/nope.example.com/renew").status_code == 404


def test_acme_renew_refused_while_busy(acme):
    c, started = acme
    from uapp.core import jobs
    from uapp.plugins.pa_acme import config
    cfg = config.load_config()
    config.upsert_domain(cfg, "a.example.com", {"name": "a.example.com", "dns_provider": "x", "cert_name_prefix": "p",
                                                "deploy_targets": []})
    config.save_config(cfg)
    assert jobs.enqueue("pa-acme", "renew", [], "renew-ALL")[0]             # "all domains" is queued/running
    r = post(c, "/domains/a.example.com/renew")
    assert b"already in progress" in r.data and len(started()) == 1
    r = post(c, "/renew-now")
    assert b"currently running" in r.data and len(started()) == 1


def test_acme_redeploy_needs_an_issued_certificate_and_download_zip(acme):
    c, started = acme
    from uapp.plugins.pa_acme import config
    cfg = config.load_config()
    config.upsert_domain(cfg, "a.example.com", {"name": "a.example.com", "dns_provider": "x", "cert_name_prefix": "p",
                                                "deploy_targets": []})
    config.save_config(cfg)
    r = post(c, "/domains/a.example.com/redeploy")
    assert b"nothing to redeploy" in r.data and started() == []
    live = os.path.join(paths.plugin_etc("pa-acme"), "letsencrypt", "live", "a.example.com")
    os.makedirs(live)
    for name in ("fullchain.pem", "privkey.pem"):
        open(os.path.join(live, name), "w").write(name)
    post(c, "/domains/a.example.com/redeploy")
    j = last_job()
    assert (j["command"], j["key"], j["args"], j["grp"]) == ("redeploy", "redeploy-a.example.com", ["a.example.com"], "certbot")
    r = c.get("/p/pa-acme/domains/a.example.com/download")
    assert r.status_code == 200 and r.mimetype == "application/zip"
    assert sorted(zipfile.ZipFile(io.BytesIO(r.data)).namelist()) == ["fullchain.pem", "privkey.pem"]


def test_acme_options_endpoint_unknown_target(acme):
    c, _ = acme
    r = c.get("/p/pa-acme/deploy-providers/ghost/options")
    assert r.status_code == 404 and r.get_json()["ok"] is False


def test_acme_pages_render_with_data(acme):
    c, _ = acme
    from uapp.plugins.pa_acme import config
    cfg = config.load_config()
    config.upsert_dns_provider(cfg, "azure1", "azure", {"tenant_id": "t", "zone": "example.com"})
    config.upsert_deploy_provider(cfg, "fw1", "panos", {"hostname": "1.1.1.1", "api_key": "abcdefgh"})
    config.upsert_domain(cfg, "*.example.com", {"name": "*.example.com", "dns_provider": "azure1", "cert_name_prefix": "w",
                                                 "additional_names": ["example.com"],
                                                 "deploy_targets": [{"target": "fw1", "cert_field_type": "ssl_tls_profile",
                                                                     "cert_field_value": "SSL-X"}]})
    config.save_config(cfg)
    for path in ("/", "/domains", "/domains/new", "/domains/*.example.com/edit", "/dns-providers",
                 "/dns-providers/azure1/edit", "/deploy-providers", "/deploy-providers/fw1/edit", "/settings"):
        r = c.get("/p/pa-acme" + path)
        assert r.status_code == 200, path
    page = c.get("/p/pa-acme/domains").data.decode()
    assert "SSL-X" in page and "example.com" in page
    form = c.get("/p/pa-acme/domains/*.example.com/edit").data.decode()
    assert "/p/pa-acme/deploy-providers/__NAME__/options" in form      # fetch URL is blueprint-aware, not hardcoded


# ------------------------------------------------------------------ unreadable plugin state must not take the UI down

def test_web_ui_stays_up_and_explains_when_plugins_yaml_cannot_be_read(make_client):
    enable("pa-acme")
    app, c = make_client()                                       # logged in; users.yaml is fine
    state = paths.plugin_state_file()
    os.chmod(state, 0o000) if os.geteuid() != 0 else open(state, "w").write("enabled: [unclosed")
    try:
        app, c = make_client(logged_in=False)                    # a fresh process starting up against the bad file
        assert c.post("/login", data={"username": "admin", "password": PW}).status_code == 302
        dash = c.get("/")
        assert dash.status_code == 200 and b"plugin list could not be read" in dash.data
        assert b"sudo systemctl restart uapp-web" in dash.data
        page = c.get("/plugins")
        assert page.status_code == 200 and b"Cannot read" in page.data
        assert c.get("/p/pa-acme/").status_code == 404           # nothing mounted from a record we could not read
        r = c.post("/plugins/pa-acme/action", data={"csrf_token": csrf(c, "/plugins"), "action": "disable",
                                                    "sudo_username": "x", "sudo_password": "y"}, follow_redirects=True)
        assert r.status_code == 200 and b"is not enabled" not in r.data      # not a misleading "not enabled"
    finally:
        os.chmod(state, 0o600) if os.geteuid() != 0 else None
