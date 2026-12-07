"""
pa-acme: certificates for THIS appliance's own web UI. The deploy target, the real deploy hook installing a
certificate end to end, and the "This appliance" page.
"""
import os
import shutil
import subprocess
import sys

import pytest
import yaml

from uapp.core import notifications, paths, plugin_manager as pm, system, webcert as wc
from uapp.core.web import create_app
from uapp.plugins.pa_acme import config
from uapp.plugins.pa_acme.deploy_providers import (DeployProviderError, INSTANCE_FIELDS, PROVIDER_TYPES, TARGET_FIELDS,
                                                   get_provider)
from certs import make_pair
from qhelp import all_jobs, last_job

PW = "correct-horse-battery"
HOST = "uapp.corp.example.com"


@pytest.fixture
def tls(tmp_path):
    d = tmp_path / "uapp-root" / "etc" / "web-tls"
    d.mkdir(parents=True)
    return d


@pytest.fixture
def watcher(monkeypatch):
    monkeypatch.setattr(system, "unit_active", lambda name: name == wc.WATCHER_UNIT)


def install_self_signed(tls):
    crt, key = make_pair(tls.parent / "ss", name="ss", cn="uapp.local")
    shutil.copy(crt, wc.cert_path())
    shutil.copy(key, wc.key_path())


# ------------------------------------------------------------------ registry

def test_type_is_registered_with_no_fields_to_fill_in():
    assert PROVIDER_TYPES["uapp-web"].__name__ == "UappWebDeployProvider"
    assert INSTANCE_FIELDS["uapp-web"]["fields"] == [] and TARGET_FIELDS["uapp-web"]["fields"] == []
    assert "appliance" in INSTANCE_FIELDS["uapp-web"]["label"].lower()


# ------------------------------------------------------------------ the provider

def test_deploy_installs_the_certificate_and_requests_a_restart(tls, watcher):
    install_self_signed(tls)
    crt, key = make_pair(tls.parent / "lineage", name="fullchain", cn=HOST, issuer_cn="Test Root")
    get_provider("uapp-web", {}).deploy_certificate("uapp-web-20260101", crt, key, {"target": "this-appliance"}, HOST)
    assert wc.read_info()["subject_cn"] == HOST
    assert (tls / "restart-requested").exists()
    assert wc.read_info(wc.prev_paths()[0])["subject_cn"] == "uapp.local"       # the self-signed one is the rollback target


def test_deploying_the_same_certificate_again_is_a_quiet_no_op(tls, watcher):
    crt, key = make_pair(tls.parent / "lineage", name="fullchain", cn=HOST)
    p = get_provider("uapp-web", {})
    p.deploy_certificate("n", crt, key, {}, HOST)
    (tls / "restart-requested").unlink()
    p.deploy_certificate("n", crt, key, {}, HOST)
    assert not (tls / "restart-requested").exists()


def test_bad_pair_raises_deploy_provider_error_and_changes_nothing(tls, watcher):
    install_self_signed(tls)
    before = wc.read_info()["fingerprint"]
    crt, _ = make_pair(tls.parent / "l1", cn=HOST)
    _, other = make_pair(tls.parent / "l2", cn="other.example.com")
    with pytest.raises(DeployProviderError, match="does not match"):
        get_provider("uapp-web", {}).deploy_certificate("n", crt, other, {}, HOST)
    assert wc.read_info()["fingerprint"] == before


def test_missing_watcher_is_reported_but_the_certificate_is_installed(tls, monkeypatch):
    monkeypatch.setattr(system, "unit_active", lambda name: False)
    crt, key = make_pair(tls.parent / "lineage", cn=HOST)
    with pytest.raises(DeployProviderError, match="restart watcher.*not active"):
        get_provider("uapp-web", {}).deploy_certificate("n", crt, key, {}, HOST)
    assert wc.read_info()["subject_cn"] == HOST                       # installed; the marker waits for the watcher
    assert (tls / "restart-requested").exists()


def test_test_connection_reports_state_and_problems(tls, watcher, monkeypatch):
    p = get_provider("uapp-web", {})
    assert "no certificate is installed yet" in p.test_connection()
    install_self_signed(tls)
    msg = p.test_connection()
    assert "restart watcher is active" in msg and "self-signed" in msg
    monkeypatch.setattr(system, "unit_active", lambda name: False)
    with pytest.raises(DeployProviderError, match="restart watcher"):
        p.test_connection()
    monkeypatch.setattr(os, "access", lambda p_, m: False)
    with pytest.raises(DeployProviderError, match="cannot write"):
        p.test_connection()
    monkeypatch.undo()


def test_unreadable_current_certificate_is_a_provider_error(tls, watcher):
    open(wc.cert_path(), "w").write("junk")
    with pytest.raises(DeployProviderError, match="not a readable certificate"):
        get_provider("uapp-web", {}).test_connection()


# ------------------------------------------------------------------ the real deploy hook, end to end

def run_hook(tmp_path, cfg_path, lineage, domains):
    env = dict(os.environ, ACME_APPLIANCE_CONFIG=cfg_path, ACME_APPLIANCE_LOG=str(tmp_path / "deploy.log"),
               RENEWED_LINEAGE=str(lineage), RENEWED_DOMAINS=domains, PYTHONPATH=os.path.dirname(os.path.dirname(__file__)),
               UAPP_FAKE_SYSTEM="1")
    env.pop("ACME_APPLIANCE_REDEPLOY", None)
    return subprocess.run([sys.executable, "-m", "uapp.plugins.pa_acme.deploy_certificate"], env=env,
                          capture_output=True, text=True, timeout=60)


def test_certbot_deploy_hook_installs_the_certificate_as_the_web_certificate(tmp_path, tls):
    install_self_signed(tls)
    lineage = tmp_path / "live" / HOST
    crt, key = make_pair(tmp_path / "issued", name="x", cn=HOST, issuer_cn="Test Root")
    lineage.mkdir(parents=True)
    shutil.copy(crt, lineage / "fullchain.pem")
    shutil.copy(key, lineage / "privkey.pem")
    cfg = {"acme": {"email": "a@corp.test", "server": "x"}, "alerts": {"expiry_warn_days": 14},
           "dns_providers": {}, "deploy_providers": {"this-appliance": {"type": "uapp-web", "settings": {}}},
           "domains": [{"name": HOST, "dns_provider": "d", "cert_name_prefix": "uapp-web",
                        "deploy_targets": [{"target": "this-appliance"}]}]}
    cfg_path = tmp_path / "appliance.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg))
    r = run_hook(tmp_path, str(cfg_path), lineage, HOST)
    # The only complaint a test box can have is the missing restart watcher (no systemd here); the install itself worked.
    assert wc.read_info()["subject_cn"] == HOST
    assert (tls / "restart-requested").exists()
    assert "Successfully deployed" in open(tmp_path / "deploy.log").read() or "restart watcher" in r.stdout + open(tmp_path / "deploy.log").read()


# ------------------------------------------------------------------ the web page

@pytest.fixture
def ui(monkeypatch, tls):
    pm.enable("pa-acme", progress=lambda m: None)
    import uapp.plugins.pa_acme.web as web
    monkeypatch.setattr(web, "_default_hostname", lambda: "")
    app = create_app()
    c = app.test_client()
    c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    c.post("/login", data={"username": "admin", "password": PW})
    return c, all_jobs


def tok(c):
    c.get("/account")
    with c.session_transaction() as s:
        return s["csrf_token"]


def post(c, path, **data):
    return c.post("/p/pa-acme" + path, data={"csrf_token": tok(c), **data}, follow_redirects=True)


def prep_config(email="ops@corp.test", server="https://acme-v02.api.letsencrypt.org/directory", dns=True):
    cfg = config.load_config()
    cfg["acme"].update(email=email, server=server)
    if dns:
        config.upsert_dns_provider(cfg, "azure1", "azure", {"zone": "corp.example.com"})
    config.save_config(cfg)


def test_page_prompts_for_prerequisites_in_order(ui):
    c, _ = ui
    page = c.get("/p/pa-acme/appliance").data.decode()
    assert "You need a DNS provider first" in page and "does not" in page          # no provider
    prep_config(dns=False)
    assert "You need a DNS provider first" in c.get("/p/pa-acme/appliance").data.decode()
    prep_config(email="", dns=True)
    assert "Set the ACME account email first" in c.get("/p/pa-acme/appliance").data.decode()
    prep_config()
    page = c.get("/p/pa-acme/appliance").data.decode()
    assert "Set up and issue the certificate" in page and 'value="azure1"' in page


def test_page_shows_the_current_certificate_and_warns_when_self_signed(ui, tls):
    c, _ = ui
    assert "No web certificate is installed" in c.get("/p/pa-acme/appliance").data.decode()
    install_self_signed(tls)
    page = c.get("/p/pa-acme/appliance").data.decode()
    assert "uapp.local" in page and "self-signed: browsers warn" in page


def test_page_warns_when_the_restart_watcher_is_missing(ui):
    c, _ = ui
    assert "restart watcher is not running" in c.get("/p/pa-acme/appliance").data.decode()


def test_page_warns_about_the_staging_acme_server(ui):
    c, _ = ui
    prep_config(server="https://acme-staging-v02.api.letsencrypt.org/directory")
    assert "will NOT be trusted by browsers" in c.get("/p/pa-acme/appliance").data.decode()


def test_setup_creates_target_and_domain_and_starts_issuance(ui):
    c, started = ui
    prep_config()
    r = post(c, "/appliance/setup", hostname=" UAPP.Corp.Example.com. ", dns_provider="azure1")
    assert b"Set up" in r.data and b"queued issuing its certificate" in r.data
    cfg = config.load_config()
    assert cfg["deploy_providers"]["this-appliance"] == {"type": "uapp-web", "settings": {}}
    dom = config.get_domain(cfg, HOST)                                   # normalised: lower-cased, trailing dot dropped
    assert dom["dns_provider"] == "azure1" and dom["deploy_targets"] == [{"target": "this-appliance"}]
    (j,) = started()
    assert (j["plugin"], j["command"], j["key"], j["args"], j["state"]) == ("pa-acme", "renew", f"renew-{HOST}", [HOST], "queued")
    page = c.get("/p/pa-acme/appliance").data.decode()
    assert f"managed for <strong class=\"mono\">{HOST}</strong>" in page and "Stop managing" in page
    assert "Set up and issue the certificate" not in page


@pytest.mark.parametrize("host,expect", [
    ("*.corp.example.com", "wildcard"), ("10.1.2.3", "fully qualified hostname"), ("uapp", "fully qualified hostname"),
    ("", "fully qualified hostname"), ("bad_name.example.com", "fully qualified hostname"),
    ("-x.example.com", "fully qualified hostname"), ("a.b", "fully qualified hostname"),
])
def test_setup_rejects_bad_hostnames_and_changes_nothing(ui, host, expect):
    c, started = ui
    prep_config()
    r = post(c, "/appliance/setup", hostname=host, dns_provider="azure1")
    assert expect.encode() in r.data and started() == []
    assert config.load_config()["domains"] == [] and "this-appliance" not in config.load_config()["deploy_providers"]


def test_setup_rejects_unknown_provider_missing_email_and_double_setup(ui):
    c, started = ui
    prep_config()
    assert b"Select the DNS provider" in post(c, "/appliance/setup", hostname=HOST, dns_provider="nope").data
    prep_config(email="")
    assert b"Set the ACME account email first" in post(c, "/appliance/setup", hostname=HOST, dns_provider="azure1").data
    prep_config()
    post(c, "/appliance/setup", hostname=HOST, dns_provider="azure1")
    r = post(c, "/appliance/setup", hostname="other.corp.example.com", dns_provider="azure1")
    assert b"already managed through" in r.data and len(started()) == 1


def test_setup_refuses_to_hijack_an_existing_domain_or_a_foreign_target_name(ui):
    c, started = ui
    prep_config()
    cfg = config.load_config()
    config.upsert_domain(cfg, HOST, {"name": HOST, "dns_provider": "azure1", "cert_name_prefix": "x", "deploy_targets": []})
    config.save_config(cfg)
    assert b"already exists" in post(c, "/appliance/setup", hostname=HOST, dns_provider="azure1").data
    cfg = config.load_config()
    config.delete_domain(cfg, HOST)
    config.upsert_deploy_provider(cfg, "this-appliance", "panos", {"hostname": "1.1.1.1"})
    config.save_config(cfg)
    assert b"different deploy target is already named" in post(c, "/appliance/setup", hostname=HOST, dns_provider="azure1").data
    assert started() == []


def test_setup_requires_csrf_and_login(ui, tls):
    c, _ = ui
    prep_config()
    assert c.post("/p/pa-acme/appliance/setup", data={"hostname": HOST, "dns_provider": "azure1"}).status_code == 400
    anon = create_app().test_client()
    r = anon.post("/p/pa-acme/appliance/setup", data={})
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_buttons_post_to_the_existing_renew_and_redeploy_routes(ui, tls):
    c, started = ui
    prep_config()
    post(c, "/appliance/setup", hostname=HOST, dns_provider="azure1")
    from qhelp import clear_queue
    clear_queue()                                                              # frees renew-<HOST>: one active job per key
    page = c.get("/p/pa-acme/appliance").data.decode()
    assert f'action="/p/pa-acme/domains/{HOST}/renew"' in page
    assert "Re-apply the existing certificate" not in page                         # nothing issued yet
    live = os.path.join(paths.plugin_etc("pa-acme"), "letsencrypt", "live", HOST)
    os.makedirs(live)
    for n in ("fullchain.pem", "privkey.pem"):
        open(os.path.join(live, n), "w").write(n)
    page = c.get("/p/pa-acme/appliance").data.decode()
    assert "Re-apply the existing certificate" in page and f'action="/p/pa-acme/domains/{HOST}/redeploy"' in page
    post(c, f"/domains/{HOST}/renew", force="on")
    assert last_job()["args"] == [HOST, "--force"]


def test_busy_state_disables_buttons_and_auto_refreshes(ui):
    c, _ = ui
    prep_config()
    post(c, "/appliance/setup", hostname=HOST, dns_provider="azure1")
    from uapp.core import jobs
    from qhelp import clear_queue
    clear_queue()
    assert jobs.enqueue("pa-acme", "renew", [HOST], f"renew-{HOST}")[0]            # a renewal for this domain is queued
    page = c.get("/p/pa-acme/appliance").data.decode()
    assert "issuing or applying the certificate" in page and "location.reload()" in page and "disabled" in page
    assert b"is in progress" in post(c, "/appliance/remove").data


def test_remove_detaches_cleanly_and_keeps_other_targets(ui):
    c, _ = ui
    prep_config()
    post(c, "/appliance/setup", hostname=HOST, dns_provider="azure1")
    assert b"is in progress" in post(c, "/appliance/remove").data              # the issuance job is still queued
    from qhelp import clear_queue
    clear_queue()
    r = post(c, "/appliance/remove")
    assert b"Automatic management removed" in r.data
    cfg = config.load_config()
    assert cfg["domains"] == [] and "this-appliance" not in cfg["deploy_providers"]
    assert b"not managed here" in post(c, "/appliance/remove").data
    # a domain that also feeds a firewall keeps the firewall target
    post(c, "/appliance/setup", hostname=HOST, dns_provider="azure1")
    clear_queue()
    cfg = config.load_config()
    config.upsert_deploy_provider(cfg, "fw1", "panos", {"hostname": "1.1.1.1"})
    cfg["domains"][0]["deploy_targets"].append({"target": "fw1", "cert_field_type": "ssl_tls_profile",
                                                "cert_field_value": "P"})
    config.save_config(cfg)
    post(c, "/appliance/remove")
    cfg = config.load_config()
    assert [t["target"] for t in cfg["domains"][0]["deploy_targets"]] == ["fw1"]
    assert "fw1" in cfg["deploy_providers"] and "this-appliance" not in cfg["deploy_providers"]


def test_last_apply_status_is_shown(ui, tls):
    c, _ = ui
    wc.record("rolled_back", "Restored the previous certificate (uapp.local).")
    page = c.get("/p/pa-acme/appliance").data.decode()
    assert "rolled back" in page and "Restored the previous certificate" in page
    wc.record("pending", "x")
    assert "waiting for the web UI restart" in c.get("/p/pa-acme/appliance").data.decode()


def test_generic_deploy_target_form_offers_the_type_with_help(ui):
    c, _ = ui
    page = c.get("/p/pa-acme/deploy-providers/new?type=uapp-web").data.decode()
    assert "This appliance (web UI certificate)" in page and "nothing to configure" in page.lower()


def test_new_alert_event_is_registered_and_on_by_default():
    ev = notifications.events()["pa-acme.appliance_cert_rollback"]
    assert ev["default"] is True and ev["key_label"] == "Host"
    assert "ROLLED BACK" in ev["subject"]
