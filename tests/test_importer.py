"""One-time import from a standalone PA-LE-APP appliance."""
import hashlib
import os

import pytest
import yaml

from uapp.core import notifications as n, paths
from uapp.plugins.pa_acme import config, importer


def tree_hash(root):
    h = hashlib.sha256()
    for dirpath, dirs, files in sorted(os.walk(root)):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            h.update(p.encode())
            h.update(os.readlink(p).encode() if os.path.islink(p) else open(p, "rb").read())
    return h.hexdigest()


@pytest.fixture
def legacy(tmp_path):
    root = tmp_path / "old" / "etc-acme-appliance"
    (root / "letsencrypt" / "renewal").mkdir(parents=True)
    (root / "letsencrypt" / "archive" / "vpn.example.com").mkdir(parents=True)
    (root / "letsencrypt" / "live" / "vpn.example.com").mkdir(parents=True)
    (root / "letsencrypt" / "accounts").mkdir()
    (root / "letsencrypt" / "accounts" / "acct.json").write_text("{}")
    arch = root / "letsencrypt" / "archive" / "vpn.example.com" / "cert1.pem"
    arch.write_text("CERT")
    os.symlink("../../archive/vpn.example.com/cert1.pem", root / "letsencrypt" / "live" / "vpn.example.com" / "cert.pem")
    old_le = str(root / "letsencrypt")
    (root / "letsencrypt" / "renewal" / "vpn.example.com.conf").write_text(
        f"archive_dir = {old_le}/archive/vpn.example.com\ncert = {old_le}/live/vpn.example.com/cert.pem\n"
        f"[renewalparams]\nconfig_dir = {old_le}\nwork_dir = /var/lib/acme-appliance/letsencrypt\n")
    (root / "webui-tls").mkdir()
    (root / "webui-tls" / "webui.crt").write_text("CRT")
    (root / "users.yaml").write_text(yaml.safe_dump({"users": {"cody": {"password_hash": "$2b$x", "totp_enabled": False}}}))
    cfg = {
        "acme": {"email": "ops@corp.test", "server": "https://acme-v02.api.letsencrypt.org/directory"},
        "dns_providers": {"azure1": {"type": "azure", "settings": {"zone": "example.com"}}},
        "panos_firewalls": {"fw1": {"hostname": "10.0.0.1", "api_key": "K"}},          # pre-multi-target shape
        "domains": [{"name": "vpn.example.com", "dns_provider": "azure1", "cert_name_prefix": "gp",
                     "panos_targets": [{"firewall": "fw1", "ssl_tls_profile": "SSL-GP"}]}],
        "notifications": {"enabled": True, "transport": "smtp", "from_address": "alerts@corp.test",
                          "recipients": ["noc@corp.test"], "subject_prefix": "[OLD]", "expiry_warn_days": 21,
                          "events": {"renewal_failed": True, "deploy_success": True, "cert_expiring": False,
                                     "dns_failure": True, "deploy_failed": True, "renewal_success": False},
                          "smtp": {"host": "mail.corp.test", "port": 25, "security": "none", "username": "",
                                   "password": "", "verify_tls": False}},
    }
    (root / "appliance.yaml").write_text(yaml.safe_dump(cfg))
    return root


def run(src, **kw):
    out = []
    rc = importer.plan_and_run(str(src), say=out.append, **{"dry_run": False, "force": False, **kw})
    return rc, "\n".join(out)


def test_import_brings_everything_across_and_leaves_the_source_untouched(legacy):
    before = tree_hash(legacy)
    rc, out = run(legacy)
    assert rc == 0 and tree_hash(legacy) == before
    cfg = config.load_config()
    assert cfg["acme"]["email"] == "ops@corp.test" and cfg["alerts"]["expiry_warn_days"] == 21
    assert cfg["deploy_providers"]["fw1"]["type"] == "panos"                         # legacy shape migrated on the way in
    assert cfg["domains"][0]["deploy_targets"][0] == {"target": "fw1", "cert_field_type": "ssl_tls_profile",
                                                      "cert_field_value": "SSL-GP"}
    assert "notifications" not in yaml.safe_load(open(config.config_path()))          # email settings are core's now
    s = n.load_settings()
    assert s["enabled"] and s["recipients"] == ["noc@corp.test"] and s["subject_prefix"] == "[OLD]"
    assert s["smtp"]["host"] == "mail.corp.test"
    assert s["events"]["pa-acme.renewal_failed"] is True and s["events"]["pa-acme.deploy_success"] is True
    assert s["events"]["pa-acme.cert_expiring"] is False
    assert "expiry_warn_days" not in s
    assert "cody" in yaml.safe_load(open(paths.users_file()))["users"]
    assert os.path.exists(os.path.join(paths.web_tls_dir(), "webui.crt"))


def test_certbot_state_is_copied_with_symlinks_and_renewal_paths_rewritten(legacy):
    run(legacy)
    new_le = os.path.join(paths.plugin_etc("pa-acme"), "letsencrypt")
    assert open(os.path.join(new_le, "accounts", "acct.json")).read() == "{}"
    link = os.path.join(new_le, "live", "vpn.example.com", "cert.pem")
    assert os.path.islink(link) and os.readlink(link) == "../../archive/vpn.example.com/cert1.pem"
    assert open(link).read() == "CERT"                                              # the relative link still resolves
    conf = open(os.path.join(new_le, "renewal", "vpn.example.com.conf")).read()
    assert str(legacy) not in conf and new_le in conf
    assert "work_dir = /var/lib/acme-appliance/letsencrypt" in conf                  # unrelated paths are left alone


def test_refuses_to_overwrite_without_force_and_force_keeps_a_backup(legacy):
    run(legacy)
    with pytest.raises(importer.ImportError_, match="already exists"):
        run(legacy)
    rc, _ = run(legacy, force=True)
    assert rc == 0
    etc = paths.plugin_etc("pa-acme")
    assert any(b.startswith("appliance-") for b in os.listdir(os.path.join(etc, "backups")))
    assert any(d.startswith("letsencrypt.bak-") for d in os.listdir(etc))             # the replaced certbot dir is kept
    assert open(os.path.join(etc, "letsencrypt", "live", "vpn.example.com", "cert.pem")).read() == "CERT"


def test_dry_run_writes_nothing(legacy):
    rc, out = run(legacy, dry_run=True)
    assert rc == 0 and "Dry run" in out and "1 domain(s)" in out
    assert not os.path.exists(config.config_path()) and not os.path.exists(paths.core_config())


def test_existing_core_sender_is_not_overwritten(legacy):
    mine = n.default_settings()
    mine.update(from_address="mine@corp.test", recipients=["me@corp.test"])
    n.save_settings(mine)
    rc, out = run(legacy)
    assert "leaving it alone" in out
    assert n.load_settings()["from_address"] == "mine@corp.test"
    rc, out = run(legacy, force=True)
    assert n.load_settings()["from_address"] == "alerts@corp.test"


def test_existing_users_are_not_replaced(legacy):
    yaml.safe_dump({"users": {"new-admin": {"password_hash": "x"}}}, open(paths.users_file(), "w"))
    run(legacy)
    assert list(yaml.safe_load(open(paths.users_file()))["users"]) == ["new-admin"]


def test_bad_source_is_a_clear_error(tmp_path):
    with pytest.raises(importer.ImportError_, match="No appliance.yaml"):
        run(tmp_path)
    (tmp_path / "appliance.yaml").write_text("just a string")
    with pytest.raises(importer.ImportError_, match="not a YAML mapping"):
        run(tmp_path)


def test_cli_entry_point_reports_errors_with_exit_code_1(tmp_path, capsys):
    from uapp.core import plugin_manager as pm
    assert pm.run_command("pa-acme", "import-legacy", ["--from", str(tmp_path)]) == 1
    assert "No appliance.yaml" in capsys.readouterr().err


def test_convert_notifications_handles_msp_and_missing_blocks():
    new, warn = importer.convert_notifications(None)
    assert warn == 14 and new["events"] == {}
    new, warn = importer.convert_notifications({"transport": "inherit", "recipients": ["a@b.co"], "events": {"bogus": True}})
    assert "transport" not in new and new["events"] == {}
