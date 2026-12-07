"""uappctl: argument handling, exit codes and what it prints."""
import os
import subprocess

from uapp import cli
from uapp.core import plugin_manager as pm, system

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(*argv):
    return cli.main(list(argv))


def test_plugin_list_shows_state(capsys):
    assert main("plugin", "list") == 0
    out = capsys.readouterr().out
    assert "pa-acme" in out and "available" in out
    main("plugin", "enable", "pa-acme")
    capsys.readouterr()
    main("plugin", "list")
    assert "enabled" in capsys.readouterr().out


def test_enable_status_disable_roundtrip(capsys):
    assert main("plugin", "enable", "pa-acme") == 0
    out = capsys.readouterr().out
    assert "Installing OS packages: certbot, openssl" in out and "enable complete" in out
    assert pm.is_enabled("pa-acme")
    rc = main("plugin", "status")
    out = capsys.readouterr().out
    assert "pa-acme" in out and rc in (1, 2)             # not configured yet (no email, no domains): warn or fail
    assert main("plugin", "disable", "pa-acme") == 0
    assert not pm.is_enabled("pa-acme")
    assert main("plugin", "disable", "pa-acme") == 1
    assert "not enabled" in capsys.readouterr().err


def test_unknown_plugin_is_exit_1_with_message(capsys):
    assert main("plugin", "enable", "nope") == 1
    assert "Unknown plugin 'nope'" in capsys.readouterr().err


def test_enable_without_root_is_a_clear_error(capsys, monkeypatch):
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(system, "is_root", lambda: False)
    assert main("plugin", "enable", "pa-acme") == 1
    assert "needs root" in capsys.readouterr().err


def test_purge_requires_explicit_confirmation(capsys):
    main("plugin", "enable", "pa-acme")
    assert main("plugin", "uninstall", "pa-acme", "--purge") == 2
    assert "--yes" in capsys.readouterr().err and pm.is_enabled("pa-acme")
    assert main("plugin", "uninstall", "pa-acme", "--purge", "--yes") == 0
    assert not pm.is_enabled("pa-acme")


def test_global_dry_run_prints_commands_and_changes_nothing(capsys):
    assert main("--dry-run", "plugin", "enable", "pa-acme") == 0
    out = capsys.readouterr().out
    assert "[dry-run] dnf install -y epel-release" in out and "[dry-run] systemctl enable --now" in out
    assert not pm.is_enabled("pa-acme") and os.listdir(os.environ["UAPP_UNIT_DIR"]) == []


def test_run_passes_arguments_and_returns_the_exit_code(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("ACME_APPLIANCE_CONFIG", str(tmp_path / "appliance.yaml"))
    monkeypatch.setenv("ACME_APPLIANCE_LE_CONFIG_DIR", str(tmp_path / "le"))
    assert main("run", "pa-acme", "check-expiry", "--dry-run") == 0
    assert "scanned 0, expiring 0" in capsys.readouterr().out
    assert main("run", "pa-acme", "zap") == 1
    assert "no command 'zap'" in capsys.readouterr().err


def test_notify_event_never_fails_the_caller(capsys):
    assert main("notify", "event", "pa-acme.renewal_failed", "--key", "a.com", "--detail", "boom") == 0
    assert "not sent" in capsys.readouterr().out
    assert main("notify", "event", "nonsense.event") == 0
    assert main("notify", "event", "pa-acme.renewal_failed", "--detail-file", "/does/not/exist") == 0


def test_notify_test_reports_failure(capsys):
    assert main("notify", "test") == 1
    assert "FAILED" in capsys.readouterr().err


def test_wrapper_script_runs_with_the_appliance_python():
    env = dict(os.environ, UAPP_HOME=ROOT)
    r = subprocess.run(["bash", os.path.join(ROOT, "bin", "uappctl"), "plugin", "list"], env=env, capture_output=True, text=True)
    assert r.returncode == 0 and "pa-acme" in r.stdout, r.stderr


def test_unreadable_state_is_a_message_not_a_traceback(capsys):
    open(os.environ["UAPP_ETC"] + "/plugins.yaml", "w").write("enabled: [unclosed")
    assert main("plugin", "list") == 1
    err = capsys.readouterr().err
    assert "ERROR: Cannot read" in err and "Traceback" not in err


# ------------------------------------------------------------------ uappctl webcert

def test_webcert_status_rollback_and_probe(capsys, tmp_path, monkeypatch):
    import shutil, socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    monkeypatch.setenv("UAPP_WEB_PORT", str(s.getsockname()[1]))      # a port nothing listens on (not the real 8443)
    s.close()
    from uapp.core import webcert
    from certs import make_pair
    d = tmp_path / "uapp-root" / "etc" / "web-tls"
    d.mkdir(parents=True)
    assert main("webcert", "status") == 0
    assert "No web certificate" in capsys.readouterr().out
    c1, k1 = make_pair(tmp_path / "a", cn="uapp.local")
    shutil.copy(c1, webcert.cert_path())
    shutil.copy(k1, webcert.key_path())
    c2, k2 = make_pair(tmp_path / "b", cn="uapp.corp.example.com", issuer_cn="Test Root")
    webcert.install(c2, k2)
    assert main("webcert", "status") == 0
    out = capsys.readouterr().out
    assert "uapp.corp.example.com (issued by Test CA)" in out and "Previous certificate kept for rollback: yes" in out
    assert "Last apply: pending" in out and "Live listener: NOT OK" in out          # nothing is listening in the test
    assert main("webcert", "rollback") == 0
    out = capsys.readouterr().out
    assert "Restored the previous certificate (uapp.local)" in out and "Restarted uapp-web.service" in out
    assert webcert.read_info()["subject_cn"] == "uapp.local"
    assert main("webcert", "probe", "--record") == 1
    assert webcert.last_apply()["result"] == "probe_failed"


def test_webcert_rollback_with_nothing_to_restore_is_a_clear_error(capsys):
    assert main("webcert", "rollback") == 1
    assert "no previous web certificate" in capsys.readouterr().err
