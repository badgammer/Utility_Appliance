"""Plugin discovery, manifest validation and the enable / disable / upgrade / uninstall lifecycle."""
import json
import os
import sys

import pytest

from uapp.core import notifications, plugin_manager as pm, system
from plugin_factory import forget, make_plugin


@pytest.fixture
def demo(tmp_path, monkeypatch):
    """A site-local plugin 't-demo' in UAPP_PLUGIN_PATH, with hook calls recorded in a JSON-lines file."""
    root = tmp_path / "extra-plugins"
    root.mkdir()
    monkeypatch.setenv("UAPP_PLUGIN_PATH", str(root))
    log = tmp_path / "hooks.jsonl"
    monkeypatch.setenv("T_DEMO_LOG", str(log))
    make_plugin(root)
    notifications.reset_registry()
    yield root, log
    forget()
    for p in list(sys.modules["uapp.plugins"].__path__):
        if str(root) == p:
            sys.modules["uapp.plugins"].__path__.remove(p)


def hooks(log):
    return [json.loads(l) for l in log.read_text().splitlines()] if log.exists() else []


def calls():
    return [" ".join(c) for c in system.CALLS]


# ------------------------------------------------------------------ discovery / validation

def test_builtin_plugin_is_discovered():
    found = pm.discover()
    m = found["pa-acme"]
    assert m.name.startswith("Certificates") and m.api_version == 1
    assert set(m.commands) == {"renew", "redeploy", "check-expiry", "import-legacy"}
    assert [t["command"] for t in m.tasks] == ["renew", "check-expiry"]
    assert m.ports == []                                        # outbound-only plugin: no inbound firewall holes


def test_site_local_plugins_are_discovered_after_builtin(demo):
    assert {"pa-acme", "t-demo"} <= set(pm.discover())


@pytest.mark.parametrize("over,expected", [
    ({"id": "Bad_ID"}, "id must be lowercase"),
    ({"ports": ["http"]}, "must look like 25/tcp"),
    ({"commands": {"x": {"entry": "a:b", "exec": "c.sh"}}, "tasks": []}, "exactly one of entry/exec"),
    ({"commands": {"x": {"exec": "../../etc/passwd"}}, "tasks": []}, "escapes the plugin directory"),
    ({"tasks": [{"command": "nope", "schedule": "daily"}]}, "unknown command"),
    ({"tasks": [{"command": "hello"}]}, "needs a schedule"),
])
def test_invalid_manifests_are_skipped_and_reported(demo, over, expected):
    root, _ = demo
    import shutil
    shutil.rmtree(root / "t_demo")
    make_plugin(root, manifest_over=over)
    found = pm.discover()
    assert "t-demo" not in found and "pa-acme" in found          # one bad plugin never hides the others
    assert any(expected in p for p in pm.problems()["t_demo"])


def test_missing_required_field(demo):
    root, _ = demo
    import shutil
    shutil.rmtree(root / "t_demo")
    make_plugin(root, drop=("version",))
    pm.discover()
    assert any("missing 'version'" in p for p in pm.problems()["t_demo"])


def test_unknown_plugin_error_lists_available():
    with pytest.raises(pm.PluginError, match="Unknown plugin 'nope'. Available: .*pa-acme"):
        pm.get("nope")


# ------------------------------------------------------------------ enable

def test_enable_runs_every_step_in_order(demo):
    _root, log = demo
    said = []
    pm.enable("t-demo", progress=said.append)
    c = calls()
    # enable repos (CRB) first, then the repo packages (EPEL), then OS packages, then pip; units; firewall
    assert c[0] == "dnf install -y dnf-plugins-core"
    assert c[1] == "dnf config-manager --set-enabled demo-crb"
    assert c[2] == "dnf install -y demo-repo"
    assert c[3] == "dnf install -y socat"
    assert c[4].endswith("-m pip install --quiet left-pad>=1.0")
    assert any(x.startswith("write ") and x.endswith("uapp-plugin-t-demo-hello.service") for x in c)
    assert "systemctl enable --now uapp-plugin-t-demo-hello.timer" in c
    assert "firewall-cmd --permanent --add-port=2525/tcp" in c and "firewall-cmd --reload" in c
    assert [h[0] for h in hooks(log)] == ["install", "enable"]
    assert pm.is_enabled("t-demo") and "t-demo" in pm.enabled_ids()
    ctx = pm.context("t-demo")
    assert os.path.isdir(ctx.etc_dir) and os.path.isdir(ctx.var_dir) and os.path.exists(ctx.log_file)
    assert oct(os.stat(ctx.etc_dir).st_mode & 0o777) == "0o700"     # plugin config is private
    assert any("Restarting the web UI" in m for m in said)


def test_generated_units_are_sandboxed_and_run_the_plugin_command(demo):
    pm.enable("t-demo", progress=lambda m: None)
    unit_dir = os.environ["UAPP_UNIT_DIR"]
    service = open(os.path.join(unit_dir, "uapp-plugin-t-demo-hello.service")).read()
    timer = open(os.path.join(unit_dir, "uapp-plugin-t-demo-hello.timer")).read()
    # the timer QUEUES a job (options before the positionals: argparse REMAINDER would swallow them otherwise)
    assert "-m uapp jobs enqueue --key hello --source timer t-demo hello" in service and "User=uapp" in service
    assert "-m uapp run t-demo hello" not in service
    assert "ProtectSystem=strict" in service and "NoNewPrivileges=true" in service
    assert "OnCalendar=*:0/5" in timer and "RandomizedDelaySec=30" in timer and "Persistent=true" in timer


def test_enable_twice_is_a_safe_repair(demo):
    _root, log = demo
    pm.enable("t-demo", progress=lambda m: None)
    pm.enable("t-demo", progress=lambda m: None)
    assert [h[0] for h in hooks(log)] == ["install", "enable", "install", "enable"]
    assert pm.enabled_ids().count("t-demo") == 1


def test_enable_failure_names_the_step_and_does_not_mark_enabled(demo, monkeypatch):
    monkeypatch.setenv("T_DEMO_FAIL_INSTALL", "1")
    with pytest.raises(pm.PluginError, match=r"Plugin install\(\) failed: install exploded"):
        pm.enable("t-demo", progress=lambda m: None)
    assert not pm.is_enabled("t-demo")
    monkeypatch.delenv("T_DEMO_FAIL_INSTALL")
    pm.enable("t-demo", progress=lambda m: None)                      # re-running repairs it
    assert pm.is_enabled("t-demo")


def test_enable_rejects_incompatible_api_version(demo):
    root, _ = demo
    import shutil
    shutil.rmtree(root / "t_demo")
    make_plugin(root, manifest_over={"api_version": 99})
    with pytest.raises(pm.PluginError, match="plugin API 99"):
        pm.enable("t-demo", progress=lambda m: None)


def test_enable_requires_root_outside_fake_mode(demo, monkeypatch):
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(system, "is_root", lambda: False)
    with pytest.raises(system.SystemError_, match="needs root"):
        pm.enable("t-demo", progress=lambda m: None)
    assert not pm.is_enabled("t-demo")


def test_dry_run_changes_nothing(demo, monkeypatch, tmp_path):
    _root, log = demo
    monkeypatch.setenv("UAPP_DRY_RUN", "1")
    pm.enable("t-demo", progress=lambda m: None)
    assert not pm.is_enabled("t-demo") and hooks(log) == []
    assert not os.path.exists(pm.context("t-demo").etc_dir)
    assert os.listdir(os.environ["UAPP_UNIT_DIR"]) == []
    assert "dnf install -y socat" in calls() and "firewall-cmd --reload" in calls()


# ------------------------------------------------------------------ disable / upgrade / uninstall

def test_disable_removes_timers_and_ports_but_keeps_config(demo):
    _root, log = demo
    pm.enable("t-demo", progress=lambda m: None)
    ctx = pm.context("t-demo")
    ctx.save_config({"keep": "me"})
    system.CALLS.clear()
    pm.disable("t-demo", progress=lambda m: None)
    c = calls()
    assert "systemctl disable --now uapp-plugin-t-demo-hello.timer" in c
    assert "firewall-cmd --permanent --remove-port=2525/tcp" in c
    assert os.listdir(os.environ["UAPP_UNIT_DIR"]) == []
    assert not pm.is_enabled("t-demo")
    assert ctx.load_config() == {"keep": "me"}                        # data survives a disable
    assert hooks(log)[-1][0] == "disable"


def test_shared_ports_stay_open_while_another_plugin_uses_them(demo):
    root, _ = demo
    make_plugin(root, pkg="t_other", manifest_over={"id": "t-other", "web": None, "nav": {}, "tasks": [],
                                                    "requires": {}, "ports": ["2525/tcp", "9999/tcp"],
                                                    "commands": {}, "events": {}})
    pm.enable("t-demo", progress=lambda m: None)
    pm.enable("t-other", progress=lambda m: None)
    system.CALLS.clear()
    said = []
    pm.disable("t-demo", progress=said.append)
    assert "firewall-cmd --permanent --remove-port=2525/tcp" not in calls()
    assert any("Keeping port 2525/tcp open (also used by t-other)" in m for m in said)
    system.CALLS.clear()
    pm.disable("t-other", progress=lambda m: None)
    assert "firewall-cmd --permanent --remove-port=2525/tcp" in calls()
    assert "firewall-cmd --permanent --remove-port=9999/tcp" in calls()


def test_disable_of_not_enabled_plugin_is_an_error(demo):
    with pytest.raises(pm.PluginError, match="not enabled"):
        pm.disable("t-demo", progress=lambda m: None)


def test_a_failing_disable_hook_does_not_block_disable(demo, monkeypatch):
    pm.enable("t-demo", progress=lambda m: None)
    monkeypatch.setattr(pm.instance(pm.get("t-demo")).__class__, "disable",
                        lambda self, ctx: (_ for _ in ()).throw(RuntimeError("hook broke")))
    said = []
    pm.disable("t-demo", progress=said.append)
    assert not pm.is_enabled("t-demo") and any("hook broke" in m for m in said)


def test_upgrade_reapplies_and_records_the_new_version(demo):
    root, log = demo
    import shutil
    pm.enable("t-demo", progress=lambda m: None)
    shutil.rmtree(root / "t_demo")
    forget()
    make_plugin(root, manifest_over={"version": "1.1.0"})
    system.CALLS.clear()
    pm.upgrade("t-demo", progress=lambda m: None)
    assert pm.load_state()["enabled"]["t-demo"]["version"] == "1.1.0"
    assert hooks(log)[-1] == ["upgrade", "1.0.0"]
    assert "systemctl enable --now uapp-plugin-t-demo-hello.timer" in calls()


def test_uninstall_keeps_config_unless_purged(demo):
    pm.enable("t-demo", progress=lambda m: None)
    ctx = pm.context("t-demo")
    ctx.save_config({"x": 1})
    pm.uninstall("t-demo", progress=lambda m: None)
    assert not pm.is_enabled("t-demo") and os.path.exists(ctx.config_path())
    pm.enable("t-demo", progress=lambda m: None)
    pm.uninstall("t-demo", purge=True, progress=lambda m: None)
    assert not os.path.exists(ctx.etc_dir) and not os.path.exists(ctx.var_dir)


# ------------------------------------------------------------------ commands

def test_run_command_entry_and_exec(demo, capfd):
    _root, log = demo
    assert pm.run_command("t-demo", "hello", ["a", "b"]) == 0
    assert hooks(log)[-1] == ["hello", ["a", "b"]]
    assert pm.run_command("t-demo", "hello", ["--fail"]) == 3          # exit codes propagate (timers/alerts rely on it)
    assert pm.run_command("t-demo", "sh", ["arg", "7"]) == 7
    assert "hi from t-demo arg" in capfd.readouterr().out


def test_run_unknown_command_lists_available(demo):
    with pytest.raises(pm.PluginError, match="no command 'zap'. Available: hello, sh"):
        pm.run_command("t-demo", "zap")


def test_health_exceptions_are_contained(demo, monkeypatch):
    m = pm.get("t-demo")
    assert pm.safe_health(m) == {"status": "warn", "detail": "demo warning"}
    monkeypatch.setenv("T_DEMO_HEALTH_RAISES", "1")
    h = pm.safe_health(m)
    assert h["status"] == "fail" and "ValueError: nope" in h["detail"]


def test_plugin_events_reach_the_core_registry(demo):
    ev = notifications.events()
    assert ev["t-demo.ping"]["key_label"] == "Device" and ev["t-demo.ping"]["plugin_name"] == "Demo plugin"


def test_ownership_is_handed_to_the_service_account_after_root_hooks(demo, monkeypatch):
    """Hooks run as root; files they create (incl. yamlstore .lock files) must be chowned to the service user."""
    import grp, pwd
    pm.enable("t-demo", progress=lambda m: None)
    ctx = pm.context("t-demo")
    ctx.save_config({"a": 1})                                   # creates config.yaml and config.yaml.lock
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(system, "is_root", lambda: True)
    monkeypatch.setattr(pwd, "getpwnam", lambda n: type("P", (), {"pw_uid": 4242})())
    monkeypatch.setattr(grp, "getgrnam", lambda n: type("G", (), {"gr_gid": 4343})())
    chowned = []
    monkeypatch.setattr(os, "lchown", lambda p, u, g: chowned.append((p, u, g)))
    pm._fix_ownership(ctx)
    paths_done = {p for p, _, _ in chowned}
    assert ctx.etc_dir in paths_done and ctx.config_path() in paths_done and ctx.config_path() + ".lock" in paths_done
    assert all((u, g) == (4242, 4343) for _, u, g in chowned)


def test_failure_to_enable_a_repo_warns_but_does_not_abort(demo, monkeypatch):
    """e.g. AlmaLinux 10 ships CRB already enabled, or a distro has no repo of that id."""
    monkeypatch.setattr(system, "dnf_enable_repo", lambda repo_id: False)
    said = []
    pm.enable("t-demo", progress=said.append)
    assert pm.is_enabled("t-demo")
    assert any("could not enable repository 'demo-crb'" in m for m in said)


def test_pa_acme_enables_crb_before_epel_and_certbot():
    pm.enable("pa-acme", progress=lambda m: None)
    c = calls()
    assert c.index("dnf config-manager --set-enabled crb") < c.index("dnf install -y epel-release") \
        < c.index("dnf install -y certbot openssl")


# ------------------------------------------------------------------ the "uninstalled a plugin and the web UI died" bug
# disable()/upgrade() ran as root and left plugins.yaml root-owned 0600; the web service (user 'uapp')
# then could not read it, create_app() raised, and the browser saw "connection refused".

def test_state_file_is_handed_back_to_the_service_account_by_every_state_change(demo, monkeypatch):
    handed = []
    monkeypatch.setattr(system, "chown_service", lambda p, recursive=False: handed.append(p))
    state = os.environ["UAPP_ETC"] + "/plugins.yaml"
    pm.enable("t-demo", progress=lambda m: None)
    assert state in handed and state + ".lock" in handed
    for action in (lambda: pm.upgrade("t-demo", progress=lambda m: None),
                   lambda: pm.disable("t-demo", progress=lambda m: None)):
        handed.clear()
        action()
        assert state in handed and state + ".lock" in handed, "state file left owned by the caller (root)"
    pm.enable("t-demo", progress=lambda m: None)
    handed.clear()
    pm.uninstall("t-demo", progress=lambda m: None)
    assert state in handed


def test_unreadable_or_damaged_state_is_a_clear_error_for_writers_and_empty_for_readers(demo):
    state = os.environ["UAPP_ETC"] + "/plugins.yaml"
    open(state, "w").write("enabled: [unclosed")
    assert pm.enabled_ids() == [] and pm.is_enabled("t-demo") is False          # readers: degrade
    assert "Cannot read" in pm.state_problem() and "chown" in pm.state_problem()
    for call in (lambda: pm.enable("t-demo", progress=lambda m: None),
                 lambda: pm.disable("t-demo", progress=lambda m: None),
                 lambda: pm.upgrade("t-demo", progress=lambda m: None),
                 lambda: pm.uninstall("t-demo", progress=lambda m: None)):
        with pytest.raises(pm.PluginError, match="Cannot read"):                # writers: refuse, never overwrite
            call()
    assert open(state).read() == "enabled: [unclosed"                          # the damaged record was not clobbered


def test_state_problem_is_none_when_fine(demo):
    assert pm.state_problem() is None
