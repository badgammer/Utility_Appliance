"""Core support for long-running plugin services (manifest `services:`), which smtp-relay's daemon is the first user of."""
import os
import shutil
import sys

import pytest

from uapp import cli
from uapp.core import jobs, notifications, plugin_manager as pm, system
from plugin_factory import forget, make_plugin

SVC = {"entry": ".svc:serve_ok", "description": "Test daemon", "privileged_ports": True, "stop_timeout": 45}
SVC_PY = '''
import os, json

def serve_ok(ctx, argv):
    with open(os.environ["T_DEMO_LOG"], "a") as f:
        f.write(json.dumps(["serve", ctx.id, argv]) + "\\n")
    return 3 if "--fail" in argv else 0
'''


@pytest.fixture
def demo(tmp_path, monkeypatch):
    root = tmp_path / "extra"
    root.mkdir()
    monkeypatch.setenv("UAPP_PLUGIN_PATH", str(root))
    monkeypatch.setenv("T_DEMO_LOG", str(tmp_path / "hooks.jsonl"))
    notifications.reset_registry()
    yield root
    forget()
    pth = sys.modules["uapp.plugins"].__path__
    if str(root) in pth:
        pth.remove(str(root))


def install(demo, services, **over):
    d = demo / "t_demo"
    if d.exists():
        shutil.rmtree(d)
    forget()
    make_plugin(demo, manifest_over={"commands": {"hello": {"entry": ".cmds:hello"}}, "tasks": [], "services": services,
                                      "ports": ["2525/tcp"], **over})
    (demo / "t_demo" / "svc.py").write_text(SVC_PY)


def calls():
    return [" ".join(c) for c in system.CALLS]


UNIT = "uapp-plugin-t-demo-svc.service"


# ================================================================== validation

@pytest.mark.parametrize("services,expect", [
    ({"svc": {"entry": ".svc:serve_ok"}}, None),
    ({"svc": dict(SVC)}, None),
    ("daemon", "services must be a mapping"),
    ({"Bad_Name": {"entry": ".svc:serve_ok"}}, "the name must be lowercase"),
    ({"x" * 31: {"entry": ".svc:serve_ok"}}, "the name must be lowercase"),
    ({"svc": {}}, "needs an entry"),
    ({"svc": {"entry": ""}}, "needs an entry"),
    ({"svc": {"entry": 5}}, "needs an entry"),
    ({"svc": "oops"}, "needs an entry"),
    ({"svc": {"entry": ".svc:serve_ok", "privileged_ports": "yes"}}, "privileged_ports must be true or false"),
    ({"svc": {"entry": ".svc:serve_ok", "stop_timeout": 1}}, "stop_timeout must be a whole number"),
    ({"svc": {"entry": ".svc:serve_ok", "stop_timeout": 99999}}, "stop_timeout must be"),
    ({"svc": {"entry": ".svc:serve_ok", "stop_timeout": True}}, "stop_timeout must be"),
    ({"svc": {"entry": ".svc:serve_ok", "description": "x" * 200}}, "description must be short"),
    ({"hello": {"entry": ".svc:serve_ok"}}, "same name as a command"),
])
def test_services_validation(demo, services, expect):
    install(demo, services)
    found = pm.discover()
    if expect is None:
        assert "t-demo" in found
    else:
        assert "t-demo" not in found and any(expect in p for p in pm.problems()["t_demo"]), pm.problems()


def test_a_plugin_without_services_is_unaffected(demo):
    install(demo, {})
    m = pm.get("t-demo")
    assert m.services == {} and pm.services_state(m) == []
    pm.enable("t-demo", progress=lambda x: None)
    assert not [c for c in calls() if "-svc" in c or "daemon" in c]


def test_smtp_relay_ships_a_valid_service():
    m = pm.get("smtp-relay")
    assert m.services["daemon"]["privileged_ports"] is True and m.ports == ["25/tcp"] and pm.problems() == {}


# ================================================================== the generated unit

def test_the_unit_runs_the_serve_command_as_the_service_account_with_one_capability(demo):
    install(demo, {"svc": dict(SVC)})
    u = pm.render_service_unit(pm.get("t-demo"), "svc")
    assert "ExecStart=" in u and "-m uapp serve t-demo svc\n" in u and "User=uapp" in u and "Group=uapp" in u
    assert "AmbientCapabilities=CAP_NET_BIND_SERVICE" in u and "CapabilityBoundingSet=CAP_NET_BIND_SERVICE" in u
    assert "TimeoutStopSec=45" in u and "Restart=always" in u and "Description=Utility appliance plugin t-demo: Test daemon" in u
    for hardening in ("NoNewPrivileges=true", "ProtectSystem=strict", "PrivateTmp=true", "ProtectHome=true", "RestrictSUIDSGID=true",
                      "ProtectKernelModules=true", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX"):
        assert hardening in u, hardening
    assert "WantedBy=multi-user.target" in u and "User=root" not in u and "\r" not in u


def test_a_service_that_needs_no_privileged_port_gets_no_capability_at_all(demo):
    install(demo, {"svc": {"entry": ".svc:serve_ok"}})
    u = pm.render_service_unit(pm.get("t-demo"), "svc")
    assert "AmbientCapabilities" not in u and "CapabilityBoundingSet=\n" in u and "TimeoutStopSec=30" in u


def test_unit_names(demo):
    assert pm.service_unit_name("t-demo", "svc") == UNIT


# ================================================================== lifecycle

def test_enable_installs_starts_and_restarts_the_service_after_the_plugin_is_set_up(demo):
    install(demo, {"svc": dict(SVC)})
    pm.enable("t-demo", progress=lambda x: None)
    path = os.path.join(os.environ["UAPP_UNIT_DIR"], UNIT)
    assert open(path).read() == pm.render_service_unit(pm.get("t-demo"), "svc")
    c = calls()
    enable_i, restart_i = c.index(f"systemctl enable --now {UNIT}"), c.index(f"systemctl restart {UNIT}")
    assert c.index(f"write {path}") < c.index("systemctl daemon-reload") < enable_i < restart_i
    assert "firewall-cmd --permanent --add-port=2525/tcp" in c                                  # the port is opened too
    assert pm.is_enabled("t-demo")
    hooks = [__import__("json").loads(l)[0] for l in open(os.environ["T_DEMO_LOG"])]
    assert hooks == ["install", "enable"]                                                        # the plugin's own setup ran first


def test_enable_twice_repairs_and_restarts_again(demo):
    install(demo, {"svc": dict(SVC)})
    pm.enable("t-demo", progress=lambda x: None)
    system.CALLS.clear()
    pm.enable("t-demo", progress=lambda x: None)
    assert f"systemctl restart {UNIT}" in calls() and pm.enabled_ids().count("t-demo") == 1


def test_a_service_that_cannot_start_leaves_the_plugin_not_enabled_and_a_retry_repairs_it(demo, monkeypatch):
    install(demo, {"svc": dict(SVC)})
    real = system.systemctl

    def broken(*args, check=True):
        if args[:2] == ("enable", "--now") and args[2] == UNIT:
            raise system.SystemError_("systemctl enable --now failed (1): unit not found")
        return real(*args, check=check)
    monkeypatch.setattr(system, "systemctl", broken)
    with pytest.raises(pm.PluginError, match="Starting services failed"):
        pm.enable("t-demo", progress=lambda x: None)
    assert not pm.is_enabled("t-demo")
    monkeypatch.setattr(system, "systemctl", real)
    pm.enable("t-demo", progress=lambda x: None)
    assert pm.is_enabled("t-demo")


def test_disable_stops_and_removes_the_unit_and_closes_the_port(demo):
    install(demo, {"svc": dict(SVC)})
    pm.enable("t-demo", progress=lambda x: None)
    system.CALLS.clear()
    said = []
    pm.disable("t-demo", progress=said.append)
    path = os.path.join(os.environ["UAPP_UNIT_DIR"], UNIT)
    assert not os.path.exists(path) and not pm.is_enabled("t-demo")
    c = calls()
    assert f"systemctl disable --now {UNIT}" in c and "firewall-cmd --permanent --remove-port=2525/tcp" in c
    assert c.index(f"systemctl disable --now {UNIT}") < c.index("firewall-cmd --permanent --remove-port=2525/tcp")
    assert any("Stopping svc" in m for m in said)


def test_upgrade_restarts_the_service_to_load_the_new_code(demo):
    install(demo, {"svc": dict(SVC)})
    pm.enable("t-demo", progress=lambda x: None)
    system.CALLS.clear()
    said = []
    pm.upgrade("t-demo", progress=said.append)
    assert f"systemctl restart {UNIT}" in calls() and any("Restarting svc to load the new code" in m for m in said)


def test_refresh_units_rewrites_a_service_but_restarts_it_only_when_its_unit_changed(demo):
    install(demo, {"svc": dict(SVC)})
    pm.enable("t-demo", progress=lambda x: None)
    path = os.path.join(os.environ["UAPP_UNIT_DIR"], UNIT)
    system.CALLS.clear()
    assert pm.refresh_units(progress=lambda x: None) == ["t-demo"]
    assert f"systemctl enable --now {UNIT}" in calls() and f"systemctl restart {UNIT}" not in calls()      # unchanged: no restart
    open(path, "w").write("[Service]\nExecStart=/old/way\n")                                                # an older unit on disk
    system.CALLS.clear()
    pm.refresh_units(progress=lambda x: None)
    assert f"systemctl restart {UNIT}" in calls() and "-m uapp serve t-demo svc" in open(path).read()


def test_refresh_units_skips_plugins_with_neither_tasks_nor_services(demo):
    install(demo, {})
    pm.enable("t-demo", progress=lambda x: None)
    assert pm.refresh_units(progress=lambda x: None) == []


def test_dry_run_changes_nothing_and_says_what_it_would_do(demo, monkeypatch):
    install(demo, {"svc": dict(SVC)})
    monkeypatch.setenv("UAPP_DRY_RUN", "1")
    said = []
    pm.enable("t-demo", progress=said.append)
    assert not pm.is_enabled("t-demo") and os.listdir(os.environ["UAPP_UNIT_DIR"]) == []
    assert any("Would install and start 1 service(s): svc" in m for m in said)


def test_enable_hands_the_plugins_files_to_the_service_account_before_the_daemon_starts(demo, monkeypatch):
    install(demo, {"svc": dict(SVC)})
    order = []
    monkeypatch.setattr(pm, "_fix_ownership", lambda ctx: order.append("chown"))
    real = pm._install_services
    monkeypatch.setattr(pm, "_install_services", lambda m, restart: (order.append("start"), real(m, restart))[1])
    pm.enable("t-demo", progress=lambda x: None)
    assert order[:2] == ["chown", "start"]


def test_services_state_asks_systemd(demo, monkeypatch):
    install(demo, {"a": {"entry": ".svc:serve_ok"}, "b": {"entry": ".svc:serve_ok"}})
    monkeypatch.setattr(system, "unit_active", lambda name: name.endswith("-a.service"))
    assert pm.services_state(pm.get("t-demo")) == [{"name": "a", "unit": "uapp-plugin-t-demo-a.service", "active": True},
                                                   {"name": "b", "unit": "uapp-plugin-t-demo-b.service", "active": False}]


# ================================================================== running a service from the console

def test_run_service_calls_the_entry_with_the_context_and_arguments(demo):
    install(demo, {"svc": dict(SVC)})
    assert pm.run_service("t-demo", "svc", ["--port", "1"]) == 0
    assert pm.run_service("t-demo", "svc", ["--fail"]) == 3
    import json
    assert [json.loads(l) for l in open(os.environ["T_DEMO_LOG"])] == [["serve", "t-demo", ["--port", "1"]], ["serve", "t-demo", ["--fail"]]]


def test_run_service_unknown(demo):
    install(demo, {"svc": dict(SVC)})
    with pytest.raises(pm.PluginError, match="has no service 'nope'. Available: svc"):
        pm.run_service("t-demo", "nope")


def test_uappctl_serve_runs_it_as_the_service_account_and_returns_its_exit_code(demo, monkeypatch, capsys):
    install(demo, {"svc": dict(SVC)})
    drops = []
    monkeypatch.setattr(jobs, "drop_privileges", lambda: drops.append(1) or False)
    assert cli.main(["serve", "t-demo", "svc"]) == 0 and cli.main(["serve", "t-demo", "svc", "--fail"]) == 3
    assert cli.main(["serve", "t-demo", "nope"]) == 1 and "has no service" in capsys.readouterr().err
    assert len(drops) == 3


def test_the_units_execstart_works_as_a_real_process(demo):
    """Run the exact command the unit contains, in a clean environment, as systemd would."""
    import subprocess
    install(demo, {"svc": dict(SVC)})
    unit = pm.render_service_unit(pm.get("t-demo"), "svc")
    execstart = next(l for l in unit.splitlines() if l.startswith("ExecStart="))[len("ExecStart="):]
    argv = [sys.executable if a.endswith("/python") or a.endswith("python3") else a for a in execstart.split()]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {k: os.environ[k] for k in os.environ if k.startswith("UAPP_") or k in ("PATH", "T_DEMO_LOG")}
    env.update(PYTHONPATH=root)
    r = subprocess.run(argv, env=env, capture_output=True, text=True, cwd="/")
    assert r.returncode == 0, r.stdout + r.stderr
    assert open(os.environ["T_DEMO_LOG"]).read().count("serve") == 1
