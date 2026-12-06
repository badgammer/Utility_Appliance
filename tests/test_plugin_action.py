"""Enable / disable / upgrade from the web UI: request validation, the root-side runner, the sudoers contract."""
import json
import os
import re
import stat
import sys
import types

import pytest

from uapp.core import notifications, plugin_action as pa, plugin_manager as pm, system, system_updates, yamlstore
from uapp.core.web import create_app
from plugin_factory import forget, make_plugin

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "correct-horse-battery"


@pytest.fixture
def demo(tmp_path, monkeypatch):
    root = tmp_path / "extra"
    root.mkdir()
    monkeypatch.setenv("UAPP_PLUGIN_PATH", str(root))
    monkeypatch.setenv("T_DEMO_LOG", str(tmp_path / "hooks.jsonl"))
    make_plugin(root)
    notifications.reset_registry()
    yield root
    forget()
    mod = sys.modules.get("uapp.plugins")
    if mod is not None and str(root) in mod.__path__:
        mod.__path__.remove(str(root))


@pytest.fixture
def systemd(monkeypatch):
    """Stand-in for systemd: `sudo systemctl start --no-block <unit>` runs the root-side runner immediately
    and in-process; `systemctl is-active` reports idle. Records every command the web side issues."""
    calls = []
    state = {"active": False, "start_rc": 0}

    def fake_run(cmd, timeout=20):
        calls.append(list(cmd))
        if cmd[:2] == ["systemctl", "is-active"]:
            return 0, ("active\n" if state["active"] else "inactive\n"), ""
        if cmd == pa.START_ARGV:
            if state["start_rc"]:
                return state["start_rc"], "", "sudo: a password is required"
            pa.run_pending()
            return 0, "", ""
        return 0, "", ""
    monkeypatch.setattr(system_updates, "_run", fake_run)
    return calls, state


# ------------------------------------------------------------------ web side: request_action

def test_request_validation_never_queues_bad_input(demo, systemd):
    calls, _ = systemd
    for action, plugin in [("rm -rf", "t-demo"), ("enable", "../../etc"), ("enable", "nope"), ("enable", "t-demo; id"),
                           ("", "t-demo")]:
        ok, msg = pa.request_action(action, plugin, "admin", "cody")
        assert ok is False and msg
    assert not os.path.exists(pa.request_path()) and pa.START_ARGV not in calls


def test_state_checks_enable_twice_and_disable_when_not_enabled(demo, systemd):
    assert pa.request_action("disable", "t-demo", "a", "c")[1] == "'t-demo' is not enabled."
    assert pa.request_action("upgrade", "t-demo", "a", "c")[1] == "'t-demo' is not enabled."
    ok, _ = pa.request_action("enable", "t-demo", "a", "c")
    assert ok and pm.is_enabled("t-demo")
    assert "already enabled" in pa.request_action("enable", "t-demo", "a", "c")[1]


def test_refuses_while_another_action_is_running(demo, systemd):
    calls, state = systemd
    state["active"] = True
    ok, msg = pa.request_action("enable", "t-demo", "a", "c")
    assert not ok and "already running" in msg and pa.START_ARGV not in calls


def test_sudo_failure_cleans_up_the_request_file(demo, systemd):
    _, state = systemd
    state["start_rc"] = 1
    ok, msg = pa.request_action("enable", "t-demo", "a", "c")
    assert not ok and "password is required" in msg
    assert not os.path.exists(pa.request_path())


def test_request_file_is_private_and_atomic(demo, monkeypatch):
    seen = {}
    monkeypatch.setattr(system_updates, "_run", lambda cmd, timeout=20: (
        seen.update(mode=stat.S_IMODE(os.stat(pa.request_path()).st_mode),
                    body=json.load(open(pa.request_path()))) or (0, "", "")) if cmd == pa.START_ARGV else (0, "inactive", ""))
    pa.request_action("enable", "t-demo", "web-admin", "cody")
    assert seen["mode"] == 0o600 and not os.path.exists(pa.request_path() + ".tmp")
    assert seen["body"]["action"] == "enable" and seen["body"]["plugin"] == "t-demo"
    assert seen["body"]["requested_by"] == "web-admin" and seen["body"]["authenticated_as"] == "cody"


def test_log_fields_cannot_forge_log_lines(demo, systemd):
    pa.request_action("enable", "t-demo", "admin\nFORGED: DONE", "co\r\ndy")
    text = pa.get_log()
    assert "FORGED" in text and text.count("\n") == len(text.splitlines())      # still one entry per line
    assert "\nFORGED" not in text and "\r" not in text


# ------------------------------------------------------------------ root side: the runner

def _write_request(body, mode=0o600):
    os.makedirs(os.path.dirname(pa.request_path()), exist_ok=True)
    data = body if isinstance(body, (str, bytes)) else json.dumps(body)
    with open(pa.request_path(), "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)
    os.chmod(pa.request_path(), mode)


def test_runner_enables_logs_and_reports_success(demo):
    _write_request({"action": "enable", "plugin": "t-demo", "requested_by": "admin", "authenticated_as": "cody"})
    assert pa.run_pending() == 0
    st = pa.get_status()
    assert st["state"] == "ok" and st["action"] == "enable" and st["plugin"] == "t-demo" and st["finished_at"]
    text = pa.get_log()
    assert "requested by web user 'admin', confirmed by Linux user 'cody'" in text
    assert "Installing OS packages: socat" in text and "DONE: enable t-demo succeeded" in text
    assert pm.is_enabled("t-demo") and not os.path.exists(pa.request_path())       # request consumed


def test_runner_disable_and_upgrade(demo):
    pm.enable("t-demo", progress=lambda m: None)
    _write_request({"action": "disable", "plugin": "t-demo"})
    assert pa.run_pending() == 0 and not pm.is_enabled("t-demo")
    pm.enable("t-demo", progress=lambda m: None)
    _write_request({"action": "upgrade", "plugin": "t-demo"})
    assert pa.run_pending() == 0 and pa.get_status()["action"] == "upgrade"


def test_runner_failure_is_reported_not_stuck_running(demo, monkeypatch):
    monkeypatch.setenv("T_DEMO_FAIL_INSTALL", "1")
    _write_request({"action": "enable", "plugin": "t-demo"})
    assert pa.run_pending() == 1
    st = pa.get_status()
    assert st["state"] == "failed" and "install exploded" in st["message"]
    assert "FAILED:" in pa.get_log() and not pm.is_enabled("t-demo")


def test_runner_unexpected_exception_still_finalises_status(demo, monkeypatch):
    monkeypatch.setattr(pm, "enable", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    _write_request({"action": "enable", "plugin": "t-demo"})
    assert pa.run_pending() == 1
    assert pa.get_status()["state"] == "failed" and "RuntimeError: boom" in pa.get_status()["message"]


@pytest.mark.parametrize("body,expected", [
    ("not json", "not valid JSON"),
    ("[1,2]", "malformed"),
    ({"action": "enable"}, "plugin this appliance does not have"),
    ({"action": "enable", "plugin": "../../../etc/passwd"}, "plugin this appliance does not have"),
    ({"action": "enable", "plugin": 5}, "plugin this appliance does not have"),
    ({"action": "uninstall", "plugin": "t-demo"}, "unknown action"),           # purge is deliberately not offered
    ({"action": "enable; id", "plugin": "t-demo"}, "unknown action"),
    ("x" * 5000, "too large"),
])
def test_runner_refuses_hostile_requests_and_changes_nothing(demo, body, expected):
    _write_request(body)
    assert pa.run_pending() == 2
    assert expected in pa.get_status()["message"] and pa.get_status()["state"] == "failed"
    assert not pm.is_enabled("t-demo") and system.CALLS == []


def test_runner_with_no_request_is_a_clean_failure(demo):
    assert pa.run_pending() == 2 and "request file missing" in pa.get_status()["message"]


def test_runner_refuses_a_symlinked_request(demo, tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"action": "enable", "plugin": "t-demo"}))
    os.makedirs(os.path.dirname(pa.request_path()), exist_ok=True)
    os.symlink(target, pa.request_path())
    assert pa.run_pending() == 2
    assert "could not be opened safely" in pa.get_status()["message"] and not pm.is_enabled("t-demo")


def test_runner_refuses_a_request_not_owned_by_root_or_the_service_account(demo, monkeypatch):
    monkeypatch.setattr(pa, "_expected_uids", lambda: {0, 4242})                  # file is owned by the test user
    if os.geteuid() in (0, 4242):
        pytest.skip("test user is root")
    _write_request({"action": "enable", "plugin": "t-demo"})
    assert pa.run_pending() == 2 and "unexpected owner" in pa.get_status()["message"]
    assert not pm.is_enabled("t-demo")


def test_owner_ok_accepts_root_service_account_and_self(monkeypatch):
    monkeypatch.setattr(pa, "_expected_uids", lambda: {0, 990})
    assert pa.owner_ok(types.SimpleNamespace(st_uid=0)) and pa.owner_ok(types.SimpleNamespace(st_uid=990))
    assert not pa.owner_ok(types.SimpleNamespace(st_uid=1000))


def test_runner_refuses_to_work_inside_a_tree_with_a_planted_symlink(demo, tmp_path):
    ctx = pm.context("t-demo")
    os.makedirs(ctx.etc_dir)
    victim = tmp_path / "victim.txt"
    victim.write_text("precious")
    os.symlink(victim, os.path.join(ctx.etc_dir, "config.yaml.lock"))
    _write_request({"action": "enable", "plugin": "t-demo"})
    assert pa.run_pending() == 1
    assert "symbolic link" in pa.get_status()["message"] and victim.read_text() == "precious"
    assert not pm.is_enabled("t-demo")


# ------------------------------------------------------------------ hardening primitives

def test_yamlstore_will_not_write_through_a_planted_link(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("precious")
    target = tmp_path / "cfg" / "config.yaml"
    os.makedirs(target.parent)
    os.symlink(victim, str(target) + ".tmp")                 # stale/planted tmp link
    yamlstore.save(str(target), {"a": 1})
    assert victim.read_text() == "precious" and yamlstore.load(str(target)) == {"a": 1}
    os.symlink(victim, str(target) + ".lock") if not os.path.exists(str(target) + ".lock") else None
    os.unlink(str(target) + ".lock")
    os.symlink(victim, str(target) + ".lock")
    with pytest.raises(OSError):
        yamlstore.save(str(target), {"a": 2})                 # O_NOFOLLOW on the lock file
    assert victim.read_text() == "precious"


def test_ensure_dir_refuses_a_symlink(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    os.symlink(real, link)
    with pytest.raises(system.SystemError_, match="symbolic link"):
        system.ensure_dir(str(link), 0o700)


# ------------------------------------------------------------------ contract with sudoers / unit / installer

def test_sudoers_allows_exactly_the_command_the_web_process_runs():
    text = open(os.path.join(ROOT, "iso-build", "sudoers.d", "uapp-updates")).read()
    rules = [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]
    wanted = "/usr/bin/" + " ".join(pa.START_ARGV[2:])          # sudo -n systemctl start --no-block <unit>
    assert f"uapp ALL=(root) NOPASSWD: {wanted}" in rules
    assert not any("*" in r for r in rules), "sudoers rules must never use wildcards"


def test_unit_runs_the_runner_as_root_with_a_clean_environment():
    unit = open(os.path.join(ROOT, "systemd", pa.UNIT)).read()
    assert "ExecStart=/opt/uapp/venv/bin/python -m uapp.core.plugin_action" in unit
    assert "User=root" in unit and "Type=oneshot" in unit and "PYTHONDONTWRITEBYTECODE=1" in unit
    assert "UAPP_PLUGIN_PATH" not in unit                        # site-local plugin dirs are not loaded as root


def test_installer_links_uappctl_where_sudo_can_find_it():
    text = open(os.path.join(ROOT, "install.sh")).read()
    assert 'ln -sf "$HOME_DIR/bin/uappctl" /usr/sbin/uappctl' in text
    assert not re.search(r"ln -sf .*/usr/local/bin/uappctl", text)       # the old location sudo cannot see
    assert "PATH=/sbin:/bin:/usr/sbin:/usr/bin" in text           # post-install check uses sudo's PATH
    assert "sed -i 's/\\r$//'" in text and "chmod +x" in text


# ------------------------------------------------------------------ web UI

@pytest.fixture
def client(demo, systemd):
    app = create_app()
    c = app.test_client()
    assert c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW}).status_code == 302
    assert c.post("/login", data={"username": "admin", "password": PW}).status_code == 302
    return c


def _csrf(c):
    c.get("/account")
    with c.session_transaction() as s:
        return s["csrf_token"]


def _post(c, plugin, action, user="cody", password="pw", token=True):
    data = {"action": action, "sudo_username": user, "sudo_password": password}
    if token:
        data["csrf_token"] = _csrf(c)
    return c.post(f"/plugins/{plugin}/action", data=data, follow_redirects=True)


def test_plugins_page_has_a_form_and_the_cli_hint_per_plugin(client):
    page = client.get("/plugins").data.decode()
    assert 'action="/plugins/t-demo/action"' in page and "Enable t-demo" in page
    assert 'name="sudo_password" autocomplete="off"' in page and "sudo uappctl plugin enable t-demo" in page


def test_action_requires_csrf(client):
    assert _post(client, "t-demo", "enable", token=False).status_code == 400


def test_action_requires_login(demo, systemd):
    app = create_app()
    c = app.test_client()
    c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    r = c.post("/plugins/t-demo/action", data={"action": "enable"})
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_wrong_step_up_credentials_start_nothing(client, systemd, monkeypatch):
    calls, _ = systemd

    def deny(u, p):
        raise system_updates.StepUpAuthError("Invalid username or password.")
    monkeypatch.setattr(system_updates, "verify_step_up_credentials", deny)
    r = _post(client, "t-demo", "enable")
    assert b"Invalid username or password." in r.data
    assert pa.START_ARGV not in calls and not pm.is_enabled("t-demo")


def test_non_sudo_group_account_is_refused_with_the_real_message(client, monkeypatch):
    monkeypatch.setattr(system_updates, "STEPUP_ARGV", _fake_helper(11))
    r = _post(client, "t-demo", "enable", user="alice")
    assert b"not a member of the" in r.data and not pm.is_enabled("t-demo")


def _fake_helper(code, record=None):
    """Stand-in for `sudo -n verify-stepup.sh`: a real subprocess that reads stdin and exits with `code`."""
    script = ("import sys, json; raw = sys.stdin.read(); "
              + (f"open({record!r}, 'w').write(json.dumps({{'argv': sys.argv[1:], 'stdin': raw}})); " if record else "")
              + f"sys.exit({code})")
    return [sys.executable, "-c", script]


def test_successful_enable_round_trip(client, monkeypatch):
    monkeypatch.setattr(system_updates, "verify_step_up_credentials", lambda u, p: None)
    r = _post(client, "t-demo", "enable")
    assert b"started" in r.data
    assert pm.is_enabled("t-demo")
    page = client.get("/plugins").data.decode()
    assert "Finished: enable t-demo" in page and "succeeded" in page and "DONE: enable t-demo succeeded" in page
    assert "Disable" in page


def test_failed_enable_shows_the_reason_and_the_log(client, monkeypatch):
    monkeypatch.setattr(system_updates, "verify_step_up_credentials", lambda u, p: None)
    monkeypatch.setenv("T_DEMO_FAIL_INSTALL", "1")
    _post(client, "t-demo", "enable")
    page = client.get("/plugins").data.decode()
    assert "failed" in page and "install exploded" in page and "enabling is safe to repeat" in page
    assert not pm.is_enabled("t-demo")


def test_disable_from_the_ui(client, monkeypatch):
    monkeypatch.setattr(system_updates, "verify_step_up_credentials", lambda u, p: None)
    _post(client, "t-demo", "enable")
    r = _post(client, "t-demo", "disable")
    assert b"started" in r.data and not pm.is_enabled("t-demo")


def test_page_polls_while_running_and_status_endpoint(client, systemd):
    _, state = systemd
    state["active"] = True
    pa._write_status(state="running", action="enable", plugin="t-demo", started_at="x")
    page = client.get("/plugins").data.decode()
    assert "Working: enable t-demo" in page and "setTimeout(poll" in page and "disabled" in page
    assert client.get("/plugins/status").get_json() == {"state": "running", "running": True}
    state["active"] = False                                       # the unit died without finishing
    page = client.get("/plugins").data.decode()
    assert "stopped unexpectedly" in page
    assert client.get("/plugins/status").get_json()["running"] is False


def test_status_endpoint_needs_login(demo, systemd):
    app = create_app()
    c = app.test_client()
    c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    assert c.get("/plugins/status").status_code == 302


def test_the_units_execstart_command_works_as_a_real_process(demo, tmp_path):
    """Run `python -m uapp.core.plugin_action` exactly as uapp-plugin-action.service does, in a clean environment."""
    import subprocess
    _write_request({"action": "enable", "plugin": "t-demo", "requested_by": "admin", "authenticated_as": "cody"})
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": ROOT, "PYTHONDONTWRITEBYTECODE": "1", "UAPP_HOME": ROOT,
           "UAPP_FAKE_SYSTEM": "1", "T_DEMO_LOG": os.environ["T_DEMO_LOG"], "UAPP_PLUGIN_PATH": os.environ["UAPP_PLUGIN_PATH"]}
    for name in ("UAPP_ETC", "UAPP_VAR", "UAPP_LOG", "UAPP_RUN", "UAPP_UNIT_DIR"):
        env[name] = os.environ[name]
    r = subprocess.run([sys.executable, "-m", "uapp.core.plugin_action"], env=env, capture_output=True, text=True, cwd="/")
    assert r.returncode == 0, r.stdout + r.stderr
    assert pa.get_status()["state"] == "ok" and "DONE: enable t-demo succeeded" in pa.get_log()
    assert pm.is_enabled("t-demo")
