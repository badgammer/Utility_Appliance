"""Jobs pages and banner, `uappctl jobs`, manifest job options, timer units and the installer/unit contract, and one
end-to-end run: web button -> queue -> worker -> the real acme-renew.sh (with a fake certbot) -> result in the UI."""
import os
import shutil
import stat
import subprocess
import sys
import textwrap
import time

import pytest

from uapp import cli
from uapp.core import jobs, notifications, plugin_manager as pm, system
from uapp.core.web import create_app
from uapp.core.worker import Worker
from plugin_factory import forget, make_plugin

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "correct-horse-battery"


def main(*argv):
    return cli.main(list(argv))


@pytest.fixture
def demo(tmp_path, monkeypatch):
    root = tmp_path / "extra"
    root.mkdir()
    monkeypatch.setenv("UAPP_PLUGIN_PATH", str(root))
    monkeypatch.setenv("T_DEMO_LOG", str(tmp_path / "hooks.jsonl"))
    make_plugin(root, manifest_over={"commands": {"quick": {"exec": "scripts/echo.sh"},
                                                  "careful": {"exec": "scripts/echo.sh", "timeout": 90, "retries": 1,
                                                              "group": "g"}}, "tasks": []})
    notifications.reset_registry()
    pm.enable("t-demo", progress=lambda m: None)
    yield root
    forget()
    pth = sys.modules["uapp.plugins"].__path__
    if str(root) in pth:
        pth.remove(str(root))


@pytest.fixture
def client(demo):
    app = create_app()
    c = app.test_client()
    assert c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW}).status_code == 302
    assert c.post("/login", data={"username": "admin", "password": PW}).status_code == 302
    return c


def csrf(c):
    c.get("/account")
    with c.session_transaction() as s:
        return s["csrf_token"]


def alive():
    jobs.write_heartbeat()


# ================================================================== web: banner

def test_banner_says_so_when_the_worker_is_not_running(client):
    page = client.get("/").data.decode()
    assert 'data-queue-warning="1"' in page and "job worker is not running" in page
    assert "sudo systemctl start uapp-worker" in page and "uappctl jobs status" in page


def test_banner_counts_waiting_jobs_and_clears_when_the_worker_is_alive(client):
    jobs.enqueue("t-demo", "quick", key="a")
    jobs.enqueue("t-demo", "quick")
    assert "2 job(s) are waiting but the job worker is not running" in client.get("/jobs").data.decode()
    alive()
    assert 'data-queue-warning' not in client.get("/").data.decode()


def test_banner_reports_a_paused_worker_and_an_unusable_queue(client, tmp_path, monkeypatch):
    jobs.write_heartbeat(note="Cannot read /etc/uapp/plugins.yaml: Permission denied")
    assert "job worker is paused: Cannot read" in client.get("/").data.decode()
    monkeypatch.setenv("UAPP_JOBS_DB", str(tmp_path))                       # unusable: a directory
    page = client.get("/").data.decode()
    assert "The job queue cannot be used" in page


def test_banner_is_not_shown_to_anonymous_visitors(demo):
    c = create_app().test_client()
    assert b"queue-warning" not in c.get("/login").data


# ================================================================== web: pages

def test_jobs_page_lists_jobs_with_state_filters_and_requires_login(client, demo):
    alive()
    ok, a = jobs.enqueue("t-demo", "quick", ["x"], "k1", source="web", requested_by="admin")
    ok, b = jobs.enqueue("t-demo", "careful", [], "k2")
    jobs.cancel(b)
    page = client.get("/jobs").data.decode()
    assert f"#{a}" in page and f"#{b}" in page and "key <span class=\"mono\">k1</span>" in page
    assert "web by admin" in page and "queued" in page and "cancelled" in page
    only = client.get("/jobs?state=cancelled").data.decode()
    assert f"#{b}" in only and f"#{a}</a>" not in only
    assert "No jobs match this filter" in client.get("/jobs?plugin=t-demo&state=failed").data.decode()
    assert client.get("/jobs?state=bogus").status_code == 400
    assert client.get("/jobs?plugin=nope").status_code == 400
    anon = create_app().test_client()
    assert anon.get("/jobs").status_code == 302 and anon.get("/jobs/1").status_code == 302
    assert anon.get("/jobs/summary").status_code == 302


def test_job_detail_shows_options_output_and_the_right_button(client, demo):
    alive()
    ok, jid = jobs.enqueue("t-demo", "careful", ["a"], "thing")
    os.makedirs(jobs.logs_dir(), exist_ok=True)
    open(jobs.log_path(jid), "w").write("some output line\n")
    page = client.get(f"/jobs/{jid}").data.decode()
    assert "some output line" in page and "timeout 90s" in page and "(only one job with this key" in page
    assert "runs one at a time with other" in page and "Attempt 0 of 2" in page
    assert f'action="/jobs/{jid}/cancel"' in page and "Run again" not in page
    jobs.cancel(jid)
    page = client.get(f"/jobs/{jid}").data.decode()
    assert f'action="/jobs/{jid}/retry"' in page and "Run again" in page and "/cancel" not in page
    assert client.get("/jobs/99999").status_code == 404


def test_job_log_endpoint_pages_by_offset(client, demo):
    ok, jid = jobs.enqueue("t-demo", "quick")
    os.makedirs(jobs.logs_dir(), exist_ok=True)
    open(jobs.log_path(jid), "w").write("abc\ndef\n")
    d = client.get(f"/jobs/{jid}/log").get_json()
    assert d["text"] == "abc\ndef\n" and d["offset"] == 8 and d["active"] is True and d["state"] == "queued"
    d = client.get(f"/jobs/{jid}/log?offset=4").get_json()
    assert d["text"] == "def\n" and d["offset"] == 8
    assert client.get(f"/jobs/{jid}/log?offset=junk").get_json()["text"] == "abc\ndef\n"
    assert client.get("/jobs/99999/log").status_code == 404


def test_cancel_and_retry_need_csrf_and_login_and_work(client, demo):
    ok, jid = jobs.enqueue("t-demo", "quick", ["z"], "k")
    assert client.post(f"/jobs/{jid}/cancel").status_code == 400
    assert client.post(f"/jobs/{jid}/retry", data={}).status_code == 400
    r = client.post(f"/jobs/{jid}/cancel", data={"csrf_token": csrf(client)}, follow_redirects=True)
    assert b"cancelled" in r.data and jobs.get(jid)["state"] == "cancelled"
    r = client.post(f"/jobs/{jid}/retry", data={"csrf_token": csrf(client)}, follow_redirects=True)
    assert b"Queued again as job #" in r.data
    new = jobs.list_jobs(state="queued")[0]
    assert new["retry_of"] == jid and new["args"] == ["z"] and new["requested_by"] == "admin"
    r = client.post(f"/jobs/{new['id']}/retry", data={"csrf_token": csrf(client)}, follow_redirects=True)
    assert b"still queued" in r.data                                        # cannot retry an active job
    anon = create_app().test_client()
    assert anon.post(f"/jobs/{jid}/cancel", data={}).status_code == 302
    assert client.post("/jobs/99999/cancel", data={"csrf_token": csrf(client)}).status_code == 404


def test_summary_endpoint_drives_the_pages_auto_refresh(client, demo):
    alive()
    s0 = client.get("/jobs/summary").get_json()
    jobs.enqueue("t-demo", "quick")
    s1 = client.get("/jobs/summary").get_json()
    assert s0["worker_alive"] is True and s1["queued"] == 1 and s1["signature"] != s0["signature"]


def test_everything_user_controlled_is_escaped_on_the_job_pages(client, demo):
    evil = "<script>alert(1)</script>"
    ok, jid = jobs.enqueue("t-demo", "quick", [evil], f"k-{evil}", requested_by=evil)
    os.makedirs(jobs.logs_dir(), exist_ok=True)
    open(jobs.log_path(jid), "w").write(f"output {evil}\n")
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET message=? WHERE id=?", (evil, jid))
    conn.close()
    for path in ("/jobs", f"/jobs/{jid}"):
        page = client.get(path).data.decode()
        assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_nav_has_a_jobs_link(client):
    assert 'href="/jobs"' in client.get("/").data.decode()


# ================================================================== CLI

def test_cli_enqueue_list_show_cancel_retry(demo, capsys):
    assert main("jobs", "enqueue", "--key", "k1", "t-demo", "quick", "a", "--flag") == 0
    assert "Queued job #1." in capsys.readouterr().out
    j = jobs.get(1)
    assert (j["args"], j["key"], j["source"], j["requested_by"]) == (["a", "--flag"], "k1", "manual", "console")
    assert main("jobs", "enqueue", "--key", "k1", "t-demo", "quick") == 0        # duplicate: not an error (timers do this)
    assert "already queued or running" in capsys.readouterr().out and len(jobs.list_jobs()) == 1
    assert main("jobs", "list") == 0
    out = capsys.readouterr().out
    assert "queued" in out and "t-demo" in out and "k1" in out
    assert main("jobs", "show", "1") == 0
    assert "t-demo" in capsys.readouterr().out
    assert main("jobs", "show", "99") == 1 and "No job #99" in capsys.readouterr().err
    assert main("jobs", "cancel", "1") == 0 and jobs.get(1)["state"] == "cancelled"
    capsys.readouterr()
    assert main("jobs", "cancel", "1") == 1 and "already finished" in capsys.readouterr().err
    assert main("jobs", "retry", "1") == 0 and "Queued as job #2." in capsys.readouterr().out
    assert main("jobs", "list", "--state", "queued", "--plugin", "t-demo") == 0


def test_cli_enqueue_errors_are_exit_1(demo, capsys):
    assert main("jobs", "enqueue", "nope", "quick") == 1 and "Unknown plugin" in capsys.readouterr().err
    assert main("jobs", "enqueue", "t-demo", "zap") == 1 and "has no command" in capsys.readouterr().err
    pm.disable("t-demo", progress=lambda m: None)
    assert main("jobs", "enqueue", "t-demo", "quick") == 1 and "not enabled" in capsys.readouterr().err


def test_cli_show_prints_the_output_with_log(demo, capsys):
    jobs.enqueue("t-demo", "quick")
    os.makedirs(jobs.logs_dir(), exist_ok=True)
    open(jobs.log_path(1), "w").write("hello from the job\n")
    assert main("jobs", "show", "1", "--log") == 0
    assert "hello from the job" in capsys.readouterr().out


def test_cli_status_exit_code_says_whether_the_worker_is_running(demo, capsys):
    assert main("jobs", "status") == 1
    assert "NOT RUNNING" in capsys.readouterr().out
    jobs.write_heartbeat()
    assert main("jobs", "status") == 0
    out = capsys.readouterr().out
    assert "Worker: running" in out and "0 running, 0 queued" in out


def test_cli_jobs_commands_drop_root_first_and_other_commands_do_not(demo, monkeypatch):
    calls = []
    monkeypatch.setattr(jobs, "drop_privileges", lambda: calls.append("drop") or False)
    main("jobs", "list")
    assert calls == ["drop"]
    main("plugin", "list")
    assert calls == ["drop"]                                                # only the jobs group touches the queue as the service user


def test_cli_a_failed_privilege_drop_stops_before_touching_anything(demo, monkeypatch, capsys):
    monkeypatch.setattr(jobs, "drop_privileges", lambda: (_ for _ in ()).throw(jobs.JobError("no such user")))
    assert main("jobs", "list") == 1
    assert "no such user" in capsys.readouterr().err and not os.path.exists(jobs.paths.jobs_db())


def test_cli_reports_an_unusable_queue_without_a_traceback(demo, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("UAPP_JOBS_DB", str(tmp_path))
    assert main("jobs", "list") == 1
    err = capsys.readouterr().err
    assert "ERROR: Cannot open the job queue" in err and "Traceback" not in err


# ================================================================== manifest job options

@pytest.mark.parametrize("opts,expected", [
    ({"timeout": 0}, "timeout must be a whole number of seconds from 1 to 86400"),
    ({"timeout": 999999}, "timeout must be"),
    ({"timeout": "5m"}, "timeout must be"),
    ({"timeout": True}, "timeout must be"),
    ({"retries": -1}, "retries must be a whole number from 0 to 5"),
    ({"retries": 6}, "retries must be"),
    ({"retry_delay": 0}, "retry_delay must be"),
    ({"retry_delay": 99999}, "retry_delay must be"),
    ({"group": "Has Spaces"}, "group must be lowercase"),
    ({"group": "x" * 50}, "group must be lowercase"),
    ({"group": 5}, "group must be lowercase"),
])
def test_invalid_job_options_skip_the_plugin_and_say_why(demo, opts, expected):
    shutil.rmtree(demo / "t_demo")
    forget()
    make_plugin(demo, manifest_over={"commands": {"quick": {"exec": "scripts/echo.sh", **opts}}, "tasks": []})
    assert "t-demo" not in pm.discover()
    assert any(expected in p for p in pm.problems()["t_demo"])


def test_task_key_must_be_a_short_printable_string(demo):
    shutil.rmtree(demo / "t_demo")
    forget()
    make_plugin(demo, manifest_over={"commands": {"quick": {"exec": "scripts/echo.sh"}},
                                     "tasks": [{"command": "quick", "schedule": "daily", "key": ""}]})
    pm.discover()
    assert any("key must be a short printable string" in p for p in pm.problems()["t_demo"])


def test_command_options_defaults_and_pa_acme_choices():
    m = pm.get("pa-acme")
    assert pm.command_options(m, "renew") == {"timeout": 7200, "retries": 0, "retry_delay": 60, "group": "certbot", "routine": False}
    assert pm.command_options(m, "redeploy")["group"] == "certbot"                  # shares certbot's directory with renew
    assert pm.command_options(m, "check-expiry") == {"timeout": 300, "retries": 0, "retry_delay": 60, "group": None, "routine": False}
    for c in ("renew", "redeploy", "check-expiry"):
        assert pm.command_options(m, c)["retries"] == 0, "pa-acme scripts send their own alerts; no silent retries"


# ================================================================== timers queue jobs

def test_timer_units_queue_a_job_instead_of_running_the_command(demo):
    pm.disable("t-demo", progress=lambda m: None)
    shutil.rmtree(demo / "t_demo")
    forget()
    make_plugin(demo, manifest_over={"commands": {"quick": {"exec": "scripts/echo.sh"}},
                                     "tasks": [{"command": "quick", "schedule": "*:0/5", "key": "the-key"}]})
    pm.enable("t-demo", progress=lambda m: None)
    unit = open(os.path.join(os.environ["UAPP_UNIT_DIR"], "uapp-plugin-t-demo-quick.service")).read()
    assert "jobs enqueue --key the-key --source timer t-demo quick" in unit and "-m uapp run" not in unit
    assert "ProtectSystem=strict" in unit and "NoNewPrivileges=true" in unit


def test_pa_acme_timer_shares_the_run_now_buttons_key(tmp_path):
    m = pm.get("pa-acme")
    renew = next(t for t in m.tasks if t["command"] == "renew")
    _base, service, _timer = pm.render_task_units(m, renew)
    assert "--key renew-ALL --source timer pa-acme renew" in service
    expiry = next(t for t in m.tasks if t["command"] == "check-expiry")
    assert "--key check-expiry --source timer pa-acme check-expiry" in pm.render_task_units(m, expiry)[1]


def test_the_timers_exact_execstart_command_queues_a_job_and_a_repeat_is_a_quiet_no_op(demo, tmp_path):
    """Run the generated unit's ExecStart for real, as a separate process, twice."""
    pm.disable("t-demo", progress=lambda m: None)
    shutil.rmtree(demo / "t_demo")
    forget()
    make_plugin(demo, manifest_over={"commands": {"quick": {"exec": "scripts/echo.sh"}},
                                     "tasks": [{"command": "quick", "schedule": "daily"}]})
    pm.enable("t-demo", progress=lambda m: None)
    unit = open(os.path.join(os.environ["UAPP_UNIT_DIR"], "uapp-plugin-t-demo-quick.service")).read()
    execstart = next(l for l in unit.splitlines() if l.startswith("ExecStart="))[len("ExecStart="):]
    argv = [sys.executable if a.endswith("/python") or a.endswith("python3") else a for a in execstart.split()]
    env = dict(os.environ, PYTHONPATH=ROOT)
    r1 = subprocess.run(argv, env=env, capture_output=True, text=True, cwd="/")
    r2 = subprocess.run(argv, env=env, capture_output=True, text=True, cwd="/")
    assert r1.returncode == 0 and "Queued job #1" in r1.stdout, r1.stdout + r1.stderr
    assert r2.returncode == 0 and "already queued or running" in r2.stdout           # no pile-up, and not a failed unit
    (j,) = jobs.list_jobs()
    assert (j["source"], j["key"], j["command"]) == ("timer", "quick", "quick")


# ================================================================== refresh-units (upgrade path)

def test_refresh_units_rewrites_old_style_timers_of_enabled_plugins_only(demo):
    pm.disable("t-demo", progress=lambda m: None)
    shutil.rmtree(demo / "t_demo")
    forget()
    make_plugin(demo, manifest_over={"commands": {"quick": {"exec": "scripts/echo.sh"}},
                                     "tasks": [{"command": "quick", "schedule": "daily"}]})
    pm.enable("t-demo", progress=lambda m: None)
    path = os.path.join(os.environ["UAPP_UNIT_DIR"], "uapp-plugin-t-demo-quick.service")
    text = open(path).read()
    open(path, "w").write(text.replace("jobs enqueue --key quick --source timer t-demo quick", "run t-demo quick"))
    assert "-m uapp run t-demo quick" in open(path).read()                           # an appliance installed before the queue
    system.CALLS.clear()
    assert pm.refresh_units(progress=lambda m: None) == ["t-demo"]
    assert "jobs enqueue" in open(path).read() and "-m uapp run" not in open(path).read()
    assert "systemctl daemon-reload" in [" ".join(c) for c in system.CALLS]


def test_refresh_units_needs_root_and_a_readable_record_and_skips_disabled(demo, monkeypatch, capsys):
    pm.enable("pa-acme", progress=lambda m: None)
    system.CALLS.clear()
    done = pm.refresh_units(progress=lambda m: None)
    assert done == ["pa-acme"]                                                       # t-demo has no tasks here: skipped
    pm.disable("pa-acme", progress=lambda m: None)
    assert pm.refresh_units(progress=lambda m: None) == []                           # disabled plugins are left alone
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(system, "is_root", lambda: False)
    with pytest.raises(system.SystemError_, match="needs root"):
        pm.refresh_units()
    assert main("plugin", "refresh-units") == 1 and "needs root" in capsys.readouterr().err


def test_cli_refresh_units_reports_what_it_did(demo, capsys):
    pm.enable("pa-acme", progress=lambda m: None)
    assert main("plugin", "refresh-units") == 0
    out = capsys.readouterr().out
    assert "Refreshed the scheduled tasks of 1 plugin(s)" in out and "Refreshing 2 scheduled task(s) of pa-acme" in out


# ================================================================== units / installer contract

def read(*parts):
    return open(os.path.join(ROOT, *parts)).read()


def test_worker_unit_contract():
    u = read("systemd", "uapp-worker.service")
    assert "ExecStart=/opt/uapp/venv/bin/python -m uapp jobs worker" in u
    assert "User=uapp" in u and "Restart=always" in u
    assert "KillMode=mixed" in u                            # SIGTERM goes to the worker ONLY, so it can drain running jobs
    stop = int(next(l for l in u.splitlines() if l.startswith("TimeoutStopSec=")).split("=")[1])
    assert stop > 60                                         # longer than the worker's default 60s drain
    assert "ProtectSystem=strict" in u and "NoNewPrivileges=true" in u
    assert all(p in u for p in ("/etc/uapp", "/var/lib/uapp", "/var/log/uapp", "/run/uapp"))
    assert "User=root" not in u and "\r" not in u


def test_web_restart_no_longer_depends_on_jobs():
    code = [l for l in read("libexec", "restart-web-after-cert.sh").splitlines() if not l.lstrip().startswith("#")]
    assert not any(w in l for l in code for w in (".lock", "find ", "WAIT_IDLE", "POLL", "waiting for running jobs"))
    assert "15 minutes" not in read("systemd", "uapp-web-restart.service")
    tmp = read("systemd", "uapp.tmpfiles.conf")
    assert "/run/uapp/plugins" not in tmp                    # the old lock-file directory is gone


def test_installer_starts_the_worker_first_and_moves_old_timers_to_the_queue():
    sh = read("install.sh")
    assert "systemctl enable uapp-web.service uapp-worker.service uapp-web-restart.path" in sh
    assert sh.index("systemctl restart uapp-worker.service") < sh.index("systemctl restart uapp-web.service")
    assert "plugin refresh-units" in sh and sh.index("plugin refresh-units") > sh.index("systemctl restart uapp-worker.service")
    assert "mkdir -p /run/uapp/plugins" not in sh


def test_the_plugin_action_runner_still_works_with_the_new_manifest_fields(demo):
    """The root-side runner re-reads manifests; the new keys must not trip its validation."""
    from uapp.core import plugin_action as pa
    assert "pa-acme" in pm.discover() and pm.problems() == {}
    assert pa.ACTIONS == ("enable", "disable", "upgrade")


# ================================================================== end to end

def test_run_renewal_now_button_to_worker_to_the_real_script_and_back(tmp_path, monkeypatch):
    """The whole path with nothing mocked except certbot itself: the web button queues a job, the worker runs
    `uapp run pa-acme renew` as a separate process, which runs the real acme-renew.sh, which calls a fake certbot."""
    pm.enable("pa-acme", progress=lambda m: None)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    certbot = bindir / "certbot"
    certbot.write_text(textwrap.dedent("""\
        #!/bin/sh
        if [ "$1" = "--version" ]; then echo "certbot 3.0.0"; exit 0; fi
        echo "FAKE-CERTBOT args: $@"
        exit ${FAKE_CERTBOT_EXIT:-0}
    """))
    certbot.chmod(certbot.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    cfg = {"acme": {"email": "ops@corp.test", "server": "https://acme.invalid/dir"}, "alerts": {"expiry_warn_days": 14},
           "dns_providers": {"d": {"type": "generic_webhook", "settings": {"add_url": "x", "remove_url": "y"}}},
           "deploy_providers": {}, "domains": [{"name": "vpn.example.com", "dns_provider": "d", "cert_name_prefix": "gp",
                                                "deploy_targets": []}]}
    from uapp.plugins.pa_acme import config
    config.save_config(cfg)

    app = create_app()
    c = app.test_client()
    c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    c.post("/login", data={"username": "admin", "password": PW})
    r = c.post("/p/pa-acme/renew-now", data={"csrf_token": csrf(c)}, follow_redirects=True)
    assert b"Renewal of all domains queued" in r.data and b"job #1" in r.data
    assert "pa-acme" in c.get("/jobs").data.decode()
    ok, msg = jobs.enqueue("pa-acme", "renew", [], "renew-ALL")
    assert not ok and "already queued or running" in msg                     # the "run now" button and the timer share one key

    w = Worker(poll=0.05)
    try:
        end = time.time() + 60
        while time.time() < end and jobs.get(1)["state"] not in ("succeeded", "failed"):
            w.tick()
            time.sleep(0.1)
    finally:
        w.shutdown(grace=0)
    j = jobs.get(1)
    assert j["state"] == "succeeded", (j, jobs.log_tail(1))
    out = jobs.log_tail(1)
    assert "FAKE-CERTBOT args:" in out and "--cert-name vpn.example.com" in out and "OK: vpn.example.com" in out
    page = c.get("/jobs/1").data.decode()
    assert "succeeded" in page and "FAKE-CERTBOT" in page and "Run again" in page
    # and the plugin's own log still gets the script's lines, as before
    from uapp.core import paths
    assert "OK: vpn.example.com" in open(paths.plugin_log("pa-acme")).read()
