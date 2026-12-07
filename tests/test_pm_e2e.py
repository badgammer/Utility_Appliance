"""
ping-monitor end to end, with nothing mocked between the timer and the mailbox: the timer's own ExecStart command, the
job queue, the real worker starting `python -m uapp run ping-monitor sweep` as a separate process, real TCP devices,
the real notification pipeline into a fake SMTP server, and the Jobs page.
"""
import os
import socket
import subprocess
import sys
import time

import pytest

from uapp import cli
from uapp.core import jobs, notifications as n, plugin_manager as pm
from uapp.core.web import create_app
from uapp.core.worker import Worker
from uapp.plugins.ping_monitor import db, probes
from fakes import FakeSMTP
from pmhelp import add, state

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "correct-horse-battery"


def main(*argv):
    return cli.main(list(argv))


class Service:
    def __init__(self):
        self.port = None
        self.start()

    def start(self):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", self.port or 0))
        s.listen(16)
        self.sock, self.port = s, s.getsockname()[1]

    def stop(self):
        self.sock.close()


@pytest.fixture
def svc():
    s = Service()
    yield s
    try:
        s.sock.close()
    except OSError:
        pass


@pytest.fixture
def env(tmp_path, svc):
    """The plugin enabled, mail pointed at a fake SMTP server, and a worker."""
    pm.enable("ping-monitor", progress=lambda m: None)
    srv = FakeSMTP(tmp_path)
    s = n.default_settings()
    s.update(enabled=True, recipients=["noc@x.com"], from_address="monitor@appliance.test", subject_prefix="[UAPP]")
    s["smtp"].update(host="127.0.0.1", port=srv.port, security="none")
    n.save_settings(s)
    w = Worker(poll=0.05)
    yield w, srv
    w.shutdown(grace=0)
    srv.close()


def run_sweep_job(w, timeout=30):
    """Queue a sweep exactly as the timer's unit does, and let the real worker run it. Returns the finished job."""
    assert main("jobs", "enqueue", "--key", "sweep", "--source", "timer", "ping-monitor", "sweep") == 0
    (j,) = [x for x in jobs.list_jobs(state="active")]
    end = time.time() + timeout
    while time.time() < end and jobs.get(j["id"])["active"]:
        w.tick()
        time.sleep(0.05)
    w.tick()
    done = jobs.get(j["id"])
    assert not done["active"], done
    return done


def mail(srv, count, timeout=5):
    end = time.time() + timeout
    while time.time() < end and len(srv.messages) < count:
        time.sleep(0.05)
    return [m[1]["Subject"] for m in srv.messages]


def test_the_timers_own_command_queues_a_routine_sweep_and_a_repeat_is_a_quiet_no_op():
    pm.enable("ping-monitor", progress=lambda m: None)
    unit = open(os.path.join(os.environ["UAPP_UNIT_DIR"], "uapp-plugin-ping-monitor-sweep.service")).read()
    timer = open(os.path.join(os.environ["UAPP_UNIT_DIR"], "uapp-plugin-ping-monitor-sweep.timer")).read()
    assert "OnUnitActiveSec=60s" in timer and "AccuracySec=1s" in timer
    execstart = next(l for l in unit.splitlines() if l.startswith("ExecStart="))[len("ExecStart="):]
    argv = [sys.executable if a.endswith("python") or a.endswith("python3") else a for a in execstart.split()]
    envv = dict(os.environ, PYTHONPATH=ROOT)
    r1 = subprocess.run(argv, env=envv, capture_output=True, text=True, cwd="/")
    r2 = subprocess.run(argv, env=envv, capture_output=True, text=True, cwd="/")
    assert r1.returncode == 0 and "Queued job #1" in r1.stdout, r1.stdout + r1.stderr
    assert r2.returncode == 0 and "already queued or running" in r2.stdout                  # the next tick while one is queued
    (j,) = jobs.list_jobs()
    assert (j["source"], j["key"], j["routine"], j["timeout_s"]) == ("timer", "sweep", True, 300)


def test_real_worker_real_sweep_real_mail(env, svc):
    w, srv = env
    conn = db.connect(pm.context("ping-monitor"))
    add(conn, "firewall", "127.0.0.1", check_type="tcp", port=svc.port)
    add(conn, "web", "127.0.0.1", check_type="tcp", port=svc.port, parent="firewall")

    for _ in range(2):
        j = run_sweep_job(w)
        assert (j["state"], j["exit_code"], j["routine"]) == ("succeeded", 0, True)
    assert "sweep: 2 checked, 2 answering, 0 not answering" in jobs.log_tail(j["id"])
    assert [state(conn, x)["state"] for x in ("firewall", "web")] == ["up", "up"] and srv.messages == []
    assert jobs.list_jobs(include_routine=False) == []                       # a working monitor leaves the Jobs page empty

    svc.stop()
    for _ in range(3):
        j = run_sweep_job(w)
    assert j["state"] == "succeeded" and "firewall: up -> down" in jobs.log_tail(j["id"])
    assert "alert device_down for firewall: sent" in jobs.log_tail(j["id"])
    assert mail(srv, 1) == ["[UAPP] Device DOWN - firewall"]                  # one email; "web" behind it said nothing
    assert [state(conn, x)["state"] for x in ("firewall", "web")] == ["down", "unreachable"]

    run_sweep_job(w)
    time.sleep(0.2)
    assert len(srv.messages) == 1                                             # still down: no repeats

    svc.start()
    for _ in range(2):
        run_sweep_job(w)
    assert mail(srv, 2) == ["[UAPP] Device DOWN - firewall", "[UAPP] Device recovered - firewall"]
    assert jobs.list_jobs(include_routine=False) == []
    log = open(os.path.join(os.environ["UAPP_LOG"], "plugins", "ping-monitor.log")).read()
    assert "firewall: up -> down" in log and "firewall: down -> up" in log
    assert "answering" not in log                                             # quiet sweeps leave the plugin log alone
    conn.close()


def test_the_overview_and_dashboard_reflect_what_the_worker_found(env, svc):
    w, _srv = env
    conn = db.connect(pm.context("ping-monitor"))
    add(conn, "a", "127.0.0.1", check_type="tcp", port=svc.port)
    run_sweep_job(w)
    c = create_app().test_client()
    c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    c.post("/login", data={"username": "admin", "password": PW})
    p = c.get("/p/ping-monitor/").data.decode()
    assert ">up<" in p and "Last sweep: " in p and "never" not in p.split("Last sweep:")[1][:12]
    assert "1 of 1 device(s) up" in c.get("/plugins").data.decode()
    jobs_page = c.get("/jobs").data.decode()
    assert "ping-monitor</strong> <span class=\"mono\">sweep" not in jobs_page          # hidden: routine and succeeded
    assert "ping-monitor</strong> <span class=\"mono\">sweep" in c.get("/jobs?routine=1").data.decode()
    conn.close()


@pytest.mark.skipif(probes.icmp_permitted()[0], reason="this host allows unprivileged ICMP; the denial path cannot occur here")
def test_a_host_that_forbids_icmp_gets_a_monitor_problem_not_a_wall_of_down_alerts(env):
    """The REAL denial path (this sandbox forbids ping sockets): nothing is mocked."""
    w, srv = env
    conn = db.connect(pm.context("ping-monitor"))
    for i in range(1, 4):
        add(conn, f"sw{i}", f"192.0.2.{i}")                                   # RFC 5737 TEST-NET: would be 'down' if misjudged
    first = run_sweep_job(w)
    assert first["state"] == "failed" and first["exit_code"] == 1             # a visible failed job, once
    assert "MONITOR PROBLEM (3 device(s))" in jobs.log_tail(first["id"]) and "net.ipv4.ping_group_range" in jobs.log_tail(first["id"])
    for _ in range(3):
        again = run_sweep_job(w)
        assert again["state"] == "succeeded"                                  # then quiet: not 1440 failed jobs a day
    assert [state(conn, f"sw{i}")["state"] for i in range(1, 4)] == ["unknown"] * 3
    assert mail(srv, 1) == ["[UAPP] Monitor problem - ping-monitor"] and len(srv.messages) == 1     # no device was reported down
    h = pm.safe_health(pm.get("ping-monitor"))
    assert h["status"] == "fail" and "ping_group_range" in h["detail"]
    shown = jobs.list_jobs(include_routine=False)
    assert [j["state"] for j in shown] == ["failed"]                           # the one failure is on the Jobs page
    conn.close()


def test_dry_run_as_a_real_process_checks_but_changes_nothing(svc):
    pm.enable("ping-monitor", progress=lambda m: None)
    conn = db.connect(pm.context("ping-monitor"))
    add(conn, "alive", "127.0.0.1", check_type="tcp", port=svc.port)
    svc.stop()
    envv = dict(os.environ, PYTHONPATH=ROOT)
    r = subprocess.run([sys.executable, "-m", "uapp", "run", "ping-monitor", "sweep", "--dry-run"], env=envv,
                       capture_output=True, text=True, cwd="/")
    assert r.returncode == 0, r.stderr
    assert "alive" in r.stdout and "DOWN" in r.stdout and "dry run: nothing saved or sent" in r.stdout
    assert state(conn, "alive")["state"] == "unknown" and conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0
    conn.close()


def test_disabling_keeps_the_data_and_enabling_again_resumes(svc):
    pm.enable("ping-monitor", progress=lambda m: None)
    conn = db.connect(pm.context("ping-monitor"))
    add(conn, "keep", "127.0.0.1", check_type="tcp", port=svc.port)
    conn.close()
    pm.disable("ping-monitor", progress=lambda m: None)
    assert not [f for f in os.listdir(os.environ["UAPP_UNIT_DIR"]) if "ping-monitor" in f]       # timer removed
    ok, msg = jobs.enqueue("ping-monitor", "sweep")
    assert not ok and "not enabled" in msg
    assert os.path.exists(db.db_path(pm.context("ping-monitor")))                                  # data is kept
    pm.enable("ping-monitor", progress=lambda m: None)
    conn = db.connect(pm.context("ping-monitor"))
    assert db.find_by_name(conn, "keep") is not None
    assert [f for f in os.listdir(os.environ["UAPP_UNIT_DIR"]) if "ping-monitor-sweep.timer" in f]
    conn.close()


def test_a_queued_sweep_for_a_plugin_that_was_then_disabled_is_cancelled_not_run(env):
    w, _srv = env
    ok, jid = jobs.enqueue("ping-monitor", "sweep", [], "sweep", source="timer")
    pm.disable("ping-monitor", progress=lambda m: None)
    for _ in range(5):
        w.tick()
    assert jobs.get(jid)["state"] == "cancelled" and "not enabled" in jobs.get(jid)["message"]
