"""ping-monitor sweep, end to end: real TCP devices, the real notification pipeline into a fake SMTP server."""
import fcntl
import os
import socket
import threading
import time

import pytest

from uapp.core import notifications as n, plugin_manager as pm
from uapp.plugins.ping_monitor import db, engine, probes, sweep
from uapp.plugins.ping_monitor.plugin import Plugin
from uapp.plugins.ping_monitor.probes import Result
from fakes import FakeSMTP
from pmhelp import add, state


class Server:
    """A TCP service we can stop and restart on the SAME port, to play a device going down and coming back."""
    def __init__(self):
        self.sock, self.port = None, None
        self.start()

    def start(self):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", self.port or 0))
        s.listen(16)
        self.sock, self.port = s, s.getsockname()[1]

    def stop(self):
        if self.sock:
            self.sock.close()
            self.sock = None


@pytest.fixture
def svc():
    s = Server()
    yield s
    s.stop()


@pytest.fixture
def smtpd(tmp_path):
    srv = FakeSMTP(tmp_path)
    s = n.default_settings()
    s.update(enabled=True, recipients=["noc@x.com"], from_address="monitor@appliance.test", subject_prefix="[UAPP]")
    s["smtp"].update(host="127.0.0.1", port=srv.port, security="none")
    n.save_settings(s)
    yield srv
    srv.close()


def wait_mail(srv, count, timeout=5):
    end = time.time() + timeout
    while time.time() < end and len(srv.messages) < count:
        time.sleep(0.05)
    return srv.messages


def subjects(srv):
    return [m[1]["Subject"] for m in srv.messages]


def sweeps(ctx, k, start=1000.0, **kw):
    out = None
    for i in range(k):
        out = sweep.run_sweep(ctx, notify=ctx.notify, at=start + i * 60, **kw)
    return out


# ------------------------------------------------------------------ the whole story, with real mail

def test_outage_and_recovery_send_exactly_one_email_each_with_a_down_parent_silencing_its_children(pm_ctx, pm_conn, svc, smtpd):
    add(pm_conn, "firewall", "127.0.0.1", check_type="tcp", port=svc.port)
    add(pm_conn, "web", "127.0.0.1", check_type="tcp", port=svc.port, parent="firewall")
    add(pm_conn, "db", "127.0.0.1", check_type="tcp", port=svc.port, parent="web")
    s = sweeps(pm_ctx, 2)
    assert (s["up"], s["down"], s["exit_code"]) == (3, 0, 0) and smtpd.messages == []

    svc.stop()                                                      # everything behind the firewall disappears
    s = sweeps(pm_ctx, 3, start=2000.0)
    assert s["down"] == 3 and {(nm, new) for _i, nm, _o, new in s["transitions"]} == \
        {("firewall", "down"), ("web", "unreachable"), ("db", "unreachable")}
    msgs = wait_mail(smtpd, 1)
    assert len(msgs) == 1 and subjects(smtpd) == ["[UAPP] Device DOWN - firewall"]       # ONE email, not three
    body = msgs[0][1].get_payload()
    assert "Host: 127.0.0.1" in body and f"connection refused on port {svc.port}" in body and "Check: TCP port" in body
    assert [state(pm_conn, x)["state"] for x in ("firewall", "web", "db")] == ["down", "unreachable", "unreachable"]

    sweeps(pm_ctx, 5, start=3000.0)                                 # a long outage stays quiet
    assert len(smtpd.messages) == 1

    svc.start()
    sweeps(pm_ctx, 2, start=4000.0)
    msgs = wait_mail(smtpd, 2)
    assert subjects(smtpd) == ["[UAPP] Device DOWN - firewall", "[UAPP] Device recovered - firewall"]
    assert "It was down for" in msgs[1][1].get_payload()
    assert [state(pm_conn, x)["state"] for x in ("firewall", "web", "db")] == ["up", "up", "up"]


def test_a_brief_blip_never_sends_anything(pm_ctx, pm_conn, svc, smtpd):
    add(pm_conn, "a", "127.0.0.1", check_type="tcp", port=svc.port)
    sweeps(pm_ctx, 2)
    svc.stop()
    sweeps(pm_ctx, 2, start=2000.0)                                 # two failed sweeps (threshold is 3)
    svc.start()
    sweeps(pm_ctx, 3, start=3000.0)
    time.sleep(0.2)
    assert smtpd.messages == [] and state(pm_conn, "a")["state"] == "up"


def test_an_alert_that_could_not_be_sent_is_retried_and_not_lost(pm_ctx, pm_conn, svc, smtpd, monkeypatch):
    add(pm_conn, "a", "127.0.0.1", check_type="tcp", port=svc.port)
    sweeps(pm_ctx, 2)
    svc.stop()
    real = n.send_message
    mail_up = {"yes": False}

    def flaky(*a, **k):
        if not mail_up["yes"]:
            raise n.NotificationError("mail server is down")
        return real(*a, **k)
    monkeypatch.setattr(n, "send_message", flaky)
    sweeps(pm_ctx, 3, start=2000.0)                                  # it goes DOWN while mail is broken
    assert smtpd.messages == [] and state(pm_conn, "a")["pending"] == "device_down"
    sweep.run_sweep(pm_ctx, notify=pm_ctx.notify, at=2200.0)         # still inside the back-off: not retried
    mail_up["yes"] = True
    sweep.run_sweep(pm_ctx, notify=pm_ctx.notify, at=2180.0 + engine.RETRY_SECONDS + 60)
    wait_mail(smtpd, 1)
    assert subjects(smtpd) == ["[UAPP] Device DOWN - a"]
    assert state(pm_conn, "a")["pending"] is None


def test_alerts_do_nothing_but_keep_state_when_notifications_are_switched_off(pm_ctx, pm_conn, svc):
    s = n.default_settings()
    s["enabled"] = False
    n.save_settings(s)
    add(pm_conn, "a", "127.0.0.1", check_type="tcp", port=svc.port)
    sweeps(pm_ctx, 2)
    svc.stop()
    out = sweeps(pm_ctx, 3, start=2000.0)
    assert state(pm_conn, "a")["state"] == "down" and out["exit_code"] == 0       # state is tracked either way


# ------------------------------------------------------------------ a monitor problem is not a device outage

def broken(why="ICMP is not permitted"):
    return lambda d, cfg: Result.broken(why)


def test_checks_the_appliance_cannot_run_never_mark_devices_down(pm_ctx, pm_conn, smtpd):
    add(pm_conn, "a")
    add(pm_conn, "b", "10.0.0.2")
    for i in range(10):
        s = sweep.run_sweep(pm_ctx, notify=pm_ctx.notify, probe_fn=broken(), at=1000.0 + i * 60)
    assert [state(pm_conn, x)["state"] for x in "ab"] == ["unknown", "unknown"]       # untouched
    assert pm_conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0          # and no fake "failed" samples
    assert db.meta_get(pm_conn, "monitor_error").startswith("ICMP is not permitted (affects 2 device(s))")
    wait_mail(smtpd, 1)
    time.sleep(0.2)
    assert subjects(smtpd) == ["[UAPP] Monitor problem - ping-monitor"]  # reported once, as a monitor problem


def test_a_monitor_problem_fails_the_job_when_new_then_at_most_hourly(pm_ctx, pm_conn):
    add(pm_conn, "a")
    codes = [sweep.run_sweep(pm_ctx, probe_fn=broken(), at=1000.0 + i * 60)["exit_code"] for i in range(5)]
    assert codes == [1, 0, 0, 0, 0]                                   # one failed job, not 1440 a day
    assert sweep.run_sweep(pm_ctx, probe_fn=broken(), at=1000.0 + 3700)["exit_code"] == 1       # an hour later: again
    assert sweep.run_sweep(pm_ctx, probe_fn=broken("something else"), at=1000.0 + 3760)["exit_code"] == 1   # new problem
    good = sweep.run_sweep(pm_ctx, probe_fn=lambda d, c: Result.good(1.0), at=1000.0 + 3800)
    assert good["exit_code"] == 0 and db.meta_get(pm_conn, "monitor_error") == ""     # cleared when it goes away
    assert sweep.run_sweep(pm_ctx, probe_fn=broken(), at=1000.0 + 3860)["exit_code"] == 1      # and a recurrence is "new"


def test_mixed_results_only_judge_the_checks_that_ran(pm_ctx, pm_conn):
    add(pm_conn, "ran")
    add(pm_conn, "blocked", "10.0.0.2")
    fn = lambda d, c: Result.good(1.0) if d["name"] == "ran" else Result.broken("no socket")      # noqa: E731
    s = sweep.run_sweep(pm_ctx, probe_fn=fn, at=1000.0)
    assert (s["checked"], s["up"], s["errors"]) == (2, 1, [("no socket", ["blocked"])])
    assert state(pm_conn, "ran")["state"] == "up" and state(pm_conn, "blocked")["state"] == "unknown"


# ------------------------------------------------------------------ mechanics

def test_probe_all_runs_concurrently_and_reports_what_missed_the_deadline():
    release = threading.Event()
    devices = [{"id": i, "name": f"d{i}"} for i in range(1, 5)]

    def fn(d, cfg):
        if d["id"] == 4:
            release.wait(10)                                         # a probe stuck in a slow name lookup
        else:
            time.sleep(0.05)
        return Result.good(1.0)
    t0 = time.monotonic()
    done, unfinished = sweep.probe_all(devices, {}, fn, workers=8, deadline_s=0.5)
    release.set()
    assert time.monotonic() - t0 < 3 and sorted(done) == [1, 2, 3] and [d["id"] for d in unfinished] == [4]


def test_probe_all_is_actually_parallel():
    devices = [{"id": i, "name": f"d{i}"} for i in range(1, 21)]
    t0 = time.monotonic()
    done, unfinished = sweep.probe_all(devices, {}, lambda d, c: (time.sleep(0.2), Result.good(1.0))[1], workers=20)
    assert len(done) == 20 and unfinished == [] and time.monotonic() - t0 < 1.5        # 20 x 0.2s serially would be 4s


def test_probe_all_with_no_devices_and_limited_workers():
    assert sweep.probe_all([], {}, lambda d, c: None) == ({}, [])
    devices = [{"id": i, "name": f"d{i}"} for i in range(1, 7)]
    done, _u = sweep.probe_all(devices, {}, lambda d, c: Result.good(1.0), workers=2)
    assert len(done) == 6


def test_unfinished_checks_leave_their_devices_alone_and_are_counted(pm_ctx, pm_conn):
    add(pm_conn, "fast")
    add(pm_conn, "stuck", "10.0.0.2")
    release = threading.Event()

    def fn(d, cfg):
        if d["name"] == "stuck":
            release.wait(10)
        return Result.good(1.0)
    s = sweep.run_sweep(pm_ctx, probe_fn=fn, at=1000.0, deadline_s=0.4)
    release.set()
    assert s["checked"] == 1 and s["not_finished"] == 1 and db.meta_get(pm_conn, "last_sweep_not_finished") == "1"
    assert state(pm_conn, "stuck")["state"] == "unknown"


def test_another_sweep_running_means_this_one_does_nothing(pm_ctx, pm_conn):
    add(pm_conn, "a")
    fd = os.open(os.path.join(pm_ctx.var_dir, "sweep.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        calls = []
        s = sweep.run_sweep(pm_ctx, probe_fn=lambda d, c: calls.append(1) or Result.good(1.0), at=1000.0)
        assert s["skipped_lock"] is True and calls == []
        assert state(pm_conn, "a")["state"] == "unknown"
    finally:
        os.close(fd)
    assert sweep.run_sweep(pm_ctx, probe_fn=lambda d, c: Result.good(1.0), at=1000.0)["skipped_lock"] is False


def test_dry_run_checks_but_changes_nothing_and_sends_nothing(pm_ctx, pm_conn, svc, smtpd):
    add(pm_conn, "a", "127.0.0.1", check_type="tcp", port=svc.port)
    svc.stop()
    calls = []
    for _ in range(4):
        s = sweep.run_sweep(pm_ctx, notify=lambda *a: calls.append(a), dry_run=True)
    assert s["down"] == 1 and s["transitions"] == [] and calls == [] and smtpd.messages == []
    assert state(pm_conn, "a")["state"] == "unknown" and pm_conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0
    assert db.meta_get(pm_conn, "last_sweep_at") is None
    assert s["rows"][0][0] == "a" and s["rows"][0][1].kind == "fail"


def test_no_devices_is_a_quiet_successful_sweep_and_still_beats(pm_ctx, pm_conn):
    s = sweep.run_sweep(pm_ctx, at=1234.0)
    assert (s["checked"], s["exit_code"]) == (0, 0) and db.meta_get(pm_conn, "last_sweep_at") == "1234.0"


def test_paused_devices_are_not_checked(pm_ctx, pm_conn):
    add(pm_conn, "off", enabled=False)
    seen = []
    sweep.run_sweep(pm_ctx, probe_fn=lambda d, c: seen.append(d["name"]) or Result.good(1.0), at=1000.0)
    assert seen == []


def test_settings_reach_the_probes(pm_ctx, pm_conn):
    pm_ctx.save_config({"probe_timeout": 1.5, "probe_attempts": 4, "down_after": 2})
    add(pm_conn, "a")
    seen = []
    sweep.run_sweep(pm_ctx, probe_fn=lambda d, c: seen.append(dict(c)) or Result.good(1.0), at=1000.0)
    assert (seen[0]["probe_timeout"], seen[0]["probe_attempts"], seen[0]["down_after"], seen[0]["up_after"]) == (1.5, 4, 2, 2)


# ------------------------------------------------------------------ the commands

def test_command_prints_a_summary_transitions_and_logs_to_the_plugin_log(pm_ctx, pm_conn, svc, capsys):
    add(pm_conn, "a", "127.0.0.1", check_type="tcp", port=svc.port)
    assert sweep.command(pm_ctx, []) == 0
    out = capsys.readouterr().out
    assert "sweep: 1 checked, 1 answering, 0 not answering" in out and "a: unknown -> up" in out
    svc.stop()
    for _ in range(3):
        sweep.command(pm_ctx, [])
    log = open(os.path.join(os.environ["UAPP_LOG"], "plugins", "ping-monitor.log")).read()
    assert "a: unknown -> up" in log and "a: up -> down" in log
    assert log.count("\n") == 2                                       # quiet sweeps write nothing to the plugin log


def test_command_dry_run_output(pm_ctx, pm_conn, svc, capsys):
    add(pm_conn, "alive", "127.0.0.1", check_type="tcp", port=svc.port)
    add(pm_conn, "dead", "127.0.0.1", check_type="tcp", port=Server().port)
    assert sweep.command(pm_ctx, ["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "alive" in out and "dead" in out and "DOWN" in out and "connection refused" in out
    assert "(dry run: nothing saved or sent)" in out


def test_command_reports_a_monitor_problem_on_stderr_and_exits_1(pm_ctx, pm_conn, monkeypatch, capsys):
    add(pm_conn, "a")
    monkeypatch.setattr(probes, "probe", lambda d, c, **k: Result.broken("ICMP is not permitted"))
    assert sweep.command(pm_ctx, []) == 1
    assert "MONITOR PROBLEM (1 device(s)): ICMP is not permitted" in capsys.readouterr().err


def test_command_refuses_root_and_unusable_database(pm_ctx, monkeypatch, capsys):
    real_euid = os.geteuid
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert sweep.command(pm_ctx, []) == 2 and "service account" in capsys.readouterr().err
    assert sweep.status_command(pm_ctx, []) == 2
    monkeypatch.setattr(os, "geteuid", real_euid)
    monkeypatch.setenv("UAPP_FAKE_SYSTEM", "1")
    os.makedirs(os.path.dirname(db.db_path(pm_ctx)), exist_ok=True)
    open(db.db_path(pm_ctx), "wb").write(b"junk" * 100)
    assert sweep.command(pm_ctx, []) == 1 and "ERROR: Cannot open the monitor database" in capsys.readouterr().err
    assert sweep.status_command(pm_ctx, []) == 1


def test_lock_message(pm_ctx, pm_conn, capsys):
    fd = os.open(os.path.join(pm_ctx.var_dir, "sweep.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert sweep.command(pm_ctx, []) == 0 and "Another sweep is already running" in capsys.readouterr().out
    finally:
        os.close(fd)


def test_status_command(pm_ctx, pm_conn, capsys):
    assert sweep.status_command(pm_ctx, []) == 0 and "No devices configured yet" in capsys.readouterr().out
    add(pm_conn, "core", "10.0.0.1")
    add(pm_conn, "web", "10.0.0.2", check_type="tcp", port=443, parent="core")
    add(pm_conn, "off", "10.0.0.3", enabled=False)
    engine.apply_results(pm_conn, {1: Result.good(2.5), 2: Result.good(9.0)}, {"down_after": 3, "up_after": 2}, time.time() - 125)
    db.meta_set(pm_conn, "last_sweep_at", time.time() - 125)
    db.meta_set(pm_conn, "monitor_error", "ICMP is not permitted (affects 1 device(s))")
    assert sweep.status_command(pm_ctx, []) == 0
    out = capsys.readouterr().out
    assert "core" in out and "up" in out and "2.5 ms" in out and "tcp/443" in out and "(parent core)" in out
    import re
    assert "off" in out and "paused" in out and re.search(r"Last sweep: 2m \d+s ago", out)
    assert "MONITOR PROBLEM: ICMP is not permitted" in out


# ------------------------------------------------------------------ plugin health / widget

def test_health_progression(pm_ctx, pm_conn, monkeypatch):
    p = Plugin()
    monkeypatch.setattr(probes, "icmp_permitted", lambda: (True, ""))
    h = p.health(pm_ctx)
    assert h["status"] == "warn" and "No devices" in h["detail"]
    add(pm_conn, "a")
    add(pm_conn, "b", "10.0.0.2")
    assert p.health(pm_ctx)["status"] == "warn" and "first sweep" in p.health(pm_ctx)["detail"]
    sweep.run_sweep(pm_ctx, probe_fn=lambda d, c: Result.good(1.0), at=time.time())
    assert p.health(pm_ctx) == {"status": "ok", "detail": "2 of 2 device(s) up."}
    db.meta_set(pm_conn, "last_sweep_at", time.time() - 600)
    h = p.health(pm_ctx)
    assert h["status"] == "fail" and "No sweep has completed for 10m" in h["detail"] and "jobs status" in h["detail"]


def test_health_reports_down_devices_monitor_errors_and_missing_icmp(pm_ctx, pm_conn, monkeypatch):
    p = Plugin()
    for i, name in enumerate("abcdefg", 1):
        add(pm_conn, name, f"10.0.0.{i}")
    ids = [db.find_by_name(pm_conn, x)["id"] for x in "abcdefg"]
    for i in range(3):
        engine.apply_results(pm_conn, {ids[0]: Result.failed("x"), ids[1]: Result.failed("x"), ids[2]: Result.good(1.0)},
                             {"down_after": 3, "up_after": 2}, time.time() - 30 + i)
    db.meta_set(pm_conn, "last_sweep_at", time.time())
    monkeypatch.setattr(probes, "icmp_permitted", lambda: (True, ""))
    h = p.health(pm_ctx)
    assert h["status"] == "warn" and h["detail"] == "2 device(s) down: a, b."
    db.meta_set(pm_conn, "monitor_error", "no sockets")
    assert p.health(pm_ctx) == {"status": "fail", "detail": "no sockets"}
    db.meta_set(pm_conn, "monitor_error", "")
    monkeypatch.setattr(probes, "icmp_permitted", lambda: (False, "ICMP is not permitted: run sysctl"))
    assert p.health(pm_ctx) == {"status": "fail", "detail": "ICMP is not permitted: run sysctl"}


def test_health_does_not_demand_icmp_when_only_tcp_devices_exist(pm_ctx, pm_conn, monkeypatch):
    add(pm_conn, "a", "10.0.0.1", check_type="tcp", port=22)
    db.meta_set(pm_conn, "last_sweep_at", time.time())
    monkeypatch.setattr(probes, "icmp_permitted", lambda: (False, "no ICMP"))
    assert Plugin().health(pm_ctx)["status"] != "fail"


def test_health_and_widget_survive_an_unusable_database(pm_ctx):
    os.makedirs(os.path.dirname(db.db_path(pm_ctx)), exist_ok=True)
    open(db.db_path(pm_ctx), "wb").write(b"junk" * 100)
    assert Plugin().health(pm_ctx)["status"] == "fail"
    w = Plugin().widget(pm_ctx)
    assert w["stats"] == [] and "Cannot open the monitor database" in w["note"]


def test_widget_counts_and_names(pm_ctx, pm_conn):
    w = Plugin().widget(pm_ctx)
    assert w["note"] == "Add devices to start monitoring." and w["link"] == "ping_monitor.overview"
    for i, name in enumerate("abcde", 1):
        add(pm_conn, name, f"10.0.0.{i}")
    ids = [db.find_by_name(pm_conn, x)["id"] for x in "abcde"]
    for i in range(3):
        engine.apply_results(pm_conn, {ids[0]: Result.failed("x"), ids[1]: Result.failed("x"), ids[2]: Result.good(1.0),
                                       ids[3]: Result.failed("x"), ids[4]: Result.failed("x")},
                             {"down_after": 3, "up_after": 2}, 1000.0 + i)
    pm_conn.execute("UPDATE device_state SET state='unreachable' WHERE device_id=?", (ids[4],))
    w = Plugin().widget(pm_ctx)
    assert {s["label"]: s["value"] for s in w["stats"]} == {"Monitored": 5, "Up": 1, "Down": 3, "Unreachable": 1}
    assert w["note"] == "Down: a, b, d"
