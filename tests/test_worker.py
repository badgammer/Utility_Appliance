"""
The job worker, with REAL processes: jobs are started as `python -m uapp run ...` in their own process group,
output goes to a file, and timeouts, cancels, retries, groups and shutdown are exercised against live children.

Time-dependent rules (timeouts, retry backoff, kill grace) use an injected clock that the test advances, so
nothing here sleeps for real except while a child process is actually starting up.
"""
import os
import signal
import subprocess
import sys
import time

import pytest

from uapp.core import jobs, notifications, plugin_manager as pm, system
from uapp.core.worker import Worker
from plugin_factory import forget, make_plugin

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLEEP = "31.37"            # a distinctive sleep length so leftover processes can be found by their command line

COMMANDS = {
    "sleepy": {"exec": "scripts/sleep.sh", "timeout": 20},
    "sleepy_retry": {"exec": "scripts/sleep.sh", "timeout": 20, "retries": 2, "retry_delay": 10},
    "echoer": {"exec": "scripts/echo.sh"},
    "failer": {"exec": "scripts/exit.sh"},
    "flaky": {"exec": "scripts/flaky.sh", "retries": 2, "retry_delay": 10},
    "retrier": {"exec": "scripts/exit.sh", "retries": 2, "retry_delay": 10},
    "timeouty": {"exec": "scripts/sleep.sh", "timeout": 5, "retries": 1, "retry_delay": 10},
    "stubborn": {"exec": "scripts/stubborn.sh", "timeout": 5},
    "stubborn_py": {"entry": ".cmds:stubborn", "timeout": 5},
    "noisy": {"exec": "scripts/noisy.sh"},
    "g1": {"exec": "scripts/sleep.sh", "group": "shared"},
    "g2": {"exec": "scripts/sleep.sh", "group": "shared"},
    "g3": {"exec": "scripts/sleep.sh", "group": "solo"},
}


class Clock:
    """Real time plus an offset the test can advance: ordering against timestamps the queue writes with the real
    clock stays correct, while a test can jump past a timeout or a retry delay without sleeping."""
    def __init__(self):
        self.offset = 0.0

    def __call__(self):
        return time.time() + self.offset

    def advance(self, seconds):
        self.offset += seconds


def leftovers(marker=SLEEP):
    """PIDs of live (non-zombie) processes whose command line contains `marker`."""
    found = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
            state = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0]
        except OSError:
            continue
        if marker in cmd and state != "Z" and int(pid) != os.getpid():
            found.append(int(pid))
    return found


@pytest.fixture
def demo(tmp_path, monkeypatch):
    root = tmp_path / "extra"
    root.mkdir()
    monkeypatch.setenv("UAPP_PLUGIN_PATH", str(root))
    monkeypatch.setenv("T_DEMO_LOG", str(tmp_path / "hooks.jsonl"))
    monkeypatch.setenv("T_DEMO_COUNTER", str(tmp_path / "counter"))
    make_plugin(root, manifest_over={"commands": COMMANDS, "tasks": []})
    notifications.reset_registry()
    pm.enable("t-demo", progress=lambda m: None)
    yield root
    forget()
    pth = sys.modules["uapp.plugins"].__path__
    if str(root) in pth:
        pth.remove(str(root))


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def worker(demo, clock):
    w = Worker(poll=0.05, kill_grace=2, clock=clock)
    yield w
    w.shutdown(grace=0)                              # never leave a child behind, whatever the test did
    for pid in leftovers():
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


@pytest.fixture
def realtime_worker(demo):
    w = Worker(poll=0.05, kill_grace=2)
    yield w
    w.shutdown(grace=0)


def enqueue(command, args=None, key=None):
    ok, jid = jobs.enqueue("t-demo", command, args or [], key)
    assert ok, jid
    return jid


def drive(w, until, timeout=20.0):
    """Tick the worker until `until()` is true (real elapsed time, for child processes to actually start/finish)."""
    end = time.time() + timeout
    while time.time() < end:
        w.tick()
        if until():
            return
        time.sleep(0.05)
    raise AssertionError(f"condition not met within {timeout}s; jobs: {[(j['id'], j['state'], j['message']) for j in jobs.list_jobs()]}")


def state(jid):
    return jobs.get(jid)["state"]


def wait_for_log(jid, text, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if text in jobs.log_tail(jid):
            return
        time.sleep(0.05)
    raise AssertionError(f"{text!r} never appeared in job #{jid}'s output: {jobs.log_tail(jid)!r}")


# ------------------------------------------------------------------ the happy path

def test_runs_a_job_to_success_and_records_everything(realtime_worker):
    w = realtime_worker
    jid = enqueue("echoer", ["one", "two words"], key="k")
    drive(w, lambda: state(jid) == "succeeded")
    j = jobs.get(jid)
    assert (j["exit_code"], j["message"], j["attempt"], j["pid"]) == (0, "Completed.", 1, None)
    assert j["started_at"] and j["finished_at"] and j["finished_at"] >= j["started_at"]
    out = jobs.log_tail(jid)
    assert f"=== job #{jid}: t-demo echoer one two words" in out and "attempt 1 of 1" in out
    assert f"job={jid} args=[one two words] n=2" in out                        # the worker sets UAPP_JOB_ID; 2 argv entries
    assert "arg:<two words>" in out and "=== succeeded: Completed. (exit code 0) ===" in out


def test_arguments_reach_the_command_as_plain_argv_never_through_a_shell(realtime_worker, tmp_path):
    w = realtime_worker
    marker = tmp_path / "pwned"
    jid = enqueue("echoer", [f"; touch {marker}", "$(echo injected)", "`id`", "a'b\"c"])
    drive(w, lambda: state(jid) == "succeeded")
    out = jobs.log_tail(jid)
    assert not marker.exists()
    assert f"arg:<; touch {marker}>" in out and "arg:<$(echo injected)>" in out and "arg:<`id`>" in out and 'arg:<a\'b"c>' in out


def test_a_failing_job_is_failed_with_its_exit_code_and_not_retried_by_default(realtime_worker):
    w = realtime_worker
    jid = enqueue("failer", ["3"])
    drive(w, lambda: state(jid) == "failed")
    j = jobs.get(jid)
    assert (j["exit_code"], j["message"], j["attempt"]) == (3, "Exited with code 3.", 1)
    assert "about to exit with 3" in jobs.log_tail(jid)


def test_a_command_that_does_not_exist_for_the_runner_fails_visibly_not_silently(realtime_worker, monkeypatch):
    w = realtime_worker
    monkeypatch.setattr(system, "venv_python", lambda: "/nonexistent/python")
    jid = enqueue("echoer")
    drive(w, lambda: state(jid) == "failed")
    assert "Could not start" in jobs.get(jid)["message"]


# ------------------------------------------------------------------ retries with backoff

def test_retries_back_off_exponentially_and_then_succeed(worker, clock):
    jid = enqueue("flaky", ["2"])                                  # fails runs 1 and 2, succeeds on run 3
    t0 = clock()
    drive(worker, lambda: state(jid) == "queued" and jobs.get(jid)["attempt"] == 1)
    j = jobs.get(jid)
    # delay 10 * 2^0, measured from when THIS attempt started (a real subprocess takes a variable time to run)
    assert 10 <= j["not_before"] - j["started_at"] <= 25 and j["not_before"] >= t0 + 10
    assert "Attempt 1 of 3; retrying in 10s" in j["message"] and j["exit_code"] == 1
    for _ in range(5):                                             # waiting: nothing starts before not_before
        worker.tick()
    assert jobs.get(jid)["attempt"] == 1 and not worker.running
    clock.advance(11)
    drive(worker, lambda: state(jid) == "queued" and jobs.get(jid)["attempt"] == 2)
    j2 = jobs.get(jid)
    assert 20 <= j2["not_before"] - j2["started_at"] <= 35                          # delay 10 * 2^1, from this attempt's start
    clock.advance(21)
    drive(worker, lambda: state(jid) == "succeeded")
    j = jobs.get(jid)
    assert (j["attempt"], j["exit_code"], j["message"]) == (3, 0, "Completed.")
    out = jobs.log_tail(jid)
    assert out.count("flaky run") == 3 and "flaky ok" in out and "attempt 1 of 3 ended" in out and "attempt 2 of 3" in out


def test_the_key_stays_held_while_a_job_waits_to_retry(worker, clock):
    jid = enqueue("flaky", ["9"], key="renew-x")
    drive(worker, lambda: state(jid) == "queued" and jobs.get(jid)["attempt"] == 1)
    ok, msg = jobs.enqueue("t-demo", "flaky", ["9"], "renew-x")
    assert not ok and "already queued or running" in msg


def test_a_job_that_keeps_failing_ends_failed_after_its_attempts(worker, clock):
    jid = enqueue("retrier", ["4"])
    for _ in range(3):
        drive(worker, lambda: jobs.get(jid)["attempt"] >= 1 and not worker.running and
              (state(jid) == "failed" or jobs.get(jid)["not_before"] > clock()))
        clock.advance(100)
    drive(worker, lambda: state(jid) == "failed")
    j = jobs.get(jid)
    assert (j["attempt"], j["exit_code"], j["message"]) == (3, 4, "Exited with code 4.")


# ------------------------------------------------------------------ timeouts and killing

def test_a_job_past_its_timeout_is_stopped_and_its_whole_process_tree_dies(worker, clock):
    jid = enqueue("timeouty", [SLEEP])
    drive(worker, lambda: worker.running and leftovers())          # bash AND its `sleep 31.37` child are alive
    pid = jobs.get(jid)["pid"]
    clock.advance(6)                                               # past the 5s timeout
    drive(worker, lambda: state(jid) == "queued")                  # one retry configured: back in the queue
    assert "Timed out after 5s" in jobs.get(jid)["message"] and "retrying" in jobs.get(jid)["message"]
    assert leftovers() == [] and not os.path.exists(f"/proc/{pid}")     # grandchild `sleep` was killed too (process group)
    clock.advance(11)
    drive(worker, lambda: worker.running and leftovers())
    clock.advance(6)
    drive(worker, lambda: state(jid) == "timeout")
    j = jobs.get(jid)
    assert j["attempt"] == 2 and "Timed out after 5s and was stopped." == j["message"] and j["finished_at"]
    assert leftovers() == []


def test_a_job_whose_main_process_ignores_sigterm_is_killed_after_the_grace_period(worker, clock):
    jid = enqueue("stubborn_py")
    drive(worker, lambda: worker.running)
    wait_for_log(jid, "ignoring SIGTERM")                          # the handler is installed
    pid = jobs.get(jid)["pid"]
    clock.advance(6)
    worker.tick()                                                  # timeout: SIGTERM sent, and ignored
    time.sleep(0.5)
    worker.tick()
    assert state(jid) == "running" and os.path.exists(f"/proc/{pid}")
    clock.advance(3)                                               # past kill_grace (2s): escalate to SIGKILL
    drive(worker, lambda: state(jid) == "timeout")
    assert jobs.get(jid)["exit_code"] == -9 and not os.path.exists(f"/proc/{pid}")


def test_processes_left_behind_when_the_main_process_ends_are_killed(worker, clock):
    """`uapp run` (python) dies on SIGTERM, but its bash child ignores SIGTERM and would outlive the job."""
    jid = enqueue("stubborn")
    drive(worker, lambda: worker.running)
    wait_for_log(jid, "ignoring SIGTERM")
    assert leftovers()                                             # the straggler is alive and running
    clock.advance(6)
    drive(worker, lambda: state(jid) == "timeout")
    assert leftovers() == []                                       # the job's processes ended with the job


def test_cancelling_a_running_job_stops_it_and_never_retries_it(worker):
    jid = enqueue("sleepy_retry", [SLEEP])                         # has retries configured
    drive(worker, lambda: worker.running and leftovers())
    ok, msg = jobs.cancel(jid)
    assert ok and "worker will stop it" in msg
    drive(worker, lambda: state(jid) == "cancelled")
    j = jobs.get(jid)
    assert (j["message"], j["attempt"]) == ("Cancelled.", 1) and not worker.running
    assert leftovers() == [] and jobs.is_busy("t-demo") is False
    assert "=== cancelled: Cancelled." in jobs.log_tail(jid)


def test_a_runaway_job_is_stopped_before_it_fills_the_disk(demo):
    w = Worker(poll=0.05, kill_grace=2, max_log=60_000)
    try:
        jid = enqueue("noisy")
        drive(w, lambda: state(jid) == "failed")
        j = jobs.get(jid)
        assert j["message"] == "Stopped: output exceeded 58 KB."
        size = os.path.getsize(jobs.log_path(jid))
        assert size <= 60_000 + 400                                 # the cap is exact (plus the worker's own footer), not "roughly"
        assert "[output limit reached; the rest is discarded]" in jobs.log_tail(jid)
    finally:
        w.shutdown(grace=0)


# ------------------------------------------------------------------ groups and limits

def test_jobs_in_the_same_group_never_run_together_but_other_groups_do(worker):
    a, b, c = enqueue("g1", [SLEEP]), enqueue("g2", [SLEEP]), enqueue("g3", [SLEEP])
    drive(worker, lambda: len(worker.running) == 2)                # g1 and g3 together; g2 must wait for g1
    assert state(a) == "running" and state(c) == "running" and state(b) == "queued"
    for _ in range(10):
        worker.tick()
        time.sleep(0.02)
    assert state(b) == "queued"
    jobs.cancel(a)
    drive(worker, lambda: state(a) == "cancelled")
    drive(worker, lambda: state(b) == "running")                   # now the group is free
    assert state(c) == "running"


def test_at_most_max_running_jobs_run_at_once(demo, clock):
    w = Worker(max_running=2, poll=0.05, kill_grace=2, clock=clock)
    try:
        ids = [enqueue("sleepy", [SLEEP]) for _ in range(3)]
        drive(w, lambda: len(w.running) == 2)
        for _ in range(10):
            w.tick()
            time.sleep(0.02)
        assert len(w.running) == 2 and [state(i) for i in ids].count("queued") == 1
    finally:
        w.shutdown(grace=0)


def test_jobs_start_in_the_order_they_were_queued(demo, clock):
    w = Worker(max_running=1, poll=0.05, clock=clock)
    try:
        first, second = enqueue("echoer", ["1"]), enqueue("echoer", ["2"])
        drive(w, lambda: state(first) == "succeeded")
        assert state(second) in ("queued", "running", "succeeded")
        drive(w, lambda: state(second) == "succeeded")
        assert jobs.get(first)["started_at"] <= jobs.get(second)["started_at"]
    finally:
        w.shutdown(grace=0)


# ------------------------------------------------------------------ plugin state at start time

def test_a_job_for_a_plugin_that_was_disabled_meanwhile_is_cancelled_not_run(realtime_worker):
    jid = enqueue("echoer")
    pm.disable("t-demo", progress=lambda m: None)
    drive(realtime_worker, lambda: state(jid) == "cancelled")
    assert "plugin is not enabled" in jobs.get(jid)["message"] and not os.path.exists(jobs.log_path(jid))


def test_an_unreadable_plugin_record_pauses_the_worker_instead_of_cancelling_jobs(realtime_worker):
    w = realtime_worker
    jid = enqueue("echoer")
    open(os.environ["UAPP_ETC"] + "/plugins.yaml", "w").write("enabled: [unclosed")
    for _ in range(5):
        w.tick()
    assert state(jid) == "queued" and not w.running                 # not "disabled": we simply cannot tell
    w._last_heartbeat = 0
    w.tick()
    assert "Cannot read" in jobs.worker_status()["note"]            # and the UI banner can say so
    pm.save_state({"enabled": {"t-demo": {"version": "1.0.0"}}})    # fixed
    drive(w, lambda: state(jid) == "succeeded")


def test_a_command_removed_from_the_manifest_fails_the_queued_job(realtime_worker):
    jid = enqueue("echoer")
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET command='gone' WHERE id=?", (jid,))
    conn.close()
    drive(realtime_worker, lambda: state(jid) == "failed")
    assert "no longer has a command 'gone'" in jobs.get(jid)["message"]


# ------------------------------------------------------------------ start up / shutdown

def test_start_up_marks_jobs_left_running_by_a_dead_worker_and_frees_their_keys(realtime_worker):
    jid = enqueue("echoer", key="renew-x")
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET state='running', started_at=? WHERE id=?", (time.time(), jid))
    conn.close()
    assert not jobs.enqueue("t-demo", "echoer", [], "renew-x")[0]
    assert realtime_worker.start_up() == 1
    j = jobs.get(jid)
    assert j["state"] == "failed" and "Interrupted: the worker stopped" in j["message"]
    assert jobs.enqueue("t-demo", "echoer", [], "renew-x")[0]       # the same work can be queued again


def test_shutdown_lets_a_job_finish_within_the_grace_period(realtime_worker):
    w = realtime_worker
    jid = enqueue("echoer")
    drive(w, lambda: w.running)
    w.shutdown(grace=15)
    assert state(jid) == "succeeded" and not w.running


def test_shutdown_stops_a_job_that_outlasts_the_grace_period_and_does_not_retry_it(worker):
    jid = enqueue("sleepy_retry", [SLEEP])                          # retries configured, but an interrupted job is not retried
    drive(worker, lambda: worker.running and leftovers())
    worker.shutdown(grace=0.3)
    j = jobs.get(jid)
    assert j["state"] == "failed" and "Interrupted: the worker was stopped" in j["message"]
    assert leftovers() == [] and not worker.running
    assert worker.stopping and not jobs.is_busy("t-demo")


def test_a_stopping_worker_starts_nothing_new(realtime_worker):
    w = realtime_worker
    jid = enqueue("echoer")
    w.stopping = True
    for _ in range(5):
        w.tick()
    assert state(jid) == "queued"


def test_a_job_cancelled_between_selection_and_launch_is_not_started(realtime_worker):
    jid = enqueue("echoer")
    row = jobs.get(jid)
    jobs.cancel(jid)
    assert realtime_worker._launch(row) is None and not realtime_worker.running
    assert state(jid) == "cancelled" and not os.path.exists(jobs.log_path(jid))


def test_heartbeat_is_written_and_the_worker_never_runs_as_root(realtime_worker, monkeypatch, capsys):
    realtime_worker.start_up()
    assert jobs.worker_status()["alive"]
    from uapp.core import worker as worker_mod
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert worker_mod.main() == 1
    assert "must not run as root" in capsys.readouterr().err


def test_a_database_hiccup_does_not_kill_the_loop(realtime_worker, monkeypatch):
    w = realtime_worker
    calls = []
    real = w.tick

    def flaky_tick():
        calls.append(1)
        if len(calls) == 1:
            raise jobs.JobError("database is locked")
        w.stopping = True
        return real()
    monkeypatch.setattr(w, "tick", flaky_tick)
    monkeypatch.setattr(w, "poll", 0.01)
    monkeypatch.setattr(signal, "signal", lambda *a: None)
    assert w.run_forever() == 0 and len(calls) == 2                 # error logged, loop carried on, then stopped cleanly


# ------------------------------------------------------------------ the real service, end to end

def test_the_worker_service_process_runs_jobs_and_stops_cleanly_on_sigterm(demo, tmp_path):
    """`python -m uapp jobs worker` exactly as uapp-worker.service starts it, in a separate process."""
    env = dict(os.environ, PYTHONPATH=ROOT)
    p = subprocess.Popen([sys.executable, "-m", "uapp", "jobs", "worker"], env=env, cwd="/",
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        jid = enqueue("echoer", ["from", "service"], key="svc")
        end = time.time() + 30
        while time.time() < end and state(jid) != "succeeded":
            time.sleep(0.2)
        assert state(jid) == "succeeded", p.stdout.read() if p.poll() is not None else jobs.get(jid)
        assert "args=[from service]" in jobs.log_tail(jid)
        w = jobs.worker_status()
        assert w["alive"] and w["pid"] == p.pid
        p.send_signal(signal.SIGTERM)
        assert p.wait(timeout=30) == 0                               # drained and exited 0, not killed
    finally:
        if p.poll() is None:
            p.kill()
