"""
The job queue (uapp.core.jobs): what can be queued, the one-active-job-per-key rule (including under a real
concurrent race), cancel and retry, logs, pruning, health, and the guarantee that root never opens the database.
"""
import json
import os
import sqlite3
import sys
import threading
import time

import pytest

from uapp.core import jobs, notifications, plugin_manager as pm, system
from plugin_factory import forget, make_plugin

COMMANDS = {
    "quick": {"exec": "scripts/echo.sh"},
    "careful": {"exec": "scripts/echo.sh", "timeout": 90, "retries": 2, "retry_delay": 5, "group": "shared-dir"},
    "other": {"exec": "scripts/echo.sh"},
}


@pytest.fixture
def demo(tmp_path, monkeypatch):
    """An ENABLED site-local plugin 't-demo' with a few job-flavoured commands."""
    root = tmp_path / "extra"
    root.mkdir()
    monkeypatch.setenv("UAPP_PLUGIN_PATH", str(root))
    monkeypatch.setenv("T_DEMO_LOG", str(tmp_path / "hooks.jsonl"))
    make_plugin(root, manifest_over={"commands": COMMANDS, "tasks": []})
    notifications.reset_registry()
    pm.enable("t-demo", progress=lambda m: None)
    yield root
    forget()
    pth = sys.modules["uapp.plugins"].__path__
    if str(root) in pth:
        pth.remove(str(root))


def q(**kw):
    return jobs.enqueue("t-demo", "quick", **kw)


# ------------------------------------------------------------------ enqueue

def test_enqueue_records_the_job_with_the_commands_manifest_options(demo):
    ok, jid = jobs.enqueue("t-demo", "careful", ["a", "b c"], "thing-1", source="web", requested_by="admin")
    assert ok and isinstance(jid, int)
    j = jobs.get(jid)
    assert (j["plugin"], j["command"], j["args"], j["key"], j["state"]) == ("t-demo", "careful", ["a", "b c"], "thing-1", "queued")
    assert (j["source"], j["requested_by"]) == ("web", "admin")
    assert (j["timeout_s"], j["max_attempts"], j["retry_delay_s"], j["grp"]) == (90, 3, 5, "shared-dir")   # 1 + retries
    assert j["attempt"] == 0 and j["not_before"] <= time.time() and j["started_at"] is None


def test_defaults_apply_when_the_manifest_says_nothing(demo):
    ok, jid = q()
    j = jobs.get(jid)
    assert (j["timeout_s"], j["max_attempts"], j["retry_delay_s"], j["grp"]) == (pm.DEFAULT_TIMEOUT, 1, pm.DEFAULT_RETRY_DELAY, None)


@pytest.mark.parametrize("plugin,command,expect", [
    ("nope", "quick", "Unknown plugin 'nope'"),
    ("t-demo", "rm -rf", "has no command 'rm -rf'. Available: careful, other, quick"),
    ("t-demo", "../../bin/sh", "has no command"),
])
def test_only_manifest_commands_of_known_plugins_can_be_queued(demo, plugin, command, expect):
    ok, msg = jobs.enqueue(plugin, command)
    assert ok is False and expect in msg
    assert jobs.list_jobs() == []


def test_a_plugin_that_is_not_enabled_cannot_be_queued(demo):
    pm.disable("t-demo", progress=lambda m: None)
    ok, msg = q()
    assert not ok and "is not enabled" in msg


def test_unreadable_plugin_state_is_reported_not_guessed(demo):
    open(os.environ["UAPP_ETC"] + "/plugins.yaml", "w").write("enabled: [unclosed")
    ok, msg = q()
    assert not ok and "Cannot read" in msg


@pytest.mark.parametrize("args,expect", [
    (["x"] * 21, "Too many arguments"),
    (["a\x00b"], "NUL"),
    (["y" * 301], "too long"),
    ([5], "must be strings"),
])
def test_arguments_are_validated(demo, args, expect):
    ok, msg = q(args=args)
    assert not ok and expect in msg


def test_arguments_are_stored_as_a_list_never_a_command_line(demo):
    ok, jid = q(args=["; rm -rf /", "$(id)", "a b"])
    assert jobs.get(jid)["args"] == ["; rm -rf /", "$(id)", "a b"]          # data only; the worker passes them as argv


def test_key_is_cleaned_and_empty_means_none(demo):
    ok, jid = q(key="ab\x00c\nd")
    assert jobs.get(jid)["key"] == "abcd"
    assert jobs.get(q(key="")[1])["key"] is None
    assert jobs.get(q(key="k" * 500, )[1])["key"] == "k" * jobs.MAX_KEY_LEN


# ------------------------------------------------------------------ one active job per (plugin, key)

def test_a_second_job_with_the_same_key_is_refused_while_the_first_is_active(demo):
    ok, first = q(key="renew-x")
    ok2, msg = q(key="renew-x")
    assert ok and not ok2
    assert f"job #{first}" in msg and "already queued or running" in msg
    assert len(jobs.list_jobs()) == 1


def test_keys_are_per_plugin_and_keyless_jobs_never_collide(demo):
    assert q(key="k")[0] and q()[0] and q()[0]
    assert len(jobs.list_jobs()) == 3


def test_a_key_is_free_again_once_the_job_is_cancelled_or_finished(demo):
    ok, jid = q(key="k")
    assert jobs.cancel(jid)[0]
    assert q(key="k")[0]                                                   # free after cancel
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET state='succeeded', finished_at=? WHERE key='k' AND state='queued'", (time.time(),))
    conn.close()
    assert q(key="k")[0]                                                   # and free after a finished run


def test_the_one_per_key_rule_holds_under_a_real_race(demo):
    """A timer and the web UI can fire at the same instant: it is a database constraint, not a check-then-insert."""
    results, start = [], threading.Barrier(12)

    def go():
        start.wait()
        results.append(q(key="renew-ALL"))
    threads = [threading.Thread(target=go) for _ in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(1 for ok, _ in results if ok) == 1
    assert sum(1 for ok, _ in results if not ok) == 11
    assert len(jobs.list_jobs()) == 1


def test_is_busy_and_active_see_queued_and_running_not_finished(demo):
    assert not jobs.is_busy("t-demo") and jobs.active("t-demo") == []
    ok, a = q(key="one")
    ok, b = q()                                                            # keyless: labelled by its command
    assert jobs.is_busy("t-demo") and jobs.is_busy("t-demo", "one") and not jobs.is_busy("t-demo", "two")
    assert jobs.active("t-demo") == ["one", "quick"]
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET state='running' WHERE id=?", (a,))
    conn.close()
    assert jobs.is_busy("t-demo", "one")                                   # running counts
    jobs.cancel(b)
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET state='failed', finished_at=1 WHERE id=?", (a,))
    conn.close()
    assert not jobs.is_busy("t-demo") and jobs.active("t-demo") == []


# ------------------------------------------------------------------ listing

def test_list_puts_active_jobs_first_oldest_first_then_history_newest_first(demo):
    ids = [q(key=f"k{i}")[1] for i in range(5)]
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET state='succeeded', finished_at=? WHERE id IN (?, ?)", (time.time(), ids[0], ids[1]))
    conn.execute("UPDATE jobs SET state='running' WHERE id=?", (ids[3],))
    conn.close()
    order = [j["id"] for j in jobs.list_jobs()]
    assert order == [ids[3], ids[2], ids[4], ids[1], ids[0]]               # running, queued (oldest first), done (newest first)
    assert [j["id"] for j in jobs.list_jobs(state="active")] == [ids[3], ids[2], ids[4]]
    assert [j["id"] for j in jobs.list_jobs(state="succeeded")] == [ids[1], ids[0]]
    assert jobs.list_jobs(plugin="other-plugin") == []
    assert len(jobs.list_jobs(limit=2)) == 2


def test_summary_signature_changes_when_anything_changes(demo):
    s0 = jobs.summary()
    ok, jid = q()
    s1 = jobs.summary()
    assert s1["queued"] == 1 and s1["signature"] != s0["signature"]
    jobs.cancel(jid)
    assert jobs.summary()["signature"] != s1["signature"]


# ------------------------------------------------------------------ cancel / retry

def test_cancel_a_queued_job_is_immediate(demo):
    ok, jid = q()
    ok, msg = jobs.cancel(jid)
    j = jobs.get(jid)
    assert ok and "cancelled" in msg and j["state"] == "cancelled" and j["finished_at"]


def test_cancel_a_running_job_only_flags_it_for_the_worker(demo):
    ok, jid = q()
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET state='running' WHERE id=?", (jid,))
    conn.close()
    ok, msg = jobs.cancel(jid)
    j = jobs.get(jid)
    assert ok and "worker will stop it" in msg and j["state"] == "running" and j["cancel_requested"] is True


def test_cancel_unknown_or_finished_is_a_clear_message(demo):
    assert jobs.cancel(999) == (False, "No job #999.")
    ok, jid = q()
    jobs.cancel(jid)
    assert "already finished" in jobs.cancel(jid)[1]


def test_retry_queues_a_fresh_copy_and_links_it(demo):
    ok, jid = jobs.enqueue("t-demo", "careful", ["x"], "k", source="timer")
    jobs.cancel(jid)
    ok, new = jobs.retry(jid, requested_by="admin")
    n = jobs.get(new)
    assert ok and new != jid
    assert (n["command"], n["args"], n["key"], n["source"], n["requested_by"], n["retry_of"], n["state"]) == \
        ("careful", ["x"], "k", "retry", "admin", jid, "queued")
    assert n["attempt"] == 0                                               # a clean slate, not the old attempt count


def test_retry_is_refused_while_active_unknown_or_if_the_command_is_gone(demo):
    ok, jid = q(key="k")
    ok, msg = jobs.retry(jid)
    assert not ok and "still queued" in msg
    assert jobs.retry(404) == (False, "No job #404.")
    jobs.cancel(jid)
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET command='vanished' WHERE id=?", (jid,))
    conn.close()
    ok, msg = jobs.retry(jid)
    assert not ok and "has no command 'vanished'" in msg                   # re-validated against the manifest


# ------------------------------------------------------------------ logs

def test_read_log_pages_with_offsets_and_tail_marks_truncation(demo, tmp_path):
    os.makedirs(jobs.logs_dir(), exist_ok=True)
    with open(jobs.log_path(7), "w") as f:
        f.write("line1\nline2\nline3\n")
    assert jobs.read_log(7) == ("line1\nline2\nline3\n", 18)
    assert jobs.read_log(7, 6) == ("line2\nline3\n", 18)
    assert jobs.read_log(7, 999) == ("", 18)                               # offset past the end is clamped
    assert jobs.read_log(8) == ("", 0)                                     # no such log
    assert jobs.read_log(7, limit=5)[0] == "line1"
    big = "x" * 300_000
    with open(jobs.log_path(9), "w") as f:
        f.write(big)
    tail = jobs.log_tail(9, max_bytes=1000)
    assert tail.startswith("[... earlier output not shown ...]") and len(tail) < 1100
    assert jobs.log_tail(7) == "line1\nline2\nline3\n" and jobs.log_tail(12345) == ""


def test_log_paths_are_derived_from_the_integer_id_only(demo):
    assert jobs.log_path("7; ../../etc/passwd".split(";")[0]).endswith("/7.log")
    with pytest.raises(ValueError):
        jobs.log_path("../../etc/passwd")


# ------------------------------------------------------------------ pruning

def test_prune_removes_old_finished_jobs_and_their_logs_but_never_active_ones(demo):
    old, new, active = q(key="a")[1], q(key="b")[1], q(key="c")[1]
    os.makedirs(jobs.logs_dir(), exist_ok=True)
    for i in (old, new, active):
        open(jobs.log_path(i), "w").write("out")
    conn = jobs.connect()
    conn.execute("UPDATE jobs SET state='succeeded', finished_at=? WHERE id=?", (time.time() - 40 * 86400, old))
    conn.execute("UPDATE jobs SET state='failed', finished_at=? WHERE id=?", (time.time() - 5 * 86400, new))
    conn.execute("UPDATE jobs SET created_at=? WHERE id=?", (time.time() - 90 * 86400, active))   # old but still queued
    conn.close()
    assert jobs.prune(keep_days=30) == 1
    assert jobs.get(old) is None and not os.path.exists(jobs.log_path(old))
    assert jobs.get(new) and jobs.get(active) and os.path.exists(jobs.log_path(new))


# ------------------------------------------------------------------ worker health

def test_heartbeat_alive_stale_and_missing(demo):
    assert jobs.worker_status() == {"alive": False, "age": None, "pid": None, "note": ""}
    jobs.write_heartbeat(note="paused: x")
    w = jobs.worker_status()
    assert w["alive"] and w["pid"] == os.getpid() and w["note"] == "paused: x" and w["age"] < 2
    conn = jobs.connect()
    conn.execute("UPDATE meta SET v=? WHERE k='worker'", (json.dumps({"ts": time.time() - 120, "pid": 1}),))
    conn.close()
    assert jobs.worker_status()["alive"] is False
    conn = jobs.connect()
    conn.execute("UPDATE meta SET v='not json' WHERE k='worker'")
    conn.close()
    assert jobs.worker_status()["alive"] is False                          # damage is "not alive", not a crash


def test_queue_health_never_raises_even_when_the_database_is_unusable(demo, tmp_path, monkeypatch):
    monkeypatch.setenv("UAPP_JOBS_DB", str(tmp_path))                       # a directory, not a database
    h = jobs.queue_health()
    assert h["ok"] is False and h["error"] and h["worker_alive"] is False


# ------------------------------------------------------------------ root never opens the database

def test_connect_refuses_to_run_as_root(demo, monkeypatch):
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(jobs.JobError, match="never opened as root"):
        jobs.connect()
    with pytest.raises(jobs.JobError):
        jobs.enqueue("t-demo", "quick", require_enabled=False)


def test_drop_privileges_switches_to_the_service_account_for_good(demo, monkeypatch):
    calls = []
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    uid = {"now": 0}
    monkeypatch.setattr(os, "geteuid", lambda: uid["now"])
    monkeypatch.setattr(jobs.pwd, "getpwnam", lambda n: type("P", (), {"pw_name": n, "pw_uid": 990, "pw_gid": 991, "pw_dir": "/nonexistent"})())
    monkeypatch.setattr(os, "initgroups", lambda *a: calls.append(("initgroups", *a)))
    monkeypatch.setattr(os, "setgid", lambda g: calls.append(("setgid", g)))
    monkeypatch.setattr(os, "setuid", lambda u: (calls.append(("setuid", u)), uid.update(now=u)))
    assert jobs.drop_privileges() is True
    assert calls == [("initgroups", "uapp", 991), ("setgid", 991), ("setuid", 990)]    # groups and gid BEFORE uid
    assert os.environ["USER"] == "uapp"
    assert jobs.drop_privileges() is False                                  # now unprivileged: a no-op


def test_drop_privileges_fails_closed(demo, monkeypatch):
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(jobs.pwd, "getpwnam", lambda n: (_ for _ in ()).throw(KeyError(n)))
    with pytest.raises(jobs.JobError, match="does not exist"):
        jobs.drop_privileges()
    monkeypatch.setattr(jobs.pwd, "getpwnam", lambda n: type("P", (), {"pw_name": n, "pw_uid": 990, "pw_gid": 991, "pw_dir": "/"})())
    monkeypatch.setattr(os, "initgroups", lambda *a: None)
    monkeypatch.setattr(os, "setgid", lambda g: None)
    monkeypatch.setattr(os, "setuid", lambda u: None)                       # silently did not drop: still root
    with pytest.raises(jobs.JobError, match="Could not drop root"):
        jobs.drop_privileges()


def test_drop_privileges_is_a_no_op_for_ordinary_users_and_the_test_fake(demo):
    assert jobs.drop_privileges() is False


# ------------------------------------------------------------------ files

def test_database_is_private_and_links_are_refused(demo, tmp_path, monkeypatch):
    q()
    assert oct(os.stat(jobs.paths.jobs_db()).st_mode & 0o777) == "0o600"
    real = tmp_path / "elsewhere"
    real.mkdir()
    link = tmp_path / "linked-var"
    os.symlink(real, link)
    monkeypatch.setenv("UAPP_JOBS_DB", str(link / "jobs.db"))
    with pytest.raises(jobs.JobError, match="symbolic link"):
        jobs.connect()


def test_schema_is_idempotent_and_has_the_unique_index(demo):
    jobs.connect().close()
    conn = jobs.connect()
    idx = {r["name"] for r in conn.execute("PRAGMA index_list(jobs)")}
    conn.close()
    assert "jobs_one_active_per_key" in idx
    with pytest.raises(sqlite3.IntegrityError):
        conn = jobs.connect()
        for _ in range(2):
            conn.execute("INSERT INTO jobs (plugin, command, key, state, timeout_s, created_at, not_before) "
                         "VALUES ('p','c','dup','queued',1,0,0)")


def test_context_enqueue_is_bound_to_the_plugin(demo):
    ctx = pm.context("t-demo")
    ok, jid = ctx.enqueue("quick", ["a"], key="ctx-key")
    j = jobs.get(jid)
    assert ok and (j["plugin"], j["source"], j["key"]) == ("t-demo", "plugin", "ctx-key")
    assert system.simulated()
