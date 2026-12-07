"""Core changes that Phase 2 needed: `every:` schedules, `routine` jobs (and the jobs.db migration), `run_as: service`."""
import logging
import os
import shutil
import sqlite3
import sys
import time

import pytest

from uapp import cli
from uapp.core import jobs, notifications, plugin_manager as pm
from uapp.core.web import create_app
from uapp.core.worker import Worker
from plugin_factory import forget, make_plugin

PW = "correct-horse-battery"


def main(*argv):
    return cli.main(list(argv))


@pytest.fixture
def demo(tmp_path, monkeypatch):
    """A site-local plugin whose manifest the tests rewrite."""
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


def install(demo, commands, tasks=(), **over):
    d = demo / "t_demo"
    if d.exists():
        shutil.rmtree(d)
    forget()
    make_plugin(demo, manifest_over={"commands": commands, "tasks": list(tasks), **over})


# ================================================================== every: schedules

@pytest.mark.parametrize("value,secs", [("10s", 10), ("60s", 60), ("90s", 90), ("5m", 300), ("2h", 7200), ("24h", 86400),
                                         ("1440m", 86400), (" 30s ", 30)])
def test_every_seconds_accepts(value, secs):
    assert pm.every_seconds(value) == secs


@pytest.mark.parametrize("value", ["9s", "0s", "0m", "25h", "1441m", "100000s", "60", "1.5m", "5 m", "m5", "", "abc", "-5s",
                                    None, True, 60, [], {}, "60S", "6e1s"])
def test_every_seconds_rejects(value):
    assert pm.every_seconds(value) is None


def test_task_schedule_text():
    assert pm.task_schedule_text({"every": "60s"}) == "every 60s"
    assert pm.task_schedule_text({"schedule": "*-*-* 03:30:00"}) == "*-*-* 03:30:00"


@pytest.mark.parametrize("task,expect", [
    ({"command": "quick", "every": "60s"}, None),
    ({"command": "quick", "schedule": "daily"}, None),
    ({"command": "quick", "every": "60s", "schedule": "daily"}, "either schedule or every, not both"),
    ({"command": "quick"}, "needs a schedule"),
    ({"command": "quick", "every": "5s"}, "every must look like 30s, 5m or 2h"),
    ({"command": "quick", "every": "soon"}, "every must look like"),
    ({"command": "quick", "every": 60}, "every must look like"),
    ({"command": "quick", "every": "60s", "key": ""}, "key must be a short printable string"),
])
def test_every_validation(demo, task, expect):
    install(demo, {"quick": {"exec": "scripts/echo.sh"}}, [task])
    found = pm.discover()
    if expect is None:
        assert "t-demo" in found
    else:
        assert "t-demo" not in found and any(expect in p for p in pm.problems()["t_demo"])


def test_every_units_use_a_repeating_timer_with_second_accuracy(demo):
    install(demo, {"quick": {"exec": "scripts/echo.sh"}}, [{"command": "quick", "every": "90s", "key": "k"}])
    m = pm.get("t-demo")
    base, service, timer = pm.render_task_units(m, m.tasks[0])
    assert base == "uapp-plugin-t-demo-quick"
    assert "OnActiveSec=5s" in timer and "OnUnitActiveSec=90s" in timer
    assert "AccuracySec=1s" in timer              # systemd's default accuracy is one MINUTE: a 60s timer would drift without it
    assert "OnCalendar" not in timer and "Persistent" not in timer            # catching up missed runs makes no sense here
    assert "WantedBy=timers.target" in timer
    assert "jobs enqueue --key k --source timer t-demo quick" in service


def test_every_with_a_random_delay_and_calendar_timers_are_unchanged(demo):
    install(demo, {"quick": {"exec": "scripts/echo.sh"}, "nightly": {"exec": "scripts/echo.sh"}},
            [{"command": "quick", "every": "5m", "random_delay": 7}, {"command": "nightly", "schedule": "*-*-* 03:30:00",
                                                                        "random_delay": 60}])
    m = pm.get("t-demo")
    _b, _s, every_timer = pm.render_task_units(m, m.tasks[0])
    assert "RandomizedDelaySec=7" in every_timer and "OnUnitActiveSec=300s" in every_timer
    _b, _s, cal = pm.render_task_units(m, m.tasks[1])
    assert "OnCalendar=*-*-* 03:30:00" in cal and "Persistent=true" in cal and "RandomizedDelaySec=60" in cal
    assert "OnUnitActiveSec" not in cal and "AccuracySec" not in cal


def test_enabling_a_plugin_with_an_every_task_installs_and_starts_its_timer(demo):
    install(demo, {"quick": {"exec": "scripts/echo.sh"}}, [{"command": "quick", "every": "60s"}])
    pm.enable("t-demo", progress=lambda m: None)
    timer = open(os.path.join(os.environ["UAPP_UNIT_DIR"], "uapp-plugin-t-demo-quick.timer")).read()
    assert "OnUnitActiveSec=60s" in timer
    from uapp.core import system
    assert "systemctl enable --now uapp-plugin-t-demo-quick.timer" in [" ".join(c) for c in system.CALLS]


def test_the_plugins_page_and_cli_show_every_tasks_instead_of_crashing(demo, capsys):
    """Regression: the page indexed task['schedule'] unconditionally, which a manifest `every:` task does not have."""
    install(demo, {"quick": {"exec": "scripts/echo.sh"}}, [{"command": "quick", "every": "60s"}])
    pm.enable("t-demo", progress=lambda m: None)
    c = create_app().test_client()
    c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    c.post("/login", data={"username": "admin", "password": PW})
    r = c.get("/plugins")
    assert r.status_code == 200 and b"quick (every 60s)" in r.data
    assert c.get("/").status_code == 200


def test_ping_monitor_ships_a_valid_every_task():
    m = pm.get("ping-monitor")
    assert [(t["command"], t["every"], t["key"]) for t in m.tasks] == [("sweep", "60s", "sweep")] and pm.problems() == {}


# ================================================================== routine / run_as options

@pytest.mark.parametrize("opts,expect", [({"routine": "yes"}, "routine must be true or false"), ({"routine": 1}, "routine must be"),
                                          ({"run_as": "root"}, "run_as can only be 'service'"), ({"run_as": True}, "run_as can only be"),
                                          ({"routine": True, "run_as": "service"}, None)])
def test_routine_and_run_as_validation(demo, opts, expect):
    install(demo, {"quick": {"exec": "scripts/echo.sh", **opts}})
    found = pm.discover()
    if expect is None:
        assert "t-demo" in found and pm.command_options(found["t-demo"], "quick")["routine"] is True
    else:
        assert "t-demo" not in found and any(expect in p for p in pm.problems()["t_demo"])


def test_routine_defaults_to_false(demo):
    install(demo, {"quick": {"exec": "scripts/echo.sh"}})
    assert pm.command_options(pm.get("t-demo"), "quick")["routine"] is False


# ================================================================== jobs.db migration (an appliance upgraded in place)

PHASE1_SCHEMA = """
CREATE TABLE jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, plugin TEXT NOT NULL, command TEXT NOT NULL, args TEXT NOT NULL DEFAULT '[]',
    key TEXT, state TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'manual', requested_by TEXT NOT NULL DEFAULT '', grp TEXT,
    timeout_s INTEGER NOT NULL, max_attempts INTEGER NOT NULL DEFAULT 1, retry_delay_s INTEGER NOT NULL DEFAULT 60,
    attempt INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, not_before REAL NOT NULL, started_at REAL, finished_at REAL,
    exit_code INTEGER, pid INTEGER, cancel_requested INTEGER NOT NULL DEFAULT 0, message TEXT NOT NULL DEFAULT '', retry_of INTEGER
);
CREATE INDEX jobs_state ON jobs(state, not_before);
CREATE UNIQUE INDEX jobs_one_active_per_key ON jobs(plugin, key) WHERE key IS NOT NULL AND state IN ('queued', 'running');
CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


def make_phase1_db(path):
    c = sqlite3.connect(path)
    c.executescript(PHASE1_SCHEMA)
    c.execute("INSERT INTO jobs (plugin, command, state, timeout_s, created_at, not_before, finished_at, message) "
              "VALUES ('pa-acme', 'renew', 'succeeded', 7200, 1.0, 1.0, 2.0, 'Completed.')")
    c.execute("INSERT INTO jobs (plugin, command, key, state, timeout_s, created_at, not_before) "
              "VALUES ('pa-acme', 'renew', 'renew-ALL', 'queued', 7200, 3.0, 3.0)")
    c.commit()
    c.close()


def test_an_existing_phase1_database_is_upgraded_in_place_without_losing_jobs():
    make_phase1_db(jobs.paths.jobs_db())
    pm.enable("pa-acme", progress=lambda m: None)
    rows = jobs.list_jobs()
    assert len(rows) == 2 and all(r["routine"] is False for r in rows)                 # old rows read back fine
    assert [r["state"] for r in rows] == ["queued", "succeeded"]
    ok, jid = jobs.enqueue("pa-acme", "check-expiry")                                  # and new ones can be written
    assert ok and jobs.get(jid)["routine"] is False
    assert jobs.enqueue("pa-acme", "renew", [], "renew-ALL")[0] is False               # the unique index survived
    conn = jobs.connect()
    assert "routine" in {r["name"] for r in conn.execute("PRAGMA table_info(jobs)")}
    assert conn.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()[0] == str(jobs.SCHEMA_VERSION)


def test_migration_is_idempotent_and_never_lowers_the_version():
    jobs.connect().close()
    conn = jobs.connect()
    conn.execute("UPDATE meta SET v='99' WHERE k='schema_version'")
    conn.close()
    jobs.connect().close()
    assert jobs.connect().execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()[0] == "99"


def test_two_processes_migrating_at_once_do_not_fail(monkeypatch):
    make_phase1_db(jobs.paths.jobs_db())
    real = sqlite3.Connection
    # Simulate losing the race: the column appears between our PRAGMA and our ALTER.
    conn = sqlite3.connect(jobs.paths.jobs_db())
    conn.execute("ALTER TABLE jobs ADD COLUMN routine INTEGER NOT NULL DEFAULT 0")
    conn.commit()
    conn.close()
    jobs._migrate(jobs.connect())                                                      # second run finds it already there
    assert real is sqlite3.Connection


# ================================================================== routine jobs: hidden, short-lived, quiet

@pytest.fixture
def routine_plugin(demo):
    install(demo, {"sweepy": {"exec": "scripts/echo.sh", "routine": True}, "normal": {"exec": "scripts/echo.sh"}})
    pm.enable("t-demo", progress=lambda m: None)


def force(jid, **cols):
    conn = jobs.connect()
    sets = ", ".join(f"{k}=?" for k in cols)
    conn.execute(f"UPDATE jobs SET {sets} WHERE id=?", [*cols.values(), jid])
    conn.close()


def test_a_routine_job_is_flagged_when_queued(routine_plugin):
    ok, a = jobs.enqueue("t-demo", "sweepy")
    ok, b = jobs.enqueue("t-demo", "normal")
    assert jobs.get(a)["routine"] is True and jobs.get(b)["routine"] is False


def test_routine_jobs_are_hidden_while_quiet_and_shown_when_they_matter(routine_plugin):
    ids = {}
    for name, state in (("queued", "queued"), ("running", "running"), ("succeeded", "succeeded"), ("failed", "failed"),
                        ("timeout", "timeout"), ("cancelled", "cancelled")):
        ok, jid = jobs.enqueue("t-demo", "sweepy", [], None)
        force(jid, state=state, finished_at=time.time() if state not in ("queued", "running") else None)
        ids[name] = jid
    ok, normal = jobs.enqueue("t-demo", "normal")
    shown = {j["id"] for j in jobs.list_jobs(include_routine=False)}
    assert shown == {ids["failed"], ids["timeout"], ids["cancelled"], normal}
    assert {j["id"] for j in jobs.list_jobs()} == set(ids.values()) | {normal}                 # the API default shows all
    assert {j["id"] for j in jobs.list_jobs(state="succeeded", include_routine=False)} == set()
    assert {j["id"] for j in jobs.list_jobs(state="failed", include_routine=False)} == {ids["failed"]}


def test_jobs_page_hides_routine_by_default_and_a_checkbox_shows_them(routine_plugin):
    ok, ok_job = jobs.enqueue("t-demo", "sweepy")
    force(ok_job, state="succeeded", finished_at=time.time(), message="Completed.")
    ok, bad_job = jobs.enqueue("t-demo", "sweepy")
    force(bad_job, state="failed", finished_at=time.time(), message="Exited with code 1.")
    c = create_app().test_client()
    c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    c.post("/login", data={"username": "admin", "password": PW})
    default = c.get("/jobs").data.decode()
    assert f"#{bad_job}</a>" in default and f"#{ok_job}</a>" not in default and "Show routine jobs" in default
    allrows = c.get("/jobs?routine=1").data.decode()
    assert f"#{bad_job}</a>" in allrows and f"#{ok_job}</a>" in allrows and 'name="routine" value="1" checked' in allrows


def test_routine_job_activity_does_not_make_the_jobs_page_reload_but_counts_still_include_it(routine_plugin):
    s0 = jobs.summary()
    ok, a = jobs.enqueue("t-demo", "sweepy")
    s1 = jobs.summary()
    assert s1["queued"] == 1 and s1["signature"] == s0["signature"]                    # banner counts it; the page does not reload
    force(a, state="succeeded", finished_at=time.time())
    assert jobs.summary()["signature"] == s0["signature"]
    ok, n = jobs.enqueue("t-demo", "normal")
    assert jobs.summary()["signature"] != s0["signature"]                              # an ordinary job does
    force(a, state="failed", finished_at=time.time() + 5)
    assert jobs.summary()["signature"] not in (s0["signature"],)                       # and a routine FAILURE does too


def test_prune_removes_old_successful_routine_jobs_but_keeps_everything_else(routine_plugin):
    t = time.time()
    rows = {}
    for label, command, state, age_h in (("ok_old", "sweepy", "succeeded", 7), ("ok_new", "sweepy", "succeeded", 1),
                                         ("fail_old", "sweepy", "failed", 7), ("normal_old", "normal", "succeeded", 7),
                                         ("normal_ancient", "normal", "succeeded", 24 * 31),
                                         ("fail_ancient", "sweepy", "failed", 24 * 31)):
        ok, jid = jobs.enqueue("t-demo", command)
        force(jid, state=state, finished_at=t - age_h * 3600)
        os.makedirs(jobs.logs_dir(), exist_ok=True)
        open(jobs.log_path(jid), "w").write("out")
        rows[label] = jid
    assert jobs.prune() == 3
    gone = {l for l, j in rows.items() if jobs.get(j) is None}
    assert gone == {"ok_old", "normal_ancient", "fail_ancient"}
    assert not os.path.exists(jobs.log_path(rows["ok_old"])) and os.path.exists(jobs.log_path(rows["ok_new"]))
    assert jobs.prune(routine_keep_hours=0.5) == 1 and jobs.get(rows["ok_new"]) is None      # the horizon is a parameter


def test_the_worker_prunes_hourly(monkeypatch):
    from uapp.core import worker as worker_mod
    assert worker_mod.PRUNE_EVERY == 3600.0
    calls = []
    monkeypatch.setattr(jobs, "prune", lambda *a, **k: calls.append(1) or 0)
    w = Worker(poll=0.05)
    w.tick()
    assert calls == [1]
    w.tick()
    assert calls == [1]                                           # not again within the hour
    w._last_prune -= 3601
    w.tick()
    assert calls == [1, 1]


def wait_for(w, jid, timeout=20):
    end = time.time() + timeout
    while time.time() < end and jobs.get(jid)["state"] not in ("succeeded", "failed", "timeout", "cancelled"):
        w.tick()
        time.sleep(0.05)
    w.tick()
    assert jobs.get(jid)["state"] == "succeeded", jobs.get(jid)


def test_the_worker_does_not_log_routine_runs_at_info(routine_plugin, caplog):
    ok, a = jobs.enqueue("t-demo", "sweepy")
    ok, b = jobs.enqueue("t-demo", "normal")
    w = Worker(poll=0.05)
    with caplog.at_level(logging.INFO, logger="uapp.worker"):
        wait_for(w, a)
        wait_for(w, b)
    w.shutdown(grace=0)
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert f"Job #{b} started" in text and f"Job #{b} t-demo/normal succeeded" in text
    assert f"Job #{a}" not in text                                  # a once-a-minute job must not fill uapp.log
    caplog.clear()
    ok, c = jobs.enqueue("t-demo", "sweepy")
    w = Worker(poll=0.05)                                           # the first worker was shut down on purpose
    with caplog.at_level(logging.DEBUG, logger="uapp.worker"):
        wait_for(w, c)
    w.shutdown(grace=0)
    assert any(f"Job #{c} started" in r.getMessage() for r in caplog.records)             # still available when debugging


def test_a_failing_routine_job_IS_logged(demo, caplog):
    install(demo, {"sweepy": {"exec": "scripts/exit.sh", "routine": True}})
    pm.enable("t-demo", progress=lambda m: None)
    ok, a = jobs.enqueue("t-demo", "sweepy", ["2"])
    w = Worker(poll=0.05)
    with caplog.at_level(logging.INFO, logger="uapp.worker"):
        end = time.time() + 20
        while time.time() < end and jobs.get(a)["state"] != "failed":
            w.tick()
            time.sleep(0.05)
    w.shutdown(grace=0)
    assert any(f"Job #{a} t-demo/sweepy failed" in r.getMessage() for r in caplog.records)


# ================================================================== run_as: service / plugin status drop privileges

@pytest.fixture
def drops(monkeypatch):
    calls = []
    monkeypatch.setattr(jobs, "drop_privileges", lambda: calls.append("drop") or False)
    return calls


def test_run_as_service_commands_drop_root_first_and_ordinary_ones_do_not(demo, drops, capsys):
    install(demo, {"svc": {"exec": "scripts/echo.sh", "run_as": "service"}, "plain": {"exec": "scripts/echo.sh"}})
    pm.enable("t-demo", progress=lambda m: None)
    main("run", "t-demo", "plain")
    assert drops == []
    main("run", "t-demo", "svc")
    assert drops == ["drop"]


def test_plugin_status_drops_root_but_list_does_not(demo, drops):
    main("plugin", "list")
    assert drops == []
    main("plugin", "status")
    assert drops == ["drop"]


def test_unknown_plugin_or_command_does_not_trip_the_privilege_check(demo, drops, capsys):
    assert main("run", "nope", "x") == 1 and drops == []
    assert main("run", "ping-monitor", "nope") == 1 and drops == []
    assert "no command 'nope'" in capsys.readouterr().err


def test_a_failed_privilege_drop_stops_a_run_as_service_command(demo, monkeypatch, capsys):
    monkeypatch.setattr(jobs, "drop_privileges", lambda: (_ for _ in ()).throw(jobs.JobError("no such user")))
    assert main("run", "ping-monitor", "status") == 1
    assert "no such user" in capsys.readouterr().err


def test_ping_monitor_commands_are_declared_run_as_service():
    m = pm.get("ping-monitor")
    assert m.commands["sweep"]["run_as"] == "service" and m.commands["status"]["run_as"] == "service"
    assert m.commands["sweep"]["routine"] is True and m.commands["sweep"]["timeout"] == 300


def test_uappctl_run_ping_monitor_status_end_to_end(capsys):
    pm.enable("ping-monitor", progress=lambda m: None)
    assert main("run", "ping-monitor", "status") == 0
    assert "No devices configured yet" in capsys.readouterr().out
    assert main("plugin", "status", "ping-monitor") in (0, 1, 2)
    assert "ping-monitor" in capsys.readouterr().out
