"""The collector exactly as `uapp-plugin-hyperv-dashboard-collector.service` starts it (`python -m uapp serve hyperv-dashboard
collector`), in its own process, polling fixture files through the same transport interface the real one implements."""
import os
import signal
import subprocess
import sys
import time

import pytest

from uapp.plugins.hyperv_dashboard import config, db, queries
import hvhelp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Collector:
    def __init__(self):
        self.proc = subprocess.Popen([sys.executable, "-m", "uapp", "serve", "hyperv-dashboard", "collector"], env=dict(os.environ, PYTHONPATH=ROOT),
                                     cwd="/", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def stop(self, timeout=20):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise
        return self.proc.returncode, self.proc.stdout.read()

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()


def until(fn, timeout=30, what="condition"):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(0.2)
    raise AssertionError(f"timed out waiting for {what}")


@pytest.fixture
def daemon(hv_ctx):
    started = []

    def start():
        d = Collector()
        started.append(d)
        return d
    yield start
    for d in started:
        d.kill()


def conn_of(ctx):
    return db.connect(ctx)


def test_it_idles_with_a_reason_when_unconfigured_and_stops_on_sigterm(hv_ctx, daemon):
    d = daemon()
    c = conn_of(hv_ctx)

    def beat():
        if d.proc.poll() is not None:
            raise AssertionError("exited early:\n" + d.proc.stdout.read())
        return db.read_heartbeat(c)
    hb = until(beat, 20, "a heartbeat")
    assert "No nodes are listed" in hb["problem"] and hb["nodes"] == 0 and hb["pid"] == d.proc.pid
    code, output = d.stop()
    assert code == 0 and "collector started: 0 node(s); idle: No nodes are listed" in output and "stopped" in output
    c.close()


def test_it_polls_the_nodes_records_the_data_and_exits_cleanly(hv_ctx, monkeypatch, tmp_path, daemon):
    hvhelp.world(monkeypatch, tmp_path)
    hvhelp.configure(hv_ctx, nodes=["HV01", "HV02"], fast_interval=5, cluster_interval=5)
    d = daemon()
    c = conn_of(hv_ctx)

    def ready():
        if d.proc.poll() is not None:
            raise AssertionError("exited early:\n" + d.proc.stdout.read())
        t = queries.totals(c)
        return t if (t["hosts"] == 2 and t["vms"] == 5 and t["csvs"] == 2) else None
    until(ready, 40, "the cluster to be learned")
    hb = until(lambda: (lambda h: h if h and h["ok"] >= 6 else None)(db.read_heartbeat(c)), 20, "heartbeat with counters")
    assert hb["problem"] == "" and hb["nodes"] == 2 and hb["workers"] == 4 and hb["failed"] == 0
    assert [r["name"] for r in queries.hosts(c)] == ["HV01", "HV02"] and all(h["status"] == "up" for h in queries.hosts(c))
    before = c.execute("SELECT ok_count FROM collector_stat WHERE node='HV01' AND collector='host_state'").fetchone()[0]
    until(lambda: c.execute("SELECT ok_count FROM collector_stat WHERE node='HV01' AND collector='host_state'").fetchone()[0] > before, 20, "another poll")
    code, output = d.stop()
    assert code == 0 and "stopped" in output
    assert "Traceback" not in output
    c.close()


def test_settings_changes_apply_without_a_restart(hv_ctx, monkeypatch, tmp_path, daemon):
    hvhelp.world(monkeypatch, tmp_path)
    hvhelp.configure(hv_ctx, nodes=["HV01", "HV02"], fast_interval=5)
    d = daemon()
    c = conn_of(hv_ctx)
    until(lambda: queries.totals(c)["hosts"] == 2, 40, "the first two hosts")
    assert not c.execute("SELECT 1 FROM host WHERE host_id='sa01'").fetchone()
    cfg = config.load(hv_ctx)
    cfg["nodes"] = ["HV01", "HV02", "SA01"]
    config.save(hv_ctx, cfg)                                                           # what the Nodes page does
    until(lambda: c.execute("SELECT 1 FROM host WHERE host_id='sa01'").fetchone(), 30, "the new node to be polled")
    assert d.proc.poll() is None                                                       # same process: not restarted
    cfg["nodes"] = ["HV01"]
    config.save(hv_ctx, cfg)
    until(lambda: not c.execute("SELECT 1 FROM node_status WHERE node='HV02'").fetchone(), 20, "the removed node to be forgotten")
    assert d.stop()[0] == 0
    c.close()


def test_a_node_that_fails_is_recorded_and_does_not_stop_the_others(hv_ctx, monkeypatch, tmp_path, daemon):
    hvhelp.world(monkeypatch, tmp_path, **{"HV02/host_state": "auth: HV02 rejected the sign-in", "HV02/vm_state": "auth: HV02 rejected the sign-in"})
    hvhelp.configure(hv_ctx, nodes=["HV01", "HV02"], fast_interval=5)
    d = daemon()
    c = conn_of(hv_ctx)
    until(lambda: c.execute("SELECT 1 FROM node_status WHERE node='HV02' AND reachable=0").fetchone(), 30, "HV02 to be marked unreachable")
    until(lambda: queries.totals(c)["vms"] >= 3, 20, "HV01's VMs")
    row = c.execute("SELECT error_kind, last_error FROM node_status WHERE node='HV02'").fetchone()
    assert row["error_kind"] == "auth" and "rejected the sign-in" in row["last_error"]
    assert d.stop()[0] == 0
    c.close()


def test_a_database_it_cannot_open_is_a_clear_exit_not_a_crash_loop(hv_ctx):
    open(db.db_path(hv_ctx), "wb").write(b"junk" * 100)
    d = Collector()
    try:
        code = d.proc.wait(timeout=20)
    finally:
        d.kill()
    assert code == 1 and "Cannot open the dashboard database" in d.proc.stdout.read()


def test_a_single_listed_host_is_polled_its_disks_scanned_and_its_findings_recorded(hv_ctx, monkeypatch, tmp_path, daemon):
    """The case of one Hyper-V host on its own: nothing in the cluster tables, no cluster volumes. The collector must still learn the host's
    disks, work out where its VMs live, scan that folder, and surface the orphan it finds."""
    hvhelp.world(monkeypatch, tmp_path)
    hvhelp.configure(hv_ctx, nodes=["SA01"], fast_interval=5)
    d = daemon()
    c = conn_of(hv_ctx)

    def scanned():
        if d.proc.poll() is not None:
            raise AssertionError("exited early:\n" + d.proc.stdout.read())
        return c.execute("SELECT COUNT(*) FROM vhd_file").fetchone()[0] == 3
    until(scanned, 120, "the host's VM folder to be scanned")
    assert [(v["label"], v["backing_type"]) for v in queries.csvs(c)] == [("SA01 C:", "local"), ("SA01 D:", "local")]
    f = queries.findings(c)
    assert [(x["name"], x["complete"]) for x in f["clusters"]] == [("SA01", True)]
    assert [r["path"] for r in f["orphans"]] == [r"D:\VMs\old-test\old-test.vhdx"]
    hb = until(lambda: (lambda h: h if h and h["ok"] >= 8 else None)(db.read_heartbeat(c)), 20, "heartbeat")
    assert hb["failed"] == 0 and hb["nodes"] == 1 and hb["problem"] == ""
    code, output = d.stop()
    assert code == 0 and "Traceback" not in output
    c.close()
