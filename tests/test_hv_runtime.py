"""The collector runtime with real lane-worker threads, a fixture transport and a controllable clock."""
import threading
import time

import pytest

from uapp.plugins.hyperv_dashboard import collector, queries, transport
import hvfix
import hvhelp
from hvfix import CLUSTER_ID, TB
from hvhelp import Clock


@pytest.fixture
def rt(hv_ctx, hv_conn, monkeypatch, tmp_path):
    hvhelp.world(monkeypatch, tmp_path)
    cfg = hvhelp.configure(hv_ctx)
    clock = Clock()
    runtime = hvhelp.runtime(hv_ctx, hv_conn, cfg, clock=clock)
    runtime.test_clock = clock
    runtime.monkeypatch, runtime.tmp = monkeypatch, tmp_path
    yield runtime
    runtime.shutdown()


def stat(conn, node, collector_name, target=""):
    r = conn.execute("SELECT * FROM collector_stat WHERE node=? AND collector=? AND target=?", (node, collector_name, target)).fetchone()
    return dict(r) if r else None


def test_a_one_shot_poll_learns_everything_in_the_right_order(rt):
    results = rt.poll_once()
    assert len(results) == 23 and all(r.ok for r in results)
    assert [r.task.collector for r in results][-3:] == ["vhd_scan"] * 3               # volumes are scanned only after the cluster / the host taught us their names
    t = queries.totals(rt.conn)
    assert (t["hosts"], t["vms"], t["csvs"]) == (3, 6, 4)                              # two cluster volumes and the standalone host's C: and D:
    assert {c["name"] for c in queries.clusters(rt.conn)} == {"HV-CL1", "SA01"}


def test_a_failing_node_is_recorded_and_the_others_carry_on(rt):
    hvhelp.world(rt.monkeypatch, rt.tmp, **{"HV02/host_state": "auth: HV02 rejected the sign-in", "HV02/vm_state": "auth: HV02 rejected the sign-in"})
    results = rt.poll_once(only={"host_state", "vm_state"})
    assert [(r.task.node, r.ok) for r in results if not r.ok] == [("HV02", False), ("HV02", False)]
    n = {r["node"]: dict(r) for r in rt.conn.execute("SELECT * FROM node_status")}
    assert n["HV02"]["reachable"] == 0 and n["HV02"]["error_kind"] == "auth" and n["HV01"]["reachable"] == 1
    assert queries.totals(rt.conn)["vms"] == 4                                          # HV01 and SA01's VMs are in


def test_the_live_loop_polls_on_schedule_with_worker_threads(rt):
    hvhelp.settle(rt, rt.test_clock, seconds=50)
    assert rt.conn.execute("SELECT COUNT(*) FROM vhd_file").fetchone()[0] == 8        # the cluster's scans have run; the standalone host's is staggered behind them
    hvhelp.settle(rt, rt.test_clock, seconds=40)
    t = queries.totals(rt.conn)
    assert (t["hosts"], t["vms"], t["csvs"]) == (3, 6, 4)
    assert stat(rt.conn, "HV01", "host_state")["ok_count"] >= 3                        # polled again and again, not once
    assert stat(rt.conn, "HV01", "storage_health")["ok_count"] == 1 and stat(rt.conn, "HV02", "storage_health") is None      # the lead only
    assert stat(rt.conn, "HV01", "cluster_state")["ok_count"] >= 2
    assert stat(rt.conn, "HV02", "cluster_state")["ok_count"] == 1                     # asked once, before the cluster was known; after that only the lead
    assert rt.conn.execute("SELECT COUNT(*) FROM vhd_file").fetchone()[0] == 11                    # 7 + 1 on the cluster's volumes, 3 on the standalone host's D:\\VMs
    assert {w.lane for w in rt.workers.values()} == {"fast", "slow"} and len(rt.workers) == 6


def test_a_slow_collector_never_blocks_the_live_polls(hv_ctx, hv_conn, monkeypatch, tmp_path):
    hvhelp.world(monkeypatch, tmp_path)
    cfg = hvhelp.configure(hv_ctx, nodes=["HV01"])
    gate = threading.Event()
    inner = transport.FixtureTransport(str(tmp_path / "fixtures"))

    class Slow:
        def invoke(self, node, name, args=None):
            if name == "vhd_scan":
                gate.wait(20)
            return inner.invoke(node, name, args)

        def close(self):
            pass
    clock = Clock()
    rt = collector.Runtime(hv_ctx, hv_conn, cfg, lambda c, g: Slow(), clock=clock)
    try:
        hvhelp.settle(rt, clock, seconds=30)
        assert stat(hv_conn, "HV01", "vhd_scan", f"{CLUSTER_ID}:Cluster Virtual Disk (VMStorage03)") is None            # the scan is still running...
        assert stat(hv_conn, "HV01", "host_state")["ok_count"] >= 3                                                       # ...and the live view kept moving
    finally:
        gate.set()
        rt.shutdown()


def test_a_dead_node_backs_off_and_comes_back_quickly(rt):
    hvhelp.world(rt.monkeypatch, rt.tmp, **{"HV02/host_state": "network: connection refused", "HV02/vm_state": "network: connection refused"})
    hvhelp.settle(rt, rt.test_clock, seconds=60)
    s = stat(rt.conn, "HV02", "host_state")
    assert s["ok_count"] == 0 and 2 <= s["fail_count"] <= 6                            # retried, but not every 10 seconds
    assert rt.conn.execute("SELECT reachable FROM node_status WHERE node='HV02'").fetchone()[0] == 0
    hvhelp.world(rt.monkeypatch, rt.tmp)                                                # the node comes back
    hvhelp.settle(rt, rt.test_clock, seconds=75)
    assert rt.conn.execute("SELECT reachable, fail_count FROM node_status WHERE node='HV02'").fetchone()[:] == (1, 0)
    assert stat(rt.conn, "HV02", "host_state")["ok_count"] >= 1 and stat(rt.conn, "HV02", "host_state")["fail_streak"] == 0


def test_refused_data_is_a_failed_run_and_the_old_data_stays(rt):
    rt.poll_once()
    empty = hvfix.env("storage_health", {"pools": [], "virtual_disks": [], "physical_disks": [], "jobs": []}, "HV01")
    hvhelp.world(rt.monkeypatch, rt.tmp, **{"HV01/storage_health": empty})
    rt.poll_once(only={"storage_health"})
    s = stat(rt.conn, "HV01", "storage_health")
    assert s["error_kind"] == "data" and "run-as account" in s["last_error"] and s["fail_streak"] == 1
    assert rt.conn.execute("SELECT COUNT(*) FROM physical_disk").fetchone()[0] == 4
    assert rt.conn.execute("SELECT reachable FROM node_status WHERE node='HV01'").fetchone()[0] == 1         # the node itself is fine


def test_a_report_of_a_shape_nobody_expected_does_not_kill_the_loop(rt):
    hvhelp.world(rt.monkeypatch, rt.tmp, **{"HV01/vm_state": hvfix.env("vm_state", [5, "x"], "HV01")})
    rt.poll_once(only={"vm_state", "host_state"})
    s = stat(rt.conn, "HV01", "vm_state")
    assert s["error_kind"] == "data" and "Could not store" in s["last_error"]
    assert stat(rt.conn, "HV01", "host_state")["ok_count"] == 1                        # the next call still works


def test_changing_the_node_list_retires_workers_and_forgets_the_node(rt):
    hvhelp.settle(rt, rt.test_clock, seconds=15)
    assert stat(rt.conn, "SA01", "host_state")
    cfg = dict(rt.cfg, nodes=["HV01", "HV02"])
    rt.reload(cfg)
    assert stat(rt.conn, "SA01", "host_state") is None and not [k for k in rt.workers if k[0] == "SA01"]
    assert rt.conn.execute("SELECT COUNT(*) FROM node_status WHERE node='SA01'").fetchone()[0] == 0


def test_changing_connection_settings_builds_a_new_transport_but_other_changes_do_not(rt):
    before = rt.transport
    rt.reload(dict(rt.cfg, fast_interval=30))
    assert rt.transport is before and rt.sched.intervals["fast_interval"] == 30
    rt.reload(dict(rt.cfg, password="new"))
    assert rt.transport is not before


def test_alerts_open_from_the_live_loop_after_their_time(rt):
    hvhelp.world(rt.monkeypatch, rt.tmp, **{"HV01/cluster_state": hvfix.cluster_state("HV01", free1=int(0.05 * 10 * TB))})
    hvhelp.settle(rt, rt.test_clock, seconds=40)
    assert rt.conn.execute("SELECT COUNT(*) FROM alert WHERE rule_key='csv_space'").fetchone()[0] == 0              # not long enough yet
    hvhelp.settle(rt, rt.test_clock, seconds=300)
    a = rt.conn.execute("SELECT severity, event, message FROM alert WHERE rule_key='csv_space'").fetchone()
    assert a["severity"] == "critical" and a["event"] == "capacity" and "VMStorage03" in a["message"]


def test_vms_that_vanish_are_swept_through_the_loop(rt):
    hvhelp.settle(rt, rt.test_clock, seconds=20)
    hvhelp.world(rt.monkeypatch, rt.tmp, **{"HV01/vm_state": hvfix.vm_state("HV01", vms=hvfix.VMS["HV01"][:2]),
                                            "HV01/vm_inventory": hvfix.env("vm_inventory", [], "HV01")})
    hvhelp.settle(rt, rt.test_clock, seconds=1000, step=5)
    assert [r["name"] for r in rt.conn.execute("SELECT name FROM vm WHERE removed_at IS NOT NULL")] == ["old01"]


def test_owed_email_is_sent_through_the_notifier(hv_ctx, hv_conn, monkeypatch, tmp_path):
    hvhelp.world(monkeypatch, tmp_path, **{"HV01/cluster_state": hvfix.cluster_state("HV01", free1=int(0.05 * 10 * TB))})
    sent = []
    cfg = hvhelp.configure(hv_ctx)
    clock = Clock()
    rt = hvhelp.runtime(hv_ctx, hv_conn, cfg, clock=clock, notify=lambda e, k, d: sent.append((e, k, d)) or True)
    try:
        hvhelp.settle(rt, clock, seconds=360)
        out = rt.deliver_now()
        assert ("VMStorage03", "capacity", "sent") in out and [s for s in sent if s[0] == "capacity"][0][1] == "VMStorage03"
    finally:
        rt.shutdown()


def test_shutdown_stops_the_workers(rt):
    hvhelp.settle(rt, rt.test_clock, seconds=5)
    workers = list(rt.workers.values())
    rt.shutdown()
    time.sleep(0.8)
    assert not any(w.is_alive() for w in workers)
    assert rt.tick(rt.test_clock())["dispatched"] == 0                                  # nothing new starts after shutdown
