"""Which collector runs where and when: pure logic, driven by feeding it a topology and a time."""
from uapp.plugins.hyperv_dashboard.scheduler import LEAD_ROTATE_AFTER, Scheduler, Topology

IV = {"fast_interval": 10, "cluster_interval": 15, "storage_interval": 300, "inventory_interval": 3600, "vhd_interval": 3600}
CL = "cluster-guid"


def topo(nodes=("HV01", "HV02"), cluster=True, reachable=None, csvs=()):
    return Topology(nodes=list(nodes), reachable=reachable or {}, cluster_of={n: CL for n in nodes} if cluster else {}, csvs=list(csvs))


def keys(tasks):
    return sorted((t.node, t.collector) for t in tasks)


def warm(s, t, at=0.0):
    """The first look at a task only registers it (with its stagger delay); this does that and discards what is due."""
    for task in s.due(at, t):
        s.done(task, True, at)
    return s


def run_until(s, t, start, end, step=1.0, ok=True, only=None):
    """Run the scheduler second by second, completing every task instantly. Returns [(time, node, collector)]."""
    out, now = [], start
    while now <= end:
        for task in s.due(now, t):
            out.append((now, task.node, task.collector))
            s.done(task, ok, now)
        now += step
    return [o for o in out if not only or o[2] == only]


def test_first_runs_are_staggered_not_all_at_once():
    s = Scheduler(IV)
    first = s.due(0.0, topo())
    assert keys(first) == [("HV01", "host_state")]                      # only what has no delay
    later = {(t.node, t.collector) for t in s.due(1.0, topo())}
    assert ("HV01", "cluster_state") in later and ("HV01", "vm_state") in later


def test_a_task_runs_every_interval_and_never_overlaps_itself():
    s = Scheduler(IV)
    t = topo(("HV01",), cluster=False)
    got = run_until(s, t, 0, 65, only="host_state")
    assert [x[0] for x in got] == [0.0, 10.0, 20.0, 30.0, 40.0, 50.0, 60.0]
    s2 = Scheduler(IV)
    emitted = s2.due(0.0, t)
    assert keys(emitted) == [("HV01", "host_state")]
    assert s2.due(11.0, t) and not [x for x in s2.due(12.0, t) if x.collector == "host_state"]     # still in flight: not asked again


def test_every_tier_uses_its_own_interval():
    s = Scheduler(IV)
    got = run_until(s, topo(("HV01",), cluster=False), 0, 700)
    count = lambda c: len([g for g in got if g[2] == c])  # noqa: E731
    assert count("host_state") == 71 and count("vm_state") == 70 and count("cluster_state") == 47 and count("storage_health") == 3
    assert count("host_info") == 1 and count("vm_inventory") == 1


def test_cluster_level_collectors_run_on_one_node_per_cluster_and_solo_nodes_each_get_their_own():
    t3 = topo(("HV01", "HV02", "HV03"))
    s = warm(Scheduler(IV), t3)
    got = {(t.node, t.collector) for t in s.due(100.0, t3)}
    assert [n for n, c in got if c == "cluster_state"] == ["HV01"] and [n for n, c in got if c == "storage_health"] == ["HV01"]
    assert {(n, c) for n, c in got if c == "host_state"} == {("HV01", "host_state"), ("HV02", "host_state"), ("HV03", "host_state")}
    tsa = topo(("SA01", "SA02"), cluster=False)
    s = warm(Scheduler(IV), tsa)
    solo = {(t.node, t.collector) for t in s.due(100.0, tsa)}
    assert {("SA01", "cluster_state"), ("SA02", "cluster_state")} <= solo       # nobody knows who is in a cluster yet: ask each once


def test_the_lead_is_sticky_and_moves_when_it_stops_being_reachable():
    s = Scheduler(IV)
    members = ["HV01", "HV02", "HV03"]
    assert s.lead_of(CL, members, {}) == "HV01"
    assert s.lead_of(CL, members, {"HV01": True}) == "HV01"
    assert s.lead_of(CL, members, {"HV01": False}) == "HV02"
    assert s.lead_of(CL, members, {"HV01": True}) == "HV02"                      # HV01 is back, but the lead does not flap
    assert s.lead_of(CL, members, {"HV01": False, "HV02": False}) == "HV03"
    assert s.lead_of(CL, ["HV01"], {"HV01": False}) == "HV01"                    # nobody better: stay


def test_the_lead_rotates_after_repeated_cluster_failures_even_if_it_answers():
    t = topo()
    s = warm(Scheduler(IV), t)
    task = [x for x in s.due(100.0, t) if x.collector == "cluster_state"][0]
    assert task.node == "HV01"
    now = 100.0
    for _ in range(LEAD_ROTATE_AFTER):
        s.done(task, False, now)
        now += 200
        task = [x for x in s.due(now, t) if x.collector == "cluster_state"]
        task = task[0] if task else None
        if task is None:
            break
    assert task is not None and task.node == "HV02"                              # the cluster service on HV01 is broken: ask HV02
    s.done(task, True, now)
    assert [x for x in s.due(now + 20, t) if x.collector == "cluster_state"][0].node == "HV02"      # and it stays there


def test_failures_back_off_and_a_success_resets_it():
    s = Scheduler(IV)
    t = topo(("HV01",), cluster=False)
    task = [x for x in s.due(0.0, t) if x.collector == "host_state"][0]
    waits, now = [], 0.0
    for _ in range(6):
        s.done(task, False, now)
        nxt = s.state[task.key].next_due
        waits.append(nxt - now)
        now = nxt
        task = [x for x in s.due(now, t) if x.collector == "host_state"][0]
    assert waits == [20, 40, 60, 60, 60, 60]                                   # doubles, then capped at a minute for the fast lane
    s.done(task, True, now)
    assert s.state[task.key].next_due - now == 10 and s.state[task.key].fails == 0


def test_the_slow_lane_backs_off_further():
    t = topo(("HV01",), cluster=False)
    s = warm(Scheduler(IV), t)
    task = [x for x in s.due(1000.0, t) if x.collector == "storage_health"][0]
    for _ in range(5):
        s.done(task, False, 1010.0)
    assert s.state[task.key].next_due - 1010.0 == 900                             # 300 x 2^4 would be 4800: capped at 15 minutes


def test_volume_scans_run_on_the_owning_node_one_task_per_volume_and_skip_unpolled_owners():
    csvs = [("k1", r"C:\ClusterStorage\A", "hv01"), ("k2", r"C:\ClusterStorage\B", "HV02"), ("k3", r"C:\ClusterStorage\C", "ghost"), ("k4", None, "HV01")]
    t2 = topo(csvs=csvs)
    s = warm(Scheduler(IV), t2)
    got = [t for t in s.due(5000.0, t2) if t.collector == "vhd_scan"]
    assert [(t.node, t.csv, t.args) for t in got] == [("HV01", "k1", {"CsvPath": [r"C:\ClusterStorage\A"]}), ("HV02", "k2", {"CsvPath": [r"C:\ClusterStorage\B"]})]
    assert got[0].target == "k1" and got[0].lane == "slow"


def test_scans_are_spread_out_not_started_together():
    s = Scheduler(IV)
    csvs = [(f"k{i}", fr"C:\ClusterStorage\V{i}", "HV01") for i in range(4)]
    starts = sorted({now for now, _n, c in run_until(s, topo(("HV01",), csvs=csvs), 0, 120) if c == "vhd_scan"})
    assert starts == [20.0, 40.0, 60.0, 80.0]


def test_state_of_things_that_are_no_longer_listed_is_forgotten():
    s = warm(Scheduler(IV), topo(("HV01", "HV02")))
    s.due(101.0, topo(("HV01",)))
    assert not [k for k in s.state if k[0] == "node" and k[1] == "HV02"]


def test_a_run_that_never_reported_back_is_eventually_forgotten():
    s = Scheduler(IV)
    t = topo(("HV01",), cluster=False)
    assert [x for x in s.due(0.0, t) if x.collector == "host_state"]
    assert not [x for x in s.due(100.0, t) if x.collector == "host_state"]
    assert [x for x in s.due(100000.0, t) if x.collector == "host_state"]


def test_immediate_mode_asks_for_everything_now_and_changes_nothing_permanent():
    s = Scheduler(IV)
    csvs = [("k1", r"C:\ClusterStorage\A", "HV01")]
    got = s.due(0.0, topo(csvs=csvs), immediate=True)
    assert {t.collector for t in got} == {"host_state", "vm_state", "host_info", "vm_inventory", "cluster_state", "storage_health", "vhd_scan"}
    assert len([t for t in got if t.collector == "host_state"]) == 2 and len([t for t in got if t.collector == "cluster_state"]) == 1
    assert s.state == {}
    assert keys(s.due(0.0, topo(("HV01",), cluster=False))) == [("HV01", "host_state")]


def test_changed_intervals_apply_to_the_next_scheduling():
    s = Scheduler(IV)
    t = topo(("HV01",), cluster=False)
    task = s.due(0.0, t)[0]
    s.set_intervals(dict(IV, fast_interval=30))
    s.done(task, True, 0.0)
    assert s.state[task.key].next_due == 30.0
