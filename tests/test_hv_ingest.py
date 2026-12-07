"""Envelope -> database, against the realistic fixtures."""
import json

import pytest

from uapp.plugins.hyperv_dashboard import ingest
from uapp.plugins.hyperv_dashboard.ingest import IngestWarning, Metrics
import hvfix
from hvfix import CLUSTER_ID, T0, VOL1, VOL2


def put(conn, env, node=None, now=T0, metrics=None, **kw):
    return ingest.apply(conn, metrics or Metrics(), env, node or env["node"], now, **kw)


def one(conn, sql, *args):
    r = conn.execute(sql, args).fetchone()
    return dict(r) if r else None


# ------------------------------------------------------------------ hosts
def test_host_state_creates_the_host_in_its_own_standalone_cluster(hv_conn):
    out = put(hv_conn, hvfix.host_state("HV01.corp.example.com", cpu=12.5))
    h = one(hv_conn, "SELECT * FROM host")
    assert out == {"host_id": "hv01"} and h["cluster_id"] == "standalone:hv01" and h["node_state"] == "Up"
    assert (h["cpu_pct"], h["mem_used_mb"], h["memory_total_mb"], h["reachable"]) == (12.5, 96000, 262144, 1)
    c = one(hv_conn, "SELECT * FROM cluster")
    assert c["cluster_id"] == "standalone:hv01" and c["is_clustered"] == 0


def test_host_state_stores_one_metric_sample_a_minute_whatever_the_poll_rate(hv_conn):
    m = Metrics()
    for i in range(10):                                       # ten polls, ten seconds apart
        put(hv_conn, hvfix.host_state(cpu=10 + i), now=T0 + i * 10, metrics=m)
    assert hv_conn.execute("SELECT COUNT(*) FROM metric_sample").fetchone()[0] == 2 * 2     # cpu and mem: samples at +0 and +60
    put(hv_conn, hvfix.host_state(cpu=99), now=T0 + 120, metrics=m)
    assert hv_conn.execute("SELECT COUNT(*) FROM metric_sample").fetchone()[0] == 2 * 3
    mem = one(hv_conn, "SELECT value FROM metric_sample s JOIN metric_series m USING (series_id) WHERE m.metric='mem_used_pct' ORDER BY ts LIMIT 1")
    assert mem["value"] == pytest.approx(100 * 96000 / 262144)


def test_host_info_fills_hardware_and_replaces_adapters(hv_conn):
    put(hv_conn, hvfix.host_state())
    put(hv_conn, hvfix.host_info())
    h = one(hv_conn, "SELECT * FROM host")
    assert (h["manufacturer"], h["model"], h["serial"], h["logical_cpus"]) == ("Dell Inc.", "PowerEdge R650", "SN-HV01", 64)
    assert "Windows Server 2022" in h["os_version"] and h["fqdn"] == "HV01.corp.example.com"
    assert hv_conn.execute("SELECT COUNT(*) FROM host_nic").fetchone()[0] == 2
    info = hvfix.host_info()
    info["data"]["nics"] = info["data"]["nics"][:1]           # an adapter was removed
    put(hv_conn, info)
    assert [r["name"] for r in hv_conn.execute("SELECT name FROM host_nic")] == ["SLOT 1 Port 1"]


# ------------------------------------------------------------------ VMs
def test_vm_state_upserts_and_records_load_only_for_running_vms(hv_conn):
    m = Metrics()
    put(hv_conn, hvfix.vm_state("HV01"), metrics=m)
    assert hv_conn.execute("SELECT COUNT(*) FROM vm").fetchone()[0] == 3
    w = one(hv_conn, "SELECT * FROM vm WHERE name='web01'")
    assert (w["state"], w["cpu_pct"], w["memory_assigned_mb"], w["cpu_count"], w["host_id"], w["cluster_id"]) == ("Running", 22.5, 8192, 4, "hv01", "standalone:hv01")
    series = {r["entity_id"] for r in hv_conn.execute("SELECT entity_id FROM metric_series WHERE entity_type='vm'")}
    assert "11111111-0000-0000-0000-000000000003" not in series            # old01 is off: no load to chart
    assert len(series) == 2


def test_a_live_migration_just_changes_the_host(hv_conn):
    put(hv_conn, hvfix.vm_state("HV01"))
    moved = hvfix.vm_state("HV02", vms=[hvfix.VMS["HV01"][0]])
    put(hv_conn, moved, now=T0 + 20)
    assert one(hv_conn, "SELECT host_id FROM vm WHERE name='web01'")["host_id"] == "hv02"


def test_a_vm_that_comes_back_is_no_longer_removed(hv_conn):
    put(hv_conn, hvfix.vm_state("HV01"))
    hv_conn.execute("UPDATE vm SET removed_at=? WHERE name='old01'", (T0,))
    put(hv_conn, hvfix.vm_state("HV01"), now=T0 + 60)
    assert one(hv_conn, "SELECT removed_at FROM vm WHERE name='old01'")["removed_at"] is None


def test_inventory_adds_disks_and_adapters_and_replaces_them_next_time(hv_conn):
    put(hv_conn, hvfix.vm_state("HV01"))
    put(hv_conn, hvfix.vm_inventory("HV01", checkpoints={"db01": 2}))
    d = one(hv_conn, "SELECT * FROM vm WHERE name='db01'")
    assert d["checkpoint_count"] == 2 and d["config_path"].endswith("\\db01") and one(hv_conn, "SELECT primary_ip FROM vm WHERE name='web01'")["primary_ip"] == "10.0.0.21"
    assert hv_conn.execute("SELECT COUNT(*) FROM vm_disk").fetchone()[0] == 3
    nic = one(hv_conn, "SELECT * FROM vm_nic v JOIN vm USING (vm_id) WHERE vm.name='web01'")
    assert nic["vlan_id"] == 20 and json.loads(nic["ip_addresses"]) == ["10.0.0.21"] and nic["vswitch_name"] == "ConvergedSwitch"
    inv = hvfix.vm_inventory("HV01")
    inv["data"][0]["disks"].append(hvfix.vdisk(r"C:\ClusterStorage\VMStorage03\extra.vhdx", 0, 1))
    put(hv_conn, inv)
    assert hv_conn.execute("SELECT COUNT(*) FROM vm_disk").fetchone()[0] == 4
    put(hv_conn, hvfix.vm_inventory("HV01"))
    assert hv_conn.execute("SELECT COUNT(*) FROM vm_disk").fetchone()[0] == 3         # replaced, not accumulated


def test_inventory_for_a_vm_not_seen_yet_creates_it(hv_conn):
    put(hv_conn, hvfix.vm_inventory("HV02"))
    assert one(hv_conn, "SELECT COUNT(*) AS n FROM vm")["n"] == 2 and one(hv_conn, "SELECT host_id FROM vm WHERE name='app01'")["host_id"] == "hv02"


def test_pass_through_disks_are_marked(hv_conn):
    inv = hvfix.vm_inventory("SA01")
    inv["data"][0]["disks"].append({"controller_type": "SCSI", "controller_number": 0, "controller_location": 5, "path": "PhysicalDisk3", "is_pass_through": 1})
    put(hv_conn, inv)
    assert one(hv_conn, "SELECT is_pass_through FROM vm_disk WHERE path='PhysicalDisk3'")["is_pass_through"] == 1


# ------------------------------------------------------------------ clusters
def test_the_cluster_report_adopts_hosts_and_vms_and_retires_the_placeholder(hv_conn):
    put(hv_conn, hvfix.host_state("HV01"))
    put(hv_conn, hvfix.vm_state("HV01"))
    put(hv_conn, hvfix.storage_health("HV01"))                        # storage found BEFORE the cluster was known
    assert one(hv_conn, "SELECT cluster_id FROM host")["cluster_id"] == "standalone:hv01"
    out = put(hv_conn, hvfix.cluster_state("HV01"))
    assert out["clustered"] and out["cluster_id"] == CLUSTER_ID and out["hosts"] == ["hv01", "hv02"]
    assert {r["cluster_id"] for r in hv_conn.execute("SELECT cluster_id FROM host")} == {CLUSTER_ID}
    assert {r["cluster_id"] for r in hv_conn.execute("SELECT cluster_id FROM vm")} == {CLUSTER_ID}
    assert [r["cluster_id"] for r in hv_conn.execute("SELECT cluster_id FROM cluster")] == [CLUSTER_ID]              # the placeholder is gone
    assert {r["cluster_id"] for r in hv_conn.execute("SELECT cluster_id FROM storage_pool")} == {CLUSTER_ID}        # and its storage moved
    c = one(hv_conn, "SELECT * FROM cluster")
    assert (c["name"], c["is_clustered"], c["s2d_enabled"], c["state"]) == ("HV-CL1", 1, 1, "Healthy")
    assert json.loads(c["raw_json"])["vm_groups"] == 5


def test_cluster_state_records_node_state_group_state_and_degraded(hv_conn):
    put(hv_conn, hvfix.vm_state("HV01"))
    put(hv_conn, hvfix.cluster_state("HV01", states=("Up", "Down"), group_state="Failed"))
    assert one(hv_conn, "SELECT node_state FROM host WHERE host_id='hv02'")["node_state"] == "Down"
    assert one(hv_conn, "SELECT state FROM cluster")["state"] == "Degraded"
    assert one(hv_conn, "SELECT cluster_group_state FROM vm WHERE name='web01'")["cluster_group_state"] == "Online"
    put(hv_conn, hvfix.cluster_state("HV01"))
    put(hv_conn, hvfix.vm_state("HV02"))
    put(hv_conn, hvfix.cluster_state("HV01", group_state="Failed"))
    assert one(hv_conn, "SELECT cluster_group_state FROM vm WHERE name='hidden01'")["cluster_group_state"] == "Failed"


def test_volumes_are_upserted_pruned_and_charted(hv_conn):
    m = Metrics()
    put(hv_conn, hvfix.cluster_state("HV01"), metrics=m)
    rows = {r["name"]: r for r in hv_conn.execute("SELECT * FROM csv")}
    v = rows["Cluster Virtual Disk (VMStorage03)"]
    assert (v["path"], v["owner_host_id"], v["state"], v["io_mode"], v["size_bytes"], v["free_bytes"]) == (VOL1, "hv01", "Online", "Direct", 10 * hvfix.TB, 4 * hvfix.TB)
    cs = hvfix.cluster_state("HV01", io2="FileSystemRedirected")
    put(hv_conn, cs, now=T0 + 60, metrics=m)
    assert one(hv_conn, "SELECT io_mode, redirected_reason FROM csv WHERE path=?", VOL2) == {"io_mode": "FileSystemRedirected", "redirected_reason": "StorageSpaceRepair"}
    cs["data"]["csvs"].pop()                                          # a volume was removed from the cluster
    put(hv_conn, cs, now=T0 + 120, metrics=m)
    assert hv_conn.execute("SELECT COUNT(*) FROM csv").fetchone()[0] == 1
    assert one(hv_conn, "SELECT COUNT(*) AS n FROM metric_series WHERE metric='free_pct'")["n"] == 2


def test_volumes_are_linked_to_storage_spaces_virtual_disks_when_they_can_be(hv_conn):
    put(hv_conn, hvfix.cluster_state("HV01"))
    put(hv_conn, hvfix.storage_health("HV01"), cluster_id=CLUSTER_ID)
    rows = {r["path"]: r for r in hv_conn.execute("SELECT * FROM csv")}
    assert (rows[VOL1]["backing_type"], rows[VOL1]["virtual_disk_id"]) == ("s2d", "{vd-1}")
    san = hvfix.cluster_state("HV01")
    san["data"]["csvs"][1]["name"] = "Cluster Disk 4"                  # an ordinary (SAN) volume
    put(hv_conn, san, now=T0 + 30)
    assert one(hv_conn, "SELECT backing_type, virtual_disk_id FROM csv WHERE path=?", VOL2) == {"backing_type": "san", "virtual_disk_id": None}


def test_a_standalone_host_creates_no_cluster_and_a_cluster_without_an_id_is_refused(hv_conn):
    out = put(hv_conn, hvfix.cluster_standalone("SA01"))
    assert out["clustered"] is False and one(hv_conn, "SELECT cluster_id FROM host")["cluster_id"] == "standalone:sa01"
    bad = hvfix.cluster_state("HV01")
    bad["data"]["cluster_id"] = ""
    with pytest.raises(IngestWarning, match="no cluster id"):
        put(hv_conn, bad)


def test_a_host_moving_between_real_clusters_takes_its_vms(hv_conn):
    put(hv_conn, hvfix.vm_state("HV01"))
    put(hv_conn, hvfix.cluster_state("HV01"))
    other = hvfix.cluster_state("HV01")
    other["data"].update(cluster_id="ffffffff-0000-4000-8000-000000000002", name="OTHER", csvs=[], vm_groups=[])
    other["data"]["nodes"] = [other["data"]["nodes"][0]]
    put(hv_conn, other, now=T0 + 30)
    assert {r["cluster_id"] for r in hv_conn.execute("SELECT cluster_id FROM vm WHERE host_id='hv01'")} == {"ffffffff-0000-4000-8000-000000000002"}


# ------------------------------------------------------------------ storage
def test_storage_health_records_everything_and_prunes_what_disappears(hv_conn):
    put(hv_conn, hvfix.cluster_state("HV01"))
    put(hv_conn, hvfix.storage_health("HV01"), cluster_id=CLUSTER_ID)
    assert [hv_conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("storage_pool", "virtual_disk", "physical_disk")] == [1, 2, 4]
    d = one(hv_conn, "SELECT * FROM physical_disk WHERE disk_id='{pd-HV02-1}'")
    assert (d["host_id"], d["media_type"], d["wear_pct"], d["cluster_id"]) == ("hv02", "SSD", 12, CLUSTER_ID)
    smaller = hvfix.storage_health("HV01")
    smaller["data"]["physical_disks"].pop()
    smaller["data"]["virtual_disks"].pop()
    put(hv_conn, smaller, now=T0 + 300, cluster_id=CLUSTER_ID)
    assert [hv_conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("storage_pool", "virtual_disk", "physical_disk")] == [1, 1, 3]


def test_an_empty_storage_report_never_wipes_known_storage(hv_conn):
    put(hv_conn, hvfix.cluster_state("HV01"))
    put(hv_conn, hvfix.storage_health("HV01"), cluster_id=CLUSTER_ID)
    empty = hvfix.env("storage_health", {"pools": [], "virtual_disks": [], "physical_disks": [], "jobs": []}, "HV01")
    with pytest.raises(IngestWarning, match="run-as account"):
        put(hv_conn, empty, now=T0 + 300, cluster_id=CLUSTER_ID)
    assert hv_conn.execute("SELECT COUNT(*) FROM physical_disk").fetchone()[0] == 4
    # ...but on a SAN, where there never was any, empty is simply the truth
    put(hv_conn, hvfix.env("storage_health", {"pools": [], "virtual_disks": [], "physical_disks": [], "jobs": []}, "SA01"))


def test_a_virtual_disk_in_an_unknown_pool_is_skipped_not_fatal(hv_conn):
    env = hvfix.storage_health("HV01")
    env["data"]["virtual_disks"][0]["pool_id"] = None
    put(hv_conn, env)
    assert hv_conn.execute("SELECT COUNT(*) FROM virtual_disk").fetchone()[0] == 1


def test_a_disk_on_a_node_we_do_not_know_is_kept_without_a_host(hv_conn):
    env = hvfix.storage_health("HV01")
    env["data"]["physical_disks"][0]["node_name"] = "MYSTERY"
    put(hv_conn, env)
    assert one(hv_conn, "SELECT host_id FROM physical_disk WHERE disk_id='{pd-HV01-1}'")["host_id"] is None


# ------------------------------------------------------------------ VHD scan
def test_a_scan_replaces_the_volumes_files_and_links_them_to_vm_disks(hv_conn):
    put(hv_conn, hvfix.cluster_state("HV01"))
    put(hv_conn, hvfix.vm_inventory("HV01"))
    kid = f"{CLUSTER_ID}:Cluster Virtual Disk (VMStorage03)"
    out = put(hv_conn, hvfix.vhd_scan(VOL1), csv=kid)
    assert out["files"] == 7
    assert one(hv_conn, "SELECT vhd_type, parent_path FROM vhd_file WHERE path LIKE '%_A1B2.avhdx'")["vhd_type"] == "Differencing"
    assert one(hv_conn, "SELECT file_id FROM vm_disk JOIN vm USING (vm_id) WHERE vm.name='web01'")["file_id"].endswith("web01.vhdx")
    smaller = hvfix.vhd_scan(VOL1)
    smaller["data"] = smaller["data"][:3]
    put(hv_conn, smaller, now=T0 + 3600, csv=kid)
    assert hv_conn.execute("SELECT COUNT(*) FROM vhd_file").fetchone()[0] == 3


def test_an_empty_scan_is_refused_once_and_accepted_when_it_repeats(hv_conn):
    put(hv_conn, hvfix.cluster_state("HV01"))
    kid = f"{CLUSTER_ID}:Cluster Virtual Disk (VMStorage03)"
    put(hv_conn, hvfix.vhd_scan(VOL1), csv=kid)
    empty = hvfix.env("vhd_scan", [], "HV01")
    with pytest.raises(IngestWarning, match="no disk files"):
        put(hv_conn, empty, now=T0 + 3600, csv=kid)
    assert hv_conn.execute("SELECT COUNT(*) FROM vhd_file").fetchone()[0] == 7
    put(hv_conn, empty, now=T0 + 7200, csv=kid)                       # the next scan agrees: the files really are gone
    assert hv_conn.execute("SELECT COUNT(*) FROM vhd_file").fetchone()[0] == 0


def test_an_unreadable_disk_is_data_not_an_error(hv_conn):
    put(hv_conn, hvfix.cluster_state("HV01"))
    env = hvfix.vhd_scan(VOL1)
    env["data"][0].update(is_readable=0, read_error="The process cannot access the file", vhd_type=None, size_bytes=None)
    put(hv_conn, env, csv=f"{CLUSTER_ID}:Cluster Virtual Disk (VMStorage03)")
    assert one(hv_conn, "SELECT is_readable, read_error FROM vhd_file WHERE is_readable=0")["read_error"].startswith("The process")


# ------------------------------------------------------------------ odd shapes
def test_powershell_collapses_one_element_arrays_and_nulls_and_ingest_copes(hv_conn):
    put(hv_conn, hvfix.vm_state("SA01", vms=hvfix.VMS["SA01"][0]))                 # one object, not a list
    inv = hvfix.vm_inventory("SA01")
    inv["data"] = inv["data"][0]
    inv["data"]["disks"] = inv["data"]["disks"][0]
    inv["data"]["nics"] = None
    put(hv_conn, inv)
    assert hv_conn.execute("SELECT COUNT(*) FROM vm").fetchone()[0] == 1 and hv_conn.execute("SELECT COUNT(*) FROM vm_disk").fetchone()[0] == 1
    put(hv_conn, hvfix.env("vm_state", None, "SA01"), now=T0 + 20)                  # nothing at all
    put(hv_conn, hvfix.env("host_state", {"name": "SA01"}, "SA01"), now=T0 + 20)   # almost nothing


# ------------------------------------------------------------------ bookkeeping
def test_success_marks_the_node_reachable_and_times_the_call(hv_conn):
    ingest.record_failure(hv_conn, "HV01", "host_state", "", T0, 5000, "network", "refused", True)
    assert one(hv_conn, "SELECT reachable, fail_count FROM node_status") == {"reachable": 0, "fail_count": 1}
    ingest.record_success(hv_conn, "HV01", "host_state", "", T0 + 10, 120, 40, 2048, host_id="hv01")
    n = one(hv_conn, "SELECT * FROM node_status")
    assert (n["reachable"], n["fail_count"], n["last_error"], n["host_id"], n["last_ok"]) == (1, 0, None, "hv01", T0 + 10)
    s = one(hv_conn, "SELECT * FROM collector_stat")
    assert (s["last_ms"], s["node_ms"], s["avg_ms"], s["ok_count"], s["fail_count"], s["fail_streak"], s["last_bytes"]) == (120, 40, 120, 1, 1, 0, 2048)
    ingest.record_success(hv_conn, "HV01", "host_state", "", T0 + 20, 220, 40, 2048, host_id="hv01")
    s = one(hv_conn, "SELECT avg_ms, max_ms FROM collector_stat")
    assert s["avg_ms"] == pytest.approx(140) and s["max_ms"] == 220
    ingest.record_success(hv_conn, "HV01", "host_state", "", T0 + 30, 100, 40, 2048)
    assert one(hv_conn, "SELECT max_ms FROM collector_stat")["max_ms"] == 209           # decays: one slow sign-in is forgotten


def test_a_failure_of_the_collector_itself_does_not_make_the_node_unreachable(hv_conn):
    ingest.record_success(hv_conn, "HV01", "host_state", "", T0, 50, 10, 100, host_id="hv01")
    ingest.record_failure(hv_conn, "HV01", "cluster_state", "", T0 + 5, 900, "collector", "the cluster service is not running", False)
    n = one(hv_conn, "SELECT reachable, fail_count FROM node_status")
    assert n == {"reachable": 1, "fail_count": 0}
    s = one(hv_conn, "SELECT fail_streak, last_error, error_kind FROM collector_stat WHERE collector='cluster_state'")
    assert s == {"fail_streak": 1, "last_error": "the cluster service is not running", "error_kind": "collector"}
    ingest.record_failure(hv_conn, "HV01", "host_state", "", T0 + 9, 1, "auth", "bad password", True)
    assert one(hv_conn, "SELECT reachable, error_kind FROM node_status") == {"reachable": 0, "error_kind": "auth"}


def test_failures_are_kept_as_history_and_slow_successes_too_but_fast_successes_are_not(hv_conn):
    ingest.record_success(hv_conn, "HV01", "host_state", "", T0, 50, 10, 100, lane="fast")
    ingest.record_success(hv_conn, "HV01", "storage_health", "", T0, 3000, 900, 100, lane="slow")
    ingest.record_failure(hv_conn, "HV01", "vm_state", "", T0, 1, "timeout", "slow", True)
    assert [(r["collector"], r["success"]) for r in hv_conn.execute("SELECT collector, success FROM collector_run ORDER BY run_id")] == [("storage_health", 1), ("vm_state", 0)]


def test_sweep_marks_vms_the_healthy_host_stopped_reporting_and_leaves_unknown_ones(hv_conn):
    put(hv_conn, hvfix.vm_state("HV01"))
    put(hv_conn, hvfix.vm_state("HV02"))
    for n, h in (("HV01", "hv01"), ("HV02", "hv02")):
        ingest.record_success(hv_conn, n, "vm_state", "", T0, 10, 5, 10, host_id=h)
    later = T0 + 2000
    ingest.record_success(hv_conn, "HV01", "vm_state", "", later, 10, 5, 10, host_id="hv01")      # HV01 keeps answering; HV02 went quiet
    hv_conn.execute("UPDATE node_status SET reachable=0 WHERE node='HV02'")
    put(hv_conn, hvfix.vm_state("HV01", vms=hvfix.VMS["HV01"][:2]), now=later)                      # old01 is no longer reported by HV01
    assert ingest.sweep(hv_conn, later) == 1
    assert [r["name"] for r in hv_conn.execute("SELECT name FROM vm WHERE removed_at IS NOT NULL")] == ["old01"]       # HV02's VMs stay: we do not know


def test_vms_on_a_host_nobody_polls_any_more_expire_after_a_day_and_old_removals_are_deleted(hv_conn):
    put(hv_conn, hvfix.vm_state("SA01"))
    assert ingest.sweep(hv_conn, T0 + 3600) == 0
    assert ingest.sweep(hv_conn, T0 + 86400 + 10) == 1
    ingest.sweep(hv_conn, T0 + 86400 + 31 * 86400)
    assert hv_conn.execute("SELECT COUNT(*) FROM vm").fetchone()[0] == 0


def test_forgetting_a_node_removes_its_status_and_timing_but_not_the_host(hv_conn):
    put(hv_conn, hvfix.host_state("HV01"))
    ingest.record_success(hv_conn, "HV01", "host_state", "", T0, 10, 5, 10, host_id="hv01")
    ingest.record_success(hv_conn, "HV02", "host_state", "", T0, 10, 5, 10, host_id="hv02")
    ingest.forget_nodes(hv_conn, ["HV01"])
    assert [r["node"] for r in hv_conn.execute("SELECT node FROM node_status")] == ["HV01"]
    assert [r["node"] for r in hv_conn.execute("SELECT DISTINCT node FROM collector_stat")] == ["HV01"]
    assert hv_conn.execute("SELECT COUNT(*) FROM host").fetchone()[0] == 1
