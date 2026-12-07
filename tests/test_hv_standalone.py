"""A Hyper-V host that is NOT in a cluster (a single host, often in a workgroup): its own disks as volumes, where its VM disk files are
searched for, how that is scheduled, the settings behind it, upgrading an existing database, and a single-host run end to end."""
import socket
import sqlite3
import ssl
import subprocess
import threading

import pytest

from uapp.plugins.hyperv_dashboard import alerts, config, db, ingest, localscan, queries
from uapp.plugins.hyperv_dashboard.config import ConfigError
from uapp.plugins.hyperv_dashboard.ingest import IngestWarning, Metrics
from uapp.plugins.hyperv_dashboard.scheduler import Scheduler, Topology
import hvfix
import hvhelp
from hvfix import GB, T0, TB

IV = {"fast_interval": 10, "cluster_interval": 15, "storage_interval": 300, "inventory_interval": 3600, "vhd_interval": 3600}


def put(conn, env, node="SA01", now=T0, **kw):
    return ingest.apply(conn, Metrics(), env, node, now, **kw)


def one(conn, sql, *a):
    r = conn.execute(sql, a).fetchone()
    return dict(r) if r else None


def add_vm(conn, name, config_path, disks, node="SA01", vid=None):
    """A VM on the standalone host, as its state and inventory reports would record it."""
    vid = vid or f"aaaaaaaa-0000-0000-0000-{abs(hash(name)) % 10**12:012d}"
    put(conn, hvfix.env("vm_state", [hvfix.vm(vid, name, clustered=0)], node), node)
    put(conn, hvfix.env("vm_inventory", [{"vm_id": vid, "name": name, "config_path": config_path, "checkpoint_count": 0, "primary_ip": None,
                                          "disks": [hvfix.vdisk(p, 0, i) for i, p in enumerate(disks)], "nics": []}], node), node)
    return vid


# ------------------------------------------------------------------ the host's own disks, as volumes
def test_a_standalone_hosts_disks_are_recorded_as_volumes(hv_conn):
    out = put(hv_conn, hvfix.host_volumes("SA01"))
    assert out == {"host_id": "sa01", "volumes": 2}
    c, d = (one(hv_conn, "SELECT * FROM csv WHERE name=?", n) for n in ("C:", "D:"))
    assert (c["csv_id"], c["cluster_id"], c["backing_type"], c["is_system"], c["owner_host_id"], c["state"], c["io_mode"]) == \
        ("standalone:sa01:C:", "standalone:sa01", "local", 1, "sa01", "Online", "Direct")
    assert (d["path"], d["is_system"], d["size_bytes"], d["free_bytes"], d["fs_type"]) == ("D:", 0, 2 * TB, 1200 * GB, "NTFS")
    assert one(hv_conn, "SELECT COUNT(*) AS n FROM metric_series WHERE entity_type='csv' AND metric='free_pct'")["n"] == 2


def test_volumes_are_updated_and_a_removed_disk_goes_away(hv_conn):
    put(hv_conn, hvfix.host_volumes("SA01", free_d=1000 * GB))
    put(hv_conn, hvfix.host_volumes("SA01", free_d=500 * GB), now=T0 + 300)
    assert one(hv_conn, "SELECT free_bytes FROM csv WHERE name='D:'")["free_bytes"] == 500 * GB
    gone = hvfix.host_volumes("SA01")
    gone["data"] = gone["data"][:1]
    put(hv_conn, gone, now=T0 + 600)
    assert [r["name"] for r in hv_conn.execute("SELECT name FROM csv")] == ["C:"]


def test_an_empty_volume_report_never_wipes_known_volumes(hv_conn):
    put(hv_conn, hvfix.host_volumes("SA01"))
    with pytest.raises(IngestWarning, match="Keeping them"):
        put(hv_conn, hvfix.env("host_volumes", [], "SA01"), now=T0 + 300)
    assert hv_conn.execute("SELECT COUNT(*) FROM csv").fetchone()[0] == 2
    put(hv_conn, hvfix.env("host_volumes", [], "SA02"), "SA02")                            # a host with none known: empty is the truth


def test_a_clustered_nodes_local_disks_are_ignored(hv_conn):
    put(hv_conn, hvfix.host_state("HV01"), "HV01")
    put(hv_conn, hvfix.cluster_state("HV01"), "HV01")
    out = put(hv_conn, hvfix.host_volumes("HV01"), "HV01")
    assert out["skipped"] == "clustered" and hv_conn.execute("SELECT COUNT(*) FROM csv WHERE backing_type='local'").fetchone()[0] == 0


def test_a_host_that_joins_a_cluster_loses_its_local_volume_rows(hv_conn):
    put(hv_conn, hvfix.host_volumes("HV01"), "HV01")
    assert hv_conn.execute("SELECT COUNT(*) FROM csv WHERE backing_type='local'").fetchone()[0] == 2
    put(hv_conn, hvfix.cluster_state("HV01"), "HV01", now=T0 + 60)
    assert hv_conn.execute("SELECT COUNT(*) FROM csv WHERE backing_type='local'").fetchone()[0] == 0
    assert hv_conn.execute("SELECT COUNT(*) FROM csv").fetchone()[0] == 2                    # only the cluster's own volumes remain


def test_storage_linking_never_turns_a_local_disk_into_a_san_volume(hv_conn):
    put(hv_conn, hvfix.host_volumes("SA01"))
    put(hv_conn, hvfix.env("storage_health", {"pools": [], "virtual_disks": [], "physical_disks": [
        {"disk_id": "{pd-1}", "node_name": "SA01", "friendly_name": "SSD", "serial": "S1", "media_type": "SSD", "bus_type": "SATA", "usage": "Auto-Select",
         "size_bytes": 2 * TB, "health": "Healthy", "operational": "OK", "wear_pct": 5, "temperature_c": 31, "read_errors": 0, "write_errors": 0}], "jobs": []}, "SA01"))
    assert {r["backing_type"] for r in hv_conn.execute("SELECT backing_type FROM csv")} == {"local"}
    assert one(hv_conn, "SELECT host_id, cluster_id FROM physical_disk") == {"host_id": "sa01", "cluster_id": "standalone:sa01"}     # the host's own disk is health-checked too


def test_vms_on_c_and_d_are_not_a_split_storage_finding_but_two_cluster_volumes_still_are(hv_conn):
    put(hv_conn, hvfix.host_volumes("SA01"))
    add_vm(hv_conn, "lab01", r"C:\ProgramData\Microsoft\Windows\Hyper-V", [r"D:\VMs\lab01\lab01.vhdx"])
    add_vm(hv_conn, "two01", r"C:\VMs\two01", [r"C:\VMs\two01\a.vhdx", r"D:\VMs\two01\b.vhdx"])         # config and a disk on C:, another disk on D:
    assert hv_conn.execute("SELECT COUNT(*) FROM v_vm_split_storage").fetchone()[0] == 0
    assert one(hv_conn, "SELECT csv_name FROM v_vm_disk_csv")["csv_name"] == "D:"            # but the VM page can still say which volume the disk is on
    put(hv_conn, hvfix.cluster_state("HV01"), "HV01")
    vid = add_vm(hv_conn, "clu01", hvfix.VOL1 + r"\clu01", [hvfix.VOL2 + r"\clu01\x.vhdx"], node="HV01")
    assert [r["vm_id"] for r in hv_conn.execute("SELECT vm_id FROM v_vm_split_storage")] == [vid]


# ------------------------------------------------------------------ where to look for disk files
def test_the_layout_hyper_v_manager_makes_gives_the_folder_above_the_vms(hv_conn):
    add_vm(hv_conn, "web01", r"D:\VMs\web01", [r"D:\VMs\web01\Virtual Hard Disks\web01.vhdx"])
    add_vm(hv_conn, "db01", r"D:\VMs\db01", [r"D:\VMs\db01\Virtual Hard Disks\db01.vhdx", r"D:\VMs\db01\Virtual Hard Disks\db01-data.vhdx"])
    assert localscan.suggest(hv_conn, "sa01") == [r"D:\VMs"]                               # one folder: it finds a deleted VM's leftover beside them


def test_default_locations_and_odd_layouts(hv_conn):
    add_vm(hv_conn, "def01", r"C:\ProgramData\Microsoft\Windows\Hyper-V", [r"C:\Users\Public\Documents\Hyper-V\Virtual hard disks\def01.vhdx"])
    add_vm(hv_conn, "odd01", r"E:\Stuff\odd01-files", [r"F:\Disks\odd01.vhdx"])
    assert localscan.suggest(hv_conn, "sa01") == [r"C:\ProgramData\Microsoft\Windows\Hyper-V", r"C:\Users\Public\Documents\Hyper-V\Virtual hard disks",
                                                  r"E:\Stuff\odd01-files", r"F:\Disks"]


def test_nothing_that_is_not_a_local_folder_or_that_is_an_os_location_is_suggested(hv_conn):
    add_vm(hv_conn, "pt01", r"\\nas\vms\pt01", ["PhysicalDisk3", r"\\nas\vms\pt01\a.vhdx"])
    add_vm(hv_conn, "sys01", r"C:\Windows\vm", [r"C:\Users\Bob\Documents\sys01.vhdx", r"C:\Program Files\x\y.vhdx"])
    assert localscan.suggest(hv_conn, "sa01") == []


def test_removed_vms_and_other_hosts_do_not_contribute(hv_conn):
    add_vm(hv_conn, "gone01", r"D:\Old\gone01", [r"D:\Old\gone01\a.vhdx"])
    hv_conn.execute("UPDATE vm SET removed_at=?", (T0,))
    add_vm(hv_conn, "other01", r"G:\Elsewhere\other01", [r"G:\Elsewhere\other01\a.vhdx"], node="SA02")
    assert localscan.suggest(hv_conn, "sa01") == []


def test_a_folder_inside_another_is_dropped_and_collapse_is_stable():
    assert localscan.collapse([r"D:\VMs\a", r"D:\VMs", r"d:\vms\b\c", r"E:\X", r"E:\Xylophone"]) == [r"D:\VMs", r"E:\X", r"E:\Xylophone"]
    assert localscan.collapse([r"D:\VMs\\"]) == [r"D:\VMs"]
    assert localscan.collapse([]) == []


def test_the_operators_folders_are_added_per_drive_and_the_system_drive_root_is_never_scanned(hv_conn):
    add_vm(hv_conn, "web01", r"D:\VMs\web01", [r"D:\VMs\web01\Virtual Hard Disks\web01.vhdx"])
    cfg = {"scan_folders": [r"D:\Archive", r"E:\Elsewhere", "C:\\", r"C:\Hyper-V"]}
    assert localscan.folders_for(hv_conn, cfg, "sa01", "D:", False) == [r"D:\Archive", r"D:\VMs"]
    assert localscan.folders_for(hv_conn, cfg, "sa01", "E:", False) == [r"E:\Elsewhere"]
    assert localscan.folders_for(hv_conn, cfg, "sa01", "C:", True) == [r"C:\Hyper-V"]          # C:\ itself is dropped
    assert localscan.folders_for(hv_conn, {"scan_folders": ["D:\\"]}, "sa01", "D:", False) == ["D:\\"]    # a whole DATA drive is the operator's call


# ------------------------------------------------------------------ the folder rule at the transport
def test_folder_scans_are_validated_and_exclusive_of_csv_scans():
    from uapp.plugins.hyperv_dashboard import transport as tp
    assert tp.validate_args("vhd_scan", {"Folder": [r"D:\VMs"]}) == {"Folder": [r"D:\VMs"]}
    for args in ({}, {"Folder": []}, {"Folder": [r"C:\Windows"]}, {"Folder": [r"D:\a\..\b"]}, {"Folder": [r"\\nas\x"]}, {"Folder": "D:\\VMs"}, {"Folder": [5]},
                 {"CsvPath": [hvfix.VOL1], "Folder": [r"D:\VMs"]}, {"CsvPath": ["D:\\"]}, {"Folder": [r"D:\VMs"], "Extra": 1}):
        with pytest.raises(ValueError):
            tp.validate_args("vhd_scan", args)


def test_the_fixture_transport_answers_a_folder_scan_for_just_that_folder(tmp_path):
    from uapp.plugins.hyperv_dashboard import transport as tp
    ft = tp.FixtureTransport(hvfix.write_world(str(tmp_path)))
    env = ft.invoke("SA01", "vhd_scan", {"Folder": [r"D:\VMs"]})
    assert len(env["data"]) == 3 and all(r["csv_path"] == r"D:\VMs" for r in env["data"])
    assert ft.invoke("SA01", "vhd_scan", {"Folder": [r"D:\Other"]})["data"] == []


# ------------------------------------------------------------------ scheduling
def topo(nodes=("SA01",), cluster_of=None, scans=()):
    return Topology(nodes=list(nodes), cluster_of=cluster_of or {}, scans=list(scans))


def warm(s, t, at=0.0):
    for task in s.due(at, t):
        s.done(task, True, at)
    return s


def test_local_volumes_are_polled_only_for_nodes_that_are_not_in_a_cluster():
    t = topo(("HV01", "SA01"), cluster_of={"HV01": "cl"})
    s = warm(Scheduler(IV), t)
    got = {(x.node, x.collector) for x in s.due(100.0, t)}
    assert ("SA01", "host_volumes") in got and ("HV01", "host_volumes") not in got


def test_a_standalone_hosts_folders_become_one_scan_task_with_the_folder_argument():
    t = topo(scans=[("standalone:sa01:D:", "SA01", [r"D:\VMs", r"D:\Archive"])])
    s = warm(Scheduler(IV), t)
    (task,) = [x for x in s.due(5000.0, t) if x.collector == "vhd_scan"]
    assert (task.node, task.target, task.csv, task.lane, task.args) == ("SA01", "standalone:sa01:D:", "standalone:sa01:D:", "slow", {"Folder": [r"D:\VMs", r"D:\Archive"]})


def test_a_changed_folder_list_is_used_by_the_next_scan_without_losing_the_schedule():
    s = warm(Scheduler(IV), topo(scans=[("v", "SA01", [r"D:\VMs"])]))
    s.done([x for x in s.due(5000.0, topo(scans=[("v", "SA01", [r"D:\VMs"])])) if x.collector == "vhd_scan"][0], True, 5000.0)
    (task,) = [x for x in s.due(5000.0 + 3601, topo(scans=[("v", "SA01", [r"D:\VMs", r"D:\New"])])) if x.collector == "vhd_scan"]
    assert task.args == {"Folder": [r"D:\VMs", r"D:\New"]}


def test_no_folders_means_no_scan_and_an_unlisted_node_is_never_asked():
    t = topo(scans=[("a", "SA01", []), ("b", "GHOST", [r"D:\VMs"])])
    s = warm(Scheduler(IV), t)
    assert not [x for x in s.due(5000.0, t) if x.collector == "vhd_scan"]


def test_immediate_mode_includes_the_local_volumes_and_scans():
    t = topo(("HV01", "SA01"), cluster_of={"HV01": "cl"}, scans=[("v", "SA01", [r"D:\VMs"])])
    got = {(x.node, x.collector) for x in Scheduler(IV).due(0.0, t, immediate=True)}
    assert ("SA01", "host_volumes") in got and ("HV01", "host_volumes") not in got and ("SA01", "vhd_scan") in got


# ------------------------------------------------------------------ settings
def test_scan_folders_are_normalised_deduplicated_and_validated():
    assert config.parse_scan_folders("D:\\VMs\\\n d:\\vms \nE:\\\n\nD:\\Archive\\") == [r"D:\VMs", "E:\\", r"D:\Archive"]
    for bad in (r"C:\Windows", r"D:\a\..\b", r"\\nas\vms", "relative\\path", r"C:\Users\Bob"):
        with pytest.raises(ConfigError, match="a folder on a local drive|operating-system|traversal|'\\.\\.'"):
            config.parse_scan_folders(bad)
    with pytest.raises(ConfigError, match="At most"):
        config.parse_scan_folders([f"D:\\f{i}" for i in range(config.MAX_SCAN_FOLDERS + 1)])


def test_a_hand_edited_bad_folder_loses_only_itself(hv_ctx):
    hv_ctx.save_config({"scan_folders": [r"D:\VMs", r"C:\Windows", "nonsense", r"E:\More"]})
    assert config.load(hv_ctx)["scan_folders"] == [r"D:\VMs", r"E:\More"]
    hv_ctx.save_config({"scan_folders": "not a list"})
    assert config.load(hv_ctx)["scan_folders"] == []


def test_the_settings_form_saves_folders_and_reports_a_bad_one():
    f = {"nodes": "SA01", "scan_folders": "D:\\VMs\\\nE:\\Hyper-V", "endpoint": "HvDashCollector", "auth": "ntlm", "ssl": "on", "verify_tls": "on", "username": "u", "ca_pem": ""}
    f.update({k: str(config.DEFAULTS[k]) for k in config.LIMITS})
    cfg, errors = config.from_form(f, dict(config.DEFAULTS))
    assert errors == [] and cfg["scan_folders"] == [r"D:\VMs", r"E:\Hyper-V"]
    f["scan_folders"] = r"D:\ok" + "\n" + r"C:\Windows\System32"
    _cfg, errors = config.from_form(f, dict(config.DEFAULTS))
    assert any("Folders to search" in e and "operating-system location" in e for e in errors)
    assert config.echo(f, dict(config.DEFAULTS))["scan_folders"] == [r"D:\ok", r"C:\Windows\System32"]          # what was typed comes back


# ------------------------------------------------------------------ an existing (version 1) database is upgraded in place
def test_a_version_1_database_gets_the_new_column_and_the_new_view_and_keeps_its_data(hv_ctx):
    db.connect(hv_ctx).close()
    path = db.db_path(hv_ctx)
    raw = sqlite3.connect(path)
    raw.execute("INSERT INTO cluster(cluster_id,name,last_seen) VALUES('c','C',1)")
    raw.execute("INSERT INTO csv(csv_id,cluster_id,name,path,last_seen) VALUES('k','c','K','C:\\ClusterStorage\\K',1)")
    raw.execute("ALTER TABLE csv DROP COLUMN is_system")                                   # what a version-1 database looks like
    raw.execute("PRAGMA user_version = 1")
    raw.commit()
    raw.close()
    conn = db.connect(hv_ctx)
    assert "is_system" in [r[1] for r in conn.execute("PRAGMA table_info(csv)")] and conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    assert one(conn, "SELECT name, is_system FROM csv WHERE csv_id='k'") == {"name": "K", "is_system": 0}
    assert "local" in conn.execute("SELECT sql FROM sqlite_master WHERE name='v_vm_split_storage'").fetchone()[0]       # the view was recreated too
    conn.close()
    db.connect(hv_ctx).close()                                                                  # and doing it again is harmless


# ------------------------------------------------------------------ a single host, from first poll to alerts
@pytest.fixture
def single(hv_ctx, hv_conn, monkeypatch, tmp_path):
    hvhelp.world(monkeypatch, tmp_path)
    cfg = hvhelp.configure(hv_ctx, nodes=["SA01"], finding_hours=0)
    rt = hvhelp.runtime(hv_ctx, hv_conn, cfg)
    assert all(r.ok for r in rt.poll_once())
    return rt, hv_conn, cfg, monkeypatch, tmp_path


def test_one_listed_host_gives_its_vms_its_disks_and_its_disk_findings(single):
    rt, conn, cfg, *_ = single
    t = queries.totals(conn)
    assert (t["hosts"], t["vms"], t["csvs"]) == (1, 1, 2)
    assert [(c["name"], c["is_clustered"], c["hosts_up"]) for c in queries.clusters(conn)] == [("SA01", 0, 1)]
    assert [(v["label"], v["is_system"], v["backing_type"]) for v in queries.csvs(conn)] == [("SA01 C:", 1, "local"), ("SA01 D:", 0, "local")]
    f = queries.findings(conn)
    assert [(c["name"], c["complete"]) for c in f["clusters"]] == [("SA01", True)]
    assert [r["path"] for r in f["orphans"]] == [r"D:\VMs\old-test\old-test.vhdx"] and [r["path"] for r in f["cbt"]] == [r"D:\VMs\old-test\old-test.vhdx.rct"]
    assert [r["csv"] for r in f["orphans"]] == ["SA01 D:"]
    assert one(conn, "SELECT file_id FROM vm_disk")["file_id"].endswith("lab01.vhdx")           # the VM's own disk is recognised, so it is NOT an orphan
    assert [(r["collector"], r["target"]) for r in conn.execute("SELECT collector, target FROM collector_stat WHERE collector='vhd_scan'")] == [("vhd_scan", "standalone:sa01:D:")]


def test_the_orphan_on_a_single_host_raises_an_info_alert_after_its_time_and_names_the_disk(single):
    rt, conn, cfg, *_ = single
    cs = alerts.evaluate(conn, T0 + 100, cfg)
    assert sorted(c.rule for c in cs) == ["orphan_cbt", "orphan_vhd"] and {c.label for c in cs} == {"SA01 D:"}
    assert next(c for c in cs if c.rule == "orphan_vhd").message == "Volume SA01 D: has 1 disk file(s) not attached to any VM (22.0 GB)."     # the space it takes on disk, not its virtual size


@pytest.mark.parametrize("free,severity", [(80 * GB, None), (28 * GB, "warning"), (12 * GB, "critical")])
def test_a_filling_local_disk_alerts_like_a_cluster_volume(single, free, severity):
    rt, conn, cfg, mp, tmp = single
    hvhelp.world(mp, tmp, **{"SA01/host_volumes": hvfix.host_volumes("SA01", free_c=free)})
    rt.poll_once(only={"host_volumes"})
    got = [c for c in alerts.evaluate(conn, T0 + 100, cfg) if c.rule == "csv_space"]
    assert [c.severity for c in got] == ([severity] if severity else [])
    if severity:
        assert got[0].label == "SA01 C:" and got[0].event == "capacity" and "SA01 C: has" in got[0].message


def test_the_single_host_cluster_checks_do_not_misfire(single):
    rt, conn, cfg, *_ = single
    assert not [c for c in alerts.evaluate(conn, T0 + 100, cfg) if c.rule in ("cluster_node", "csv_state", "csv_redirected", "node_unreachable", "collector_failing")]
    assert queries.unlisted_hosts(conn) == []


def test_a_workgroup_host_with_a_disk_whose_folder_is_not_scannable_is_simply_not_scanned(hv_ctx, hv_conn, monkeypatch, tmp_path):
    hvhelp.world(monkeypatch, tmp_path, **{"SA01/vm_inventory": hvfix.env("vm_inventory", [
        {"vm_id": hvfix.VMS["SA01"][0]["vm_id"], "name": "lab01", "config_path": r"C:\Windows\lab01", "checkpoint_count": 0, "primary_ip": None,
         "disks": [hvfix.vdisk(r"C:\Windows\lab01\x.vhdx")], "nics": []}], "SA01")})
    rt = hvhelp.runtime(hv_ctx, hv_conn, hvhelp.configure(hv_ctx, nodes=["SA01"]))
    results = rt.poll_once()
    assert all(r.ok for r in results) and not [r for r in results if r.task.collector == "vhd_scan"]


# ------------------------------------------------------------------ the certificate a workgroup host presents
def _selfsigned(tmp_path, names, ips):
    """What the installer's certificate looks like to a client: self-signed, with DNS and IP subject alternative names and server-auth usage."""
    crt, key = str(tmp_path / "h.crt"), str(tmp_path / "h.key")
    san = ",".join([f"DNS:{n}" for n in names] + [f"IP:{i}" for i in ips])
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", key, "-out", crt, "-days", "30", "-subj", f"/CN={names[0]}",
                    "-addext", f"subjectAltName={san}", "-addext", "extendedKeyUsage=serverAuth"], check=True, capture_output=True)
    return crt, key


class _Tls:
    def __init__(self, crt, key):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port, self.ctx, self.stop = self.sock.getsockname()[1], ctx, False
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                with self.ctx.wrap_socket(c, server_side=True) as t:
                    t.recv(2048)
                    t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except (ssl.SSLError, OSError):
                pass

    def close(self):
        self.stop = True
        self.sock.close()


def test_a_self_signed_host_certificate_pasted_as_the_trusted_ca_is_accepted_for_its_names_and_refused_for_others(hv_ctx, tmp_path):
    """The appliance keeps certificate checking ON and is given the host's own certificate to trust. That works for a name or address in
    the certificate, and not for one that is not: which is why the installer's -DnsName / -IPAddress must match what the appliance uses."""
    import requests
    from uapp.plugins.hyperv_dashboard import transport as tp
    crt, key = _selfsigned(tmp_path, ["hvhost1", "localhost"], ["127.0.0.1"])
    srv = _Tls(crt, key)
    try:
        cfg = dict(config.DEFAULTS, username="u", password="p", ca_pem=open(crt).read())
        verify = tp.Conn.from_config(cfg, tp.write_ca(hv_ctx, cfg["ca_pem"])).verify
        assert verify.endswith("ca.pem")
        assert requests.get(f"https://127.0.0.1:{srv.port}/", verify=verify, timeout=5).text == "ok"                 # by the address in the certificate
        assert requests.get(f"https://localhost:{srv.port}/", verify=verify, timeout=5).text == "ok"                 # by a name in the certificate
        with pytest.raises(requests.exceptions.SSLError):
            requests.get(f"https://127.0.0.1:{srv.port}/", verify=True, timeout=5)                                   # not trusted without it
    finally:
        srv.close()
    crt2, key2 = _selfsigned(tmp_path, ["hvhost2"], [])                                                              # no IP address in it
    srv2 = _Tls(crt2, key2)
    try:
        with pytest.raises(requests.exceptions.SSLError):
            requests.get(f"https://127.0.0.1:{srv2.port}/", verify=crt2, timeout=5)                                  # connecting by IP needs an IP in the certificate
    finally:
        srv2.close()
