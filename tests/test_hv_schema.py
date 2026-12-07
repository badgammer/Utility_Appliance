"""The dashboard database: the original HvDash schema tests (ported), plus what this plugin added."""
import os
import sqlite3
import threading

import pytest

from uapp.core import plugin_manager as pm
from uapp.plugins.hyperv_dashboard import db

NOW = 1_800_000_000


def test_original_schema_tests_still_hold(hv_conn):
    "The assertions of the original tests/test_schema.py, run against the plugin's (extended) schema."
    q = hv_conn.execute
    q("INSERT INTO cluster(cluster_id,name,last_seen) VALUES('c1','Robinson-HCI',?)", (NOW,))
    q("INSERT INTO host(host_id,cluster_id,name,last_seen) VALUES('h1','c1','RI-HV01',?)", (NOW,))
    q("INSERT INTO csv(csv_id,cluster_id,name,path,last_seen) VALUES('c1:v3','c1','VMStorage03','C:\\ClusterStorage\\VMStorage03',?)", (NOW,))
    q("INSERT INTO csv(csv_id,cluster_id,name,path,last_seen) VALUES('c1:inf','c1','Infrastructure_1','C:\\ClusterStorage\\Infrastructure_1',?)", (NOW,))
    base = r"C:\ClusterStorage\VMStorage03\Hyper-V\IIS\Virtual Hard Disks\IIS.vhdx"
    avhd = base.replace("IIS.vhdx", "IIS_AAA.avhdx")
    q("INSERT INTO vm(vm_id,cluster_id,host_id,name,checkpoint_count,config_path,last_seen) VALUES('vm1','c1','h1','RI-H-IIS',0,?,?)",
      (r"C:\ClusterStorage\Infrastructure_1\Hyper-V\IIS", NOW))
    q("INSERT INTO vm(vm_id,cluster_id,host_id,name,checkpoint_count,config_path,last_seen) VALUES('vm2','c1','h1','CLEAN',0,?,?)",
      (r"C:\ClusterStorage\VMStorage03\Hyper-V\CLEAN", NOW))
    q("INSERT INTO vm_disk(vm_disk_id,vm_id,path,last_seen) VALUES('d1','vm1',?,?)", (avhd, NOW))
    q("INSERT INTO vm_disk(vm_disk_id,vm_id,path,last_seen) VALUES('d2','vm2',?,?)", (r"C:\ClusterStorage\VMStorage03\Hyper-V\CLEAN\c.vhdx", NOW))

    def f(path, kind, vt=None, parent=None):
        q("INSERT INTO vhd_file(file_id,csv_id,path,file_kind,vhd_type,parent_path,last_seen) VALUES(?,?,?,?,?,?,?)", (path.lower(), 'c1:v3', path, kind, vt, parent, NOW))
    f(base, "vhdx", "Dynamic")
    f(avhd, "avhdx", "Differencing", base.upper())
    f(r"C:\ClusterStorage\VMStorage03\Hyper-V\CLEAN\c.vhdx", "vhdx", "Dynamic")
    f(r"C:\ClusterStorage\VMStorage03\Hyper-V\IIS\Virtual Hard Disks\IIS_OLD.avhdx", "avhdx", "Differencing", base)
    f(base + ".rct", "rct")
    f(avhd + ".mrt", "mrt")
    f(r"C:\ClusterStorage\VMStorage03\Hyper-V\IIS\Virtual Hard Disks\IIS_OLD.avhdx.mrt", "mrt")
    rows = lambda sql: [r for r in q(sql)]  # noqa: E731
    assert [r[0] for r in rows("SELECT path FROM v_orphan_vhd")] == [r"C:\ClusterStorage\VMStorage03\Hyper-V\IIS\Virtual Hard Disks\IIS_OLD.avhdx"]
    assert [tuple(r) for r in rows("SELECT vm_id,diff_files FROM v_hidden_chain")] == [("vm1", 1)]
    assert [r[0] for r in rows("SELECT path FROM v_orphan_cbt")] == [r"C:\ClusterStorage\VMStorage03\Hyper-V\IIS\Virtual Hard Disks\IIS_OLD.avhdx.mrt"]
    assert [tuple(r) for r in rows("SELECT vm_id,csv_count FROM v_vm_split_storage")] == [("vm1", 2)]
    assert len(rows("SELECT * FROM v_search WHERE title LIKE 'ri-h-%'")) == 1
    # one open alert per rule+entity
    ins = ("INSERT INTO alert(rule_key,entity_type,entity_id,severity,message,first_seen,last_seen) VALUES('orphan_vhd','vm','vm1','warning',?,?,?)")
    q(ins, ("x", NOW, NOW))
    with pytest.raises(sqlite3.IntegrityError):
        q(ins, ("y", NOW, NOW))
    q("UPDATE alert SET resolved_at=? WHERE rule_key='orphan_vhd'", (NOW,))
    q(ins, ("z", NOW, NOW))


def test_schema_is_applied_once_and_survives_a_second_connection(hv_ctx):
    c1 = db.connect(hv_ctx)
    assert c1.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    c1.execute("INSERT INTO meta (k, v) VALUES ('keep', 'me')")
    c2 = db.connect(hv_ctx)
    assert db.meta_get(c2, "keep") == "me"                          # the second connect did not re-create (and so empty) anything
    assert c2.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    c1.close()
    c2.close()


def test_database_is_private(hv_ctx):
    db.connect(hv_ctx).close()
    assert oct(os.stat(db.db_path(hv_ctx)).st_mode & 0o777) == "0o600"


def test_root_never_opens_the_database(hv_ctx, monkeypatch):
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(db.HvError, match="never opened as root"):
        db.connect(hv_ctx)


def test_links_and_corruption_are_refused_clearly(hv_ctx, tmp_path):
    real = tmp_path / "elsewhere.db"
    real.write_bytes(b"")
    os.symlink(real, db.db_path(hv_ctx))
    with pytest.raises(db.HvError, match="symbolic link"):
        db.connect(hv_ctx)
    os.unlink(db.db_path(hv_ctx))
    open(db.db_path(hv_ctx), "wb").write(b"not a database" * 100)
    with pytest.raises(db.HvError, match="Cannot open the dashboard database"):
        db.connect(hv_ctx)


def test_enabling_the_plugin_as_root_does_not_create_the_database():
    pm.enable("hyperv-dashboard", progress=lambda m: None)
    ctx = pm.context("hyperv-dashboard")
    assert os.path.isdir(ctx.var_dir) and not os.path.exists(db.db_path(ctx))
    pm.upgrade("hyperv-dashboard", progress=lambda m: None)
    assert not os.path.exists(db.db_path(ctx))


def test_two_processes_creating_the_schema_at_once_do_not_fail(hv_ctx):
    errors, start = [], threading.Barrier(6)

    def go():
        try:
            start.wait()
            db.connect(hv_ctx).close()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
    ts = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errors == []


def test_deleting_a_volume_removes_its_files_and_detaches_them_from_vm_disks(hv_conn):
    q = hv_conn.execute
    q("INSERT INTO cluster(cluster_id,name,last_seen) VALUES('c','C',1)")
    q("INSERT INTO host(host_id,cluster_id,name,last_seen) VALUES('h','c','H',1)")
    q("INSERT INTO vm(vm_id,cluster_id,host_id,name,last_seen) VALUES('v','c','h','V',1)")
    q("INSERT INTO csv(csv_id,cluster_id,name,path,last_seen) VALUES('k','c','K','C:\\ClusterStorage\\K',1)")
    q("INSERT INTO vhd_file(file_id,csv_id,path,file_kind,last_seen) VALUES('f','k','C:\\ClusterStorage\\K\\a.vhdx','vhdx',1)")
    q("INSERT INTO vm_disk(vm_disk_id,vm_id,path,file_id,last_seen) VALUES('d','v','C:\\ClusterStorage\\K\\a.vhdx','f',1)")
    q("DELETE FROM csv WHERE csv_id='k'")
    assert q("SELECT COUNT(*) FROM vhd_file").fetchone()[0] == 0
    assert q("SELECT file_id FROM vm_disk").fetchone()[0] is None


def test_heartbeat_round_trip_and_damage(hv_conn):
    assert db.read_heartbeat(hv_conn) is None
    db.write_heartbeat(hv_conn, {"ts": 1.0, "pid": 5})
    assert db.read_heartbeat(hv_conn)["pid"] == 5
    db.meta_set(hv_conn, "daemon", "not json")
    assert db.read_heartbeat(hv_conn) is None
