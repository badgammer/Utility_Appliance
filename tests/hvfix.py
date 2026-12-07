"""Builders shared by the hyperv-dashboard tests: realistic collector envelopes for a small world.

The world: a two-node Storage Spaces Direct cluster (HV01, HV02) with two volumes, five VMs, a planted ORPHAN disk file, a
planted HIDDEN checkpoint chain, and one standalone host (SA01). Field names and shapes are exactly what the node module
(nodekit/HvDash.Node/HvDash.Node.psm1) emits."""
import json
import os

CLUSTER_ID = "c0ffee00-0000-4000-8000-000000000001"
VOL1 = r"C:\ClusterStorage\VMStorage03"
VOL2 = r"C:\ClusterStorage\Infrastructure_1"
TB = 1024 ** 4
GB = 1024 ** 3
T0 = 1_800_000_000


def env(collector, data, node="HV01", ms=40, at=T0):
    return {"schema": 1, "collector": collector, "node": node, "collected_at": at, "duration_ms": ms, "data": data}


def host_state(name="HV01", cpu=12.0, used_mb=96000, total_mb=262144, state="Up", drain=None):
    return env("host_state", {"name": name, "node_state": state, "drain_status": drain, "uptime_seconds": 864000,
                              "last_boot_time": T0 - 864000, "cpu_pct": cpu, "mem_used_mb": used_mb, "memory_total_mb": total_mb}, name)


def host_info(name="HV01"):
    return env("host_info", {"name": name, "fqdn": f"{name}.corp.example.com", "os_version": "Microsoft Windows Server 2022 Datacenter 10.0.20348",
                             "manufacturer": "Dell Inc.", "model": "PowerEdge R650", "serial": f"SN-{name}", "logical_cpus": 64, "memory_total_mb": 262144,
                             "nics": [{"nic_id": "{aaa-1}", "name": "SLOT 1 Port 1", "description": "Mellanox ConnectX-5", "mac": "AA-BB-CC-00-00-01",
                                       "link_speed_bps": 25_000_000_000, "status": "Up", "is_virtual": 0, "vswitch_name": "ConvergedSwitch"},
                                      {"nic_id": "{aaa-2}", "name": "vEthernet (Mgmt)", "description": "Hyper-V Virtual Ethernet Adapter",
                                       "mac": "AA-BB-CC-00-00-02", "link_speed_bps": 25_000_000_000, "status": "Up", "is_virtual": 1, "vswitch_name": None}]}, name)


def host_volumes(node="HV01", free_c=80 * GB, free_d=1200 * GB):
    """A host's fixed local disks as the node reports them (Win32_LogicalDisk). Names are what the node sends: 'D:' with no backslash."""
    return env("host_volumes", [
        {"volume_id": "C:", "name": "C:", "path": "C:", "label": "OS", "fs_type": "NTFS", "size_bytes": 200 * GB, "free_bytes": free_c, "is_system": 1},
        {"volume_id": "D:", "name": "D:", "path": "D:", "label": "Data", "fs_type": "NTFS", "size_bytes": 2 * TB, "free_bytes": free_d, "is_system": 0}], node)


def vm(vid, name, state="Running", cpu=4.0, mem=8192, demand=6000, clustered=1, cpus=4, heartbeat="OkApplicationsHealthy"):
    return {"vm_id": vid, "name": name, "state": state, "health": "Critical" if "Critical" in state else "OK", "generation": 2, "cpu_count": cpus,
            "cpu_pct": cpu if state == "Running" else 0.0, "memory_assigned_mb": mem if state == "Running" else 0,
            "memory_demand_mb": demand if state == "Running" else 0, "dynamic_memory": 1, "uptime_seconds": 7200 if state == "Running" else 0,
            "integration_state": heartbeat, "is_clustered": clustered, "status": "Operating normally"}


VMS = {
    "HV01": [vm("11111111-0000-0000-0000-000000000001", "web01", cpu=22.5), vm("11111111-0000-0000-0000-000000000002", "db01", cpu=61.0, mem=65536, demand=60000, cpus=16),
             vm("11111111-0000-0000-0000-000000000003", "old01", state="Off")],
    "HV02": [vm("22222222-0000-0000-0000-000000000001", "app01", cpu=8.0), vm("22222222-0000-0000-0000-000000000002", "hidden01", cpu=3.0)],
    "SA01": [vm("33333333-0000-0000-0000-000000000001", "lab01", cpu=2.0, clustered=0)],
}


def vm_state(node="HV01", vms=None):
    return env("vm_state", vms if vms is not None else VMS[node], node)


def vdisk(path, ctrl=0, loc=0):
    return {"controller_type": "SCSI", "controller_number": ctrl, "controller_location": loc, "path": path, "is_pass_through": 0}


def vm_inventory(node="HV01", checkpoints=None):
    checkpoints = checkpoints or {}
    out = []
    for v in VMS[node]:
        base = (VOL1 if v["name"] != "app01" else VOL2) + "\\Hyper-V\\" + v["name"]
        leaf = base + "\\Virtual Hard Disks\\" + v["name"] + (".vhdx" if v["name"] != "hidden01" else "_A1B2.avhdx")
        out.append({"vm_id": v["vm_id"], "name": v["name"], "config_path": base, "checkpoint_count": checkpoints.get(v["name"], 0),
                    "primary_ip": {"web01": "10.0.0.21", "db01": "10.0.0.22", "app01": "10.0.0.31"}.get(v["name"]),
                    "disks": [vdisk(leaf)],
                    "nics": [{"adapter_id": f"Microsoft:{v['vm_id']}\\1", "name": "Network Adapter", "mac": "00155D000001", "vswitch_name": "ConvergedSwitch",
                              "vlan_id": 20, "ip_addresses": ["10.0.0.21"] if v["name"] == "web01" else []}]})
    return env("vm_inventory", out, node)


def cluster_state(node="HV01", states=("Up", "Up"), free1=4 * TB, free2=3 * TB, io2="Direct", csv2_state="Online", group_state="Online"):
    return env("cluster_state", {
        "is_clustered": 1, "cluster_id": CLUSTER_ID, "name": "HV-CL1", "fqdn": "HV-CL1.corp.example.com", "s2d_enabled": 1,
        "nodes": [{"node_id": "1", "name": "HV01", "node_state": states[0], "drain_status": None},
                  {"node_id": "2", "name": "HV02", "node_state": states[1], "drain_status": "NotInitiated" if states[1] == "Up" else None}],
        "vm_groups": [{"name": n, "state": group_state if n == "hidden01" else "Online", "owner_node": "HV01"} for n in ("web01", "db01", "app01", "hidden01")]
                     + [{"name": "old01", "state": "Offline", "owner_node": "HV01"}],
        "csvs": [{"name": "Cluster Virtual Disk (VMStorage03)", "resource_state": "Online", "io_mode": "Direct", "redirected_reason": None,
                  "owner_node": "HV01", "path": VOL1, "size_bytes": 10 * TB, "free_bytes": free1, "fs_type": "CSVFS_ReFS", "maintenance_mode": 0},
                 {"name": "Cluster Virtual Disk (Infrastructure_1)", "resource_state": csv2_state, "io_mode": io2,
                  "redirected_reason": "StorageSpaceRepair" if io2 != "Direct" else None, "owner_node": "HV02", "path": VOL2,
                  "size_bytes": 4 * TB, "free_bytes": free2, "fs_type": "CSVFS_ReFS", "maintenance_mode": 0}]}, node)


def cluster_standalone(node="SA01"):
    return env("cluster_state", {"is_clustered": 0}, node)


def storage_health(node="HV01", disk_health="Healthy", pool_health="Healthy", wear=12):
    pool = {"pool_id": "{pool-1}", "name": "S2D on HV-CL1", "health": pool_health, "operational": "OK", "size_bytes": 40 * TB, "allocated_bytes": 20 * TB}
    return env("storage_health", {
        "pools": [pool],
        "virtual_disks": [{"virtual_disk_id": "{vd-1}", "pool_id": "{pool-1}", "name": "VMStorage03", "resiliency": "Mirror", "copies": 3, "columns": 1,
                           "size_bytes": 10 * TB, "footprint_bytes": 30 * TB, "provisioning": "Fixed", "health": "Healthy", "operational": "OK"},
                          {"virtual_disk_id": "{vd-2}", "pool_id": "{pool-1}", "name": "Infrastructure_1", "resiliency": "Mirror", "copies": 2, "columns": 1,
                           "size_bytes": 4 * TB, "footprint_bytes": 8 * TB, "provisioning": "Fixed", "health": "Healthy", "operational": "OK"}],
        "physical_disks": [{"disk_id": f"{{pd-{n}-{i}}}", "node_name": n, "friendly_name": "SSD", "serial": f"S{n}{i}", "media_type": "SSD", "bus_type": "NVMe",
                            "usage": "Auto-Select", "size_bytes": 2 * TB, "health": disk_health if (n, i) == ("HV02", 1) else "Healthy", "operational": "OK",
                            "wear_pct": wear, "temperature_c": 38, "read_errors": 0, "write_errors": 0} for n in ("HV01", "HV02") for i in (1, 2)],
        "jobs": []}, node)


def vhd_file(path, kind="vhdx", vtype="Dynamic", parent=None, size=100 * GB, fsize=40 * GB, root=VOL1, readable=1):
    return {"csv_path": root, "path": path, "folder": path.rsplit("\\", 1)[0], "file_kind": kind, "vhd_type": vtype, "parent_path": parent,
            "size_bytes": size, "file_size_bytes": fsize, "created_at": T0 - 86400 * 90, "modified_at": T0 - 3600, "is_readable": readable, "read_error": None}


def vhd_scan(root=VOL1, node="HV01"):
    if root == VOL1:
        d = root + "\\Hyper-V\\"
        base = d + "hidden01\\Virtual Hard Disks\\hidden01.vhdx"
        leaf = d + "hidden01\\Virtual Hard Disks\\hidden01_A1B2.avhdx"
        files = [vhd_file(d + "web01\\Virtual Hard Disks\\web01.vhdx"), vhd_file(d + "db01\\Virtual Hard Disks\\db01.vhdx", size=2 * TB, fsize=1 * TB),
                 vhd_file(d + "old01\\Virtual Hard Disks\\old01.vhdx"),
                 vhd_file(base), vhd_file(leaf, "avhdx", "Differencing", parent=base, size=100 * GB, fsize=12 * GB),
                 # planted: an orphan disk, and the change-tracking file of a disk that no longer exists
                 vhd_file(d + "ghost\\Virtual Hard Disks\\ghost.vhdx", size=500 * GB, fsize=480 * GB),
                 vhd_file(d + "ghost\\Virtual Hard Disks\\ghost.vhdx.rct", "rct", None, None, None, 3 * GB)]
        files[-1].update(vhd_type=None, size_bytes=None, is_readable=None)
    else:
        d = root + "\\Hyper-V\\"
        files = [vhd_file(d + "app01\\Virtual Hard Disks\\app01.vhdx", root=root)]
    return env("vhd_scan", files, node)


def sa_scan(node="SA01", with_orphan=True):
    """What a scan of D:\\VMs finds on the standalone host: its VM's disk, and (planted) a deleted VM's leftover disk and change-tracking file."""
    root = r"D:\VMs"
    files = [vhd_file(root + r"\lab01\lab01.vhdx", root=root)]
    if with_orphan:
        files += [vhd_file(root + r"\old-test\old-test.vhdx", size=60 * GB, fsize=22 * GB, root=root)]
        rct = vhd_file(root + r"\old-test\old-test.vhdx.rct", "rct", None, None, None, 1 * GB, root=root)
        rct.update(vhd_type=None, size_bytes=None, is_readable=None)
        files.append(rct)
    return env("vhd_scan", files, node)


NODES = {"HV01": "cluster", "HV02": "cluster", "SA01": "standalone"}


def write_world(root, **over):
    """Write fixture files for every node under `root` (what FixtureTransport reads). `over` maps '<node>/<collector>' to a
    ready-made envelope dict, or to the string 'kind: message' to make that call fail."""
    files = {}
    for n in ("HV01", "HV02"):
        files[f"{n}/host_state"] = host_state(n, cpu=12.0 if n == "HV01" else 30.0)
        files[f"{n}/host_info"] = host_info(n)
        files[f"{n}/host_volumes"] = host_volumes(n)                      # a clustered node reports its local disks too; the appliance ignores them
        files[f"{n}/vm_state"] = vm_state(n)
        files[f"{n}/vm_inventory"] = vm_inventory(n)
        files[f"{n}/cluster_state"] = cluster_state(n)
        files[f"{n}/storage_health"] = storage_health(n)
    files["HV01/vhd_scan"] = {"schema": 1, "collector": "vhd_scan", "node": "HV01", "collected_at": T0, "duration_ms": 900,
                              "data": vhd_scan(VOL1, "HV01")["data"] + vhd_scan(VOL2, "HV01")["data"]}
    files["HV02/vhd_scan"] = dict(files["HV01/vhd_scan"], node="HV02")
    sa = "SA01"
    files[f"{sa}/host_state"] = host_state(sa, cpu=5.0, used_mb=12000, total_mb=65536)
    files[f"{sa}/host_info"] = host_info(sa)
    files[f"{sa}/host_volumes"] = host_volumes(sa)
    files[f"{sa}/vhd_scan"] = sa_scan(sa)
    files[f"{sa}/vm_state"] = vm_state(sa)
    files[f"{sa}/vm_inventory"] = env("vm_inventory", [{"vm_id": VMS[sa][0]["vm_id"], "name": "lab01", "config_path": r"D:\VMs\lab01", "checkpoint_count": 0,
                                                       "primary_ip": "10.1.0.5", "disks": [vdisk(r"D:\VMs\lab01\lab01.vhdx")], "nics": []}], sa)
    files[f"{sa}/cluster_state"] = cluster_standalone(sa)
    files[f"{sa}/storage_health"] = env("storage_health", {"pools": [], "virtual_disks": [], "physical_disks": [], "jobs": []}, sa)
    files.update(over)
    for key, val in files.items():
        node, collector = key.split("/")
        d = os.path.join(root, node.lower())
        os.makedirs(d, exist_ok=True)
        for ext in (".json", ".error"):
            try:
                os.unlink(os.path.join(d, collector + ext))
            except OSError:
                pass
        if isinstance(val, str):
            open(os.path.join(d, collector + ".error"), "w").write(val)
        else:
            open(os.path.join(d, collector + ".json"), "w").write(json.dumps(val))
    return root
