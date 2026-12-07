r"""
Where to look for VM disk files on a STANDALONE host.

A cluster has cluster shared volumes, and the node scans each one from its root. A standalone host has no such thing, and
scanning a whole drive is wrong (the system drive is full of files that are none of our business, and a data drive can hold
terabytes that are not VMs). So the appliance works out the folders VMs actually live in, from what the host reported about
its own VMs, and adds any folders the operator named. Each folder is checked against the same rule the node enforces
(model.check_scan_folder), so a wrong guess is refused, never read.

THE GUESS. A VM created in Hyper-V Manager with a chosen location lives at <root>\<VM name>, with its disks in
<root>\<VM name>\Virtual Hard Disks. The folder that finds an ORPHAN (a deleted VM's leftover disk, in a sibling folder) is
<root>, one level up. So:
    VM configuration folder named after the VM        -> its parent
    VM configuration folder named anything else       -> that folder (the default location is C:\ProgramData\Microsoft\Windows\Hyper-V)
    a disk in <root>\<VM name>\Virtual Hard Disks     -> <root>
    any other disk                                    -> the folder it is in
Folders inside another listed folder are dropped (the node scans recursively). The operator's list is added to the guess, and
is the way to widen the search when VM folders sit somewhere the guess misses.
"""
import re

from uapp.plugins.hyperv_dashboard.model import check_scan_folder, folder_drive

_DISK_IN_VM_FOLDER = re.compile(r"^(.*)\\([^\\]+)\\Virtual Hard Disks\\[^\\]+$", re.I)


def _norm(path: str) -> str:
    p = (path or "").strip()
    return p.rstrip("\\") if len(p) > 3 else p


def _parent(path: str) -> str:
    p = _norm(path)
    head = p.rsplit("\\", 1)[0] if "\\" in p else ""
    return head + "\\" if len(head) == 2 else head                        # 'D:' -> 'D:\' (a drive root keeps its backslash)


def _base(path: str) -> str:
    return _norm(path).rsplit("\\", 1)[-1]


def collapse(folders) -> list:
    """Unique, sorted, and without any folder that lies inside another one in the list."""
    uniq = {}
    for f in folders:
        uniq.setdefault(_norm(f).lower(), _norm(f))
    keys = sorted(uniq, key=len)
    kept = []
    for k in keys:
        if not any(k == o or k.startswith(o.rstrip("\\") + "\\") for o in kept):
            kept.append(k)
    return [uniq[k] for k in sorted(kept)]


def suggest(conn, host_id: str) -> list:
    """Folders worth searching on this host, from its VMs' own paths. Only paths that pass the node's rule are returned."""
    found = []
    vms = conn.execute("SELECT vm_id, name, config_path FROM vm WHERE host_id=? AND removed_at IS NULL", (host_id,)).fetchall()
    names = {v["vm_id"]: (v["name"] or "") for v in vms}
    for v in vms:
        cp = _norm(v["config_path"])
        if not cp:
            continue
        found.append(_parent(cp) if _base(cp).lower() == (v["name"] or "").lower() else cp)
    for d in conn.execute("SELECT d.vm_id, d.path FROM vm_disk d JOIN vm v ON v.vm_id=d.vm_id WHERE v.host_id=? AND v.removed_at IS NULL", (host_id,)):
        p = d["path"] or ""
        m = _DISK_IN_VM_FOLDER.match(p)
        if m and m.group(2).lower() == names.get(d["vm_id"], "").lower():
            found.append(m.group(1))
        elif folder_drive(p):
            found.append(_parent(p))
    return collapse(f for f in found if f and not check_scan_folder(_norm(f)))


def folders_for(conn, cfg: dict, host_id: str, drive: str, is_system: bool) -> list:
    """The folders to scan on one local volume (drive is 'D:'): the guess plus the operator's list, limited to that drive.
    A bare drive root is dropped for the system drive."""
    drive = (drive or "").upper()
    pool = [f for f in suggest(conn, host_id) + list(cfg.get("scan_folders") or []) if folder_drive(f) == drive]
    if is_system:
        pool = [f for f in pool if not re.match(r"^[A-Za-z]:\\$", f)]
    return collapse(f for f in pool if not check_scan_folder(f, drive if is_system else None))
