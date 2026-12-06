"""
Files written by root must end up owned like the directory they live in (the service account's), or the web
UI, which runs as that account, cannot read them. Regression for: `uappctl plugin uninstall` as root left
plugins.yaml root-owned 0600 and the web service crashed on start.
"""
import os

import pytest

from uapp.core import yamlstore


@pytest.fixture
def spy(monkeypatch, tmp_path):
    """Pretend to be root, claim the directory belongs to uid 4242/gid 4343, and record every chown."""
    events = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(yamlstore, "_dir_owner", lambda p: (4242, 4343))
    monkeypatch.setattr(os, "fchown", lambda fd, u, g: events.append(("fchown", os.readlink(f"/proc/self/fd/{fd}"), u, g)))
    monkeypatch.setattr(os, "lchown", lambda p, u, g: events.append(("lchown", p, u, g)))
    real_replace = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (events.append(("replace", b)), real_replace(a, b))[1])
    return events


def test_root_written_file_lock_and_backups_take_the_directory_owner(spy, tmp_path):
    p = str(tmp_path / "plugins.yaml")
    yamlstore.save(p, {"a": 1})
    yamlstore.save(p, {"a": 2})                                   # second save also makes backups/ and a backup copy
    chowned = {e[1] for e in spy if e[0] in ("fchown", "lchown")}
    assert p + ".tmp" in chowned                                  # the data file (as its temp name, before the rename)
    assert p + ".lock" in chowned
    assert str(tmp_path / "backups") in chowned
    assert any("/backups/plugins-" in c for c in chowned)
    assert all(e[2:] == (4242, 4343) for e in spy if e[0] != "replace")
    # ownership is set BEFORE the file becomes visible under its real name
    assert [e[0] for e in spy].index("fchown") < [e[0] for e in spy].index("replace")


def test_non_root_writers_do_not_try_to_chown(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    called = []
    monkeypatch.setattr(os, "fchown", lambda *a: called.append(a))
    monkeypatch.setattr(os, "lchown", lambda *a: called.append(a))
    yamlstore.save(str(tmp_path / "x.yaml"), {"a": 1})
    yamlstore.save(str(tmp_path / "x.yaml"), {"a": 2})
    assert called == []


def test_a_failing_chown_never_blocks_the_save(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    def boom(*a):
        raise PermissionError("nope")
    monkeypatch.setattr(os, "fchown", boom)
    monkeypatch.setattr(os, "lchown", boom)
    p = str(tmp_path / "x.yaml")
    yamlstore.save(p, {"a": 1})
    assert yamlstore.load(p) == {"a": 1}


def test_real_dir_owner_helper():
    st = os.stat(os.path.dirname(os.path.abspath(__file__)))
    assert yamlstore._dir_owner(os.path.join(os.path.dirname(os.path.abspath(__file__)), "f.yaml")) == (st.st_uid, st.st_gid)
