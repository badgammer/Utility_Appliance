"""
libexec/restart-web-after-cert.sh, the ROOT script that restarts the web UI after a certificate is installed.

The script is run for real (bash). Only the two system commands it depends on are replaced:
  * systemctl  -> a fake whose `restart uapp-web.service` stops the previous "web service" and starts a new one that
                  loads whatever certificate and key are on disk AT THAT MOMENT. A mismatched or corrupt pair makes
                  the start fail, exactly as gunicorn would.
  * runuser    -> runs the command directly (we are not root here)
Everything else (probe, rollback, the status record, the marker, the idle-wait) is the real code.
"""
import os
import shutil
import socket
import stat
import subprocess
import sys
import time

import pytest

from uapp.core import webcert as wc
from certs import make_pair

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "libexec", "restart-web-after-cert.sh")

FAKE_SYSTEMCTL = r'''#!%(py)s
import os, signal, subprocess, sys, time
log = os.environ["FAKE_LOG"]
args = sys.argv[1:]
with open(log, "a") as f:
    locks = [n for r, d, fs in os.walk(os.path.join(os.environ["UAPP_RUN"], "plugins")) for n in fs if n.endswith(".lock")]
    f.write("%%s locks_present=%%d\n" %% (" ".join(args), len(locks)))
if args[:1] == ["restart"]:
    pidfile = os.environ["FAKE_PIDFILE"]
    if os.path.exists(pidfile):
        try:
            os.kill(int(open(pidfile).read()), signal.SIGTERM)
        except OSError:
            pass
        os.unlink(pidfile)
        time.sleep(0.3)
    tls = os.environ["UAPP_WEB_TLS_DIR"]
    server = %(server)r
    p = subprocess.Popen([sys.executable, server, os.path.join(tls, "webui.crt"), os.path.join(tls, "webui.key"),
                          os.environ["UAPP_WEB_PORT"]], start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(pidfile, "w").write(str(p.pid))
'''

SERVER = r'''
import socket, ssl, sys
crt, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(crt, key)             # raises (and the "service" dies) on a mismatched or corrupt pair
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(5)
while True:
    c, _ = s.accept()
    try:
        with ctx.wrap_socket(c, server_side=True) as t:
            t.recv(1024); t.sendall(b"HTTP/1.0 302 Found\r\n\r\n")
    except Exception:
        pass
'''

FAKE_RUNUSER = '#!/bin/sh\nwhile [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"\n'


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def box(tmp_path, monkeypatch):
    root = tmp_path / "uapp-root"
    tls = root / "etc" / "web-tls"
    tls.mkdir(parents=True)
    home = tmp_path / "home"
    (home / "venv" / "bin").mkdir(parents=True)
    py = home / "venv" / "bin" / "python"
    py.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    py.chmod(0o755)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    server = tmp_path / "server.py"
    server.write_text(SERVER)
    (bindir / "systemctl").write_text(FAKE_SYSTEMCTL % {"py": sys.executable, "server": str(server)})
    (bindir / "runuser").write_text(FAKE_RUNUSER)
    for n in ("systemctl", "runuser"):
        (bindir / n).chmod(0o755)
    logdir = root / "log"
    (logdir).mkdir(exist_ok=True)
    (logdir / "uapp.log").write_text("")
    port = free_port()
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", UAPP_HOME=str(home), UAPP_WEB_TLS_DIR=str(tls),
               UAPP_ETC=str(root / "etc"), UAPP_RUN=str(root / "run"), UAPP_LOG_FILE=str(logdir / "uapp.log"),
               UAPP_WEB_PORT=str(port), UAPP_PROBE_WAIT="3", UAPP_RESTART_POLL="0.2", UAPP_RESTART_WAIT_IDLE="3",
               FAKE_LOG=str(tmp_path / "systemctl.log"), FAKE_PIDFILE=str(tmp_path / "web.pid"),
               PYTHONPATH=ROOT, UAPP_ETC_FOR_TEST="1")
    monkeypatch.setenv("UAPP_WEB_TLS_DIR", str(tls))
    monkeypatch.setenv("UAPP_WEB_PORT", str(port))

    class Box:
        pass
    b = Box()
    b.tmp, b.tls, b.env, b.port = tmp_path, tls, env, port
    b.run_dir = root / "run"
    b.systemctl_log = tmp_path / "systemctl.log"
    b.log = logdir / "uapp.log"
    b.pidfile = tmp_path / "web.pid"
    yield b
    if b.pidfile.exists():
        try:
            os.kill(int(b.pidfile.read_text()), 15)
        except OSError:
            pass


def install_live(b, **kw):
    crt, key = make_pair(b.tmp / "live-src", **kw)
    shutil.copy(crt, b.tls / "webui.crt")
    shutil.copy(key, b.tls / "webui.key")


def run_script(b, **extra):
    return subprocess.run(["bash", SCRIPT], env={**b.env, **extra}, capture_output=True, text=True, timeout=90)


def restarts(b):
    return [l for l in b.systemctl_log.read_text().splitlines() if l.startswith("restart")] if b.systemctl_log.exists() else []


def start_old_service(b):
    """Bring up the 'service' as it was before the new certificate (restart once via the fake)."""
    subprocess.run(["systemctl", "restart", "uapp-web.service"], env=b.env, check=True)
    b.systemctl_log.unlink()
    deadline = time.time() + 5
    while time.time() < deadline and not wc.probe(port=b.port, timeout=0.5)[0]:
        time.sleep(0.1)


def new_marker_and_cert(b, **kw):
    crt, key = make_pair(b.tmp / "new-src", **kw)
    from uapp.core import webcert
    res = webcert.install(crt, key)
    assert res["changed"] and (b.tls / "restart-requested").exists()


# ------------------------------------------------------------------ happy path

def test_good_certificate_is_loaded_and_verified(box):
    install_live(box, cn="uapp.local")
    start_old_service(box)
    old_fp = wc.file_fingerprint(str(box.tls / "webui.crt"))
    new_marker_and_cert(box, cn="uapp.corp.example.com", issuer_cn="Test Root")
    r = run_script(box)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "web UI is up and serving the new certificate" in r.stdout
    assert len(restarts(box)) == 1
    assert not (box.tls / "restart-requested").exists()                    # marker consumed
    new_fp = wc.file_fingerprint(str(box.tls / "webui.crt"))
    assert new_fp != old_fp
    assert wc.probe(port=box.port, expect_file=str(box.tls / "webui.crt"))[0]   # the live listener serves the NEW cert
    assert wc.last_apply()["result"] == "ok"
    assert "web-cert: restarting uapp-web.service" in box.log.read_text()  # also written to the appliance log


def test_no_marker_means_no_restart(box):
    install_live(box)
    r = run_script(box)
    assert r.returncode == 0 and "nothing to do" in r.stdout and restarts(box) == []


# ------------------------------------------------------------------ the failure path: automatic rollback

def test_a_certificate_the_service_cannot_load_is_rolled_back(box):
    """Passes validation (a real, matching pair) but the service fails to start with it -> must roll back."""
    install_live(box, cn="uapp.local")
    start_old_service(box)
    old_fp = wc.file_fingerprint(str(box.tls / "webui.crt"))
    new_marker_and_cert(box, cn="new.example.com")
    # Simulate "valid on paper, unusable for the service": corrupt the installed key AFTER install() validated it.
    (box.tls / "webui.key").write_text("-----BEGIN PRIVATE KEY-----\nbm9wZQ==\n-----END PRIVATE KEY-----\n")
    r = run_script(box)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "did not come up with the new certificate; rolling back" in r.stdout
    assert "rolled back: the web UI is serving the previous certificate again" in r.stdout
    assert len(restarts(box)) == 2                                          # restart, then restart after the rollback
    assert wc.file_fingerprint(str(box.tls / "webui.crt")) == old_fp         # the previous certificate is back on disk
    assert wc.probe(port=box.port, expect_file=str(box.tls / "webui.crt"))[0]   # ... and the UI is answering with it
    assert wc.last_apply()["result"] == "rolled_back"


def test_rollback_failure_is_reported_loudly(box):
    install_live(box, cn="uapp.local")
    start_old_service(box)
    new_marker_and_cert(box, cn="new.example.com")
    (box.tls / "webui.key").write_text("garbage")
    for p in box.tls.glob("*.prev"):
        p.unlink()                                                          # nothing to roll back to
    r = run_script(box)
    assert r.returncode == 1
    assert "ROLLBACK DID NOT RESTORE THE WEB UI" in r.stdout and "uappctl webcert status" in r.stdout


def test_rollback_raises_the_alert_event_through_the_service_account(box, tmp_path):
    install_live(box)
    start_old_service(box)
    new_marker_and_cert(box, cn="new.example.com")
    (box.tls / "webui.key").write_text("garbage")
    # Record notify calls by shadowing the uapp CLI's notify with a wrapper python that logs its argv.
    notify_log = tmp_path / "notify.log"
    wrapper = box.tmp / "home" / "venv" / "bin" / "python"
    wrapper.write_text(f'''#!/bin/sh
case "$*" in *"notify event"*) echo "$*" >> "{notify_log}"; exit 0;; esac
exec "{sys.executable}" "$@"
''')
    run_script(box)
    text = notify_log.read_text()
    assert "pa-acme.appliance_cert_rollback" in text and "previous one was restored" in text


# ------------------------------------------------------------------ not killing running jobs

def test_waits_for_running_jobs_before_restarting(box):
    """A UI-started job lives in the web unit's cgroup; restarting under it would kill the renewal mid-run."""
    install_live(box)
    start_old_service(box)
    new_marker_and_cert(box, cn="new.example.com")
    lock_dir = box.run_dir / "plugins" / "pa-acme"
    lock_dir.mkdir(parents=True)
    lock = lock_dir / "renew-ALL.lock"
    lock.write_text("1")
    p = subprocess.Popen(["bash", SCRIPT], env=box.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(1.0)
    assert p.poll() is None and restarts(box) == []                          # still waiting; nothing restarted
    lock.unlink()
    out, _ = p.communicate(timeout=60)
    assert p.returncode == 0, out
    assert "waiting for running jobs" in out
    assert restarts(box) == ["restart uapp-web.service locks_present=0"]     # restarted only after the job finished


def test_a_stale_lock_does_not_block_forever(box):
    install_live(box)
    start_old_service(box)
    new_marker_and_cert(box, cn="new.example.com")
    d = box.run_dir / "plugins" / "pa-acme"
    d.mkdir(parents=True)
    (d / "renew-stale.lock").write_text("999999")
    t0 = time.time()
    r = run_script(box, UAPP_RESTART_WAIT_IDLE="1")
    assert r.returncode == 0 and "restarting anyway" in r.stdout
    assert time.time() - t0 < 30


def test_marker_removed_first_so_a_failure_cannot_loop(box):
    install_live(box)
    start_old_service(box)
    new_marker_and_cert(box, cn="new.example.com")
    (box.tls / "webui.key").write_text("garbage")           # the service cannot start with this: a failing run
    r = run_script(box)
    assert r.returncode == 1                                 # it failed (and rolled back) ...
    assert not (box.tls / "restart-requested").exists()      # ... and cannot retrigger itself: the marker is gone


# ------------------------------------------------------------------ contract with the units / installer

def test_script_is_executable_lf_only_and_runs_python_as_the_service_account():
    text = open(SCRIPT).read()
    assert os.stat(SCRIPT).st_mode & stat.S_IXUSR and "\r" not in text and text.startswith("#!/bin/bash")
    # every call into the appliance's python goes through runuser: root never touches certificate files itself
    for line in text.splitlines():
        if '"$PY"' in line and not line.lstrip().startswith("#"):
            assert "as_svc" in line or "runuser" in line, line
    assert 'runuser -u "$SVC_USER" --' in text


def test_units_match_the_script_and_marker():
    path_unit = open(os.path.join(ROOT, "systemd", "uapp-web-restart.path")).read()
    svc_unit = open(os.path.join(ROOT, "systemd", "uapp-web-restart.service")).read()
    assert f"PathExists=/etc/uapp/web-tls/{wc.MARKER_NAME}" in path_unit
    assert "Unit=uapp-web-restart.service" in path_unit
    assert "ExecStart=/opt/uapp/libexec/restart-web-after-cert.sh" in svc_unit
    assert "User=root" in svc_unit and "Type=oneshot" in svc_unit
    assert wc.WATCHER_UNIT == "uapp-web-restart.path"


def test_installer_installs_and_enables_the_watcher():
    text = open(os.path.join(ROOT, "install.sh")).read()
    assert 'uapp-*.path' in text
    assert "systemctl enable uapp-web.service uapp-web-restart.path" in text
    assert "systemctl start uapp-web-restart.path" in text
