"""
The appliance's own web certificate (uapp.core.webcert): reading, validating, installing, rolling back and
probing. Uses the real openssl binary, real files, and a real TLS listener standing in for gunicorn.
"""
import hashlib
import os
import socket
import ssl
import threading

import pytest

from uapp.core import webcert as wc, system
from certs import make_encrypted_key, make_expired, make_pair


@pytest.fixture
def tls(tmp_path):
    d = tmp_path / "uapp-root" / "etc" / "web-tls"
    d.mkdir(parents=True)
    return d


def put(tls, **kw):
    crt, key = make_pair(tls.parent / "src", **kw)
    return crt, key


def live(tls, **kw):
    """Install a pair directly as the CURRENT web cert (like the installer's self-signed one)."""
    crt, key = make_pair(tls.parent / "live-src", **kw)
    open(wc.cert_path(), "wb").write(open(crt, "rb").read())
    open(wc.key_path(), "wb").write(open(key, "rb").read())
    return wc.read_info()


# ------------------------------------------------------------------ reading

def test_read_info_self_signed_and_issued(tmp_path):
    ss_crt, _ = make_pair(tmp_path, name="ss", cn="uapp.local")
    info = wc.read_info(ss_crt)
    assert info["subject_cn"] == "uapp.local" and info["self_signed"] is True and info["sans"] == ["uapp.local"]
    assert 29 < info["days_left"] < 31 and len(info["fingerprint"]) == 64

    ca_crt, _ = make_pair(tmp_path, name="le", cn="uapp.corp.example.com", issuer_cn="Test Root",
                          san=["uapp.corp.example.com", "alt.corp.example.com"])
    info = wc.read_info(ca_crt)
    assert info["self_signed"] is False and info["issuer_name"] == "Test CA"
    assert info["sans"] == ["uapp.corp.example.com", "alt.corp.example.com"]


def test_read_info_of_a_chain_file_uses_the_leaf(tmp_path):
    leaf, _ = make_pair(tmp_path, name="leaf", cn="leaf.example.com", issuer_cn="Root")
    chain = tmp_path / "fullchain.pem"
    chain.write_text(open(leaf).read() + open(str(tmp_path / "leaf-ca.crt")).read())
    info = wc.read_info(str(chain))
    assert info["subject_cn"] == "leaf.example.com"
    assert info["fingerprint"] == wc.file_fingerprint(leaf)       # first block only


def test_read_info_missing_and_garbage(tmp_path):
    assert wc.read_info(str(tmp_path / "nope.crt")) is None
    bad = tmp_path / "bad.crt"
    bad.write_text("not a certificate")
    with pytest.raises(wc.WebCertError, match="not a readable certificate"):
        wc.read_info(str(bad))
    with pytest.raises(wc.WebCertError, match="does not contain a PEM certificate"):
        wc.file_fingerprint(str(bad))


# ------------------------------------------------------------------ validating

def test_validate_accepts_a_good_pair_rsa_and_ec(tmp_path):
    crt, key = make_pair(tmp_path, name="g")
    assert wc.validate_pair(crt, key)["subject_cn"] == "host.example.com"
    # EC (what certbot issues by default these days)
    ec_key = tmp_path / "ec.key"
    ec_crt = tmp_path / "ec.crt"
    import subprocess
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-keyout", str(ec_key), "-out", str(ec_crt), "-days", "30", "-subj", "/CN=ec.example.com"],
                   check=True, capture_output=True)
    assert wc.validate_pair(str(ec_crt), str(ec_key))["subject_cn"] == "ec.example.com"


def test_validate_rejects_a_mismatched_key(tmp_path):
    crt, _ = make_pair(tmp_path, name="a")
    _, other_key = make_pair(tmp_path, name="b")
    with pytest.raises(wc.WebCertError, match="does not match"):
        wc.validate_pair(crt, other_key)


def test_validate_rejects_expired_unless_allowed(tmp_path):
    crt, key = make_expired(tmp_path)
    with pytest.raises(wc.WebCertError, match="expired on 2024-02-01"):
        wc.validate_pair(crt, key)
    assert wc.validate_pair(crt, key, allow_expired=True)["days_left"] < 0


def test_validate_rejects_a_passphrase_protected_key_without_hanging(tmp_path):
    crt, enc = make_encrypted_key(tmp_path)
    with pytest.raises(wc.WebCertError, match="could not be read"):
        wc.validate_pair(crt, enc)


@pytest.mark.parametrize("which", ["cert", "key"])
def test_validate_missing_files(tmp_path, which):
    crt, key = make_pair(tmp_path)
    args = {"cert": (str(tmp_path / "gone.crt"), key), "key": (crt, str(tmp_path / "gone.key"))}[which]
    with pytest.raises(wc.WebCertError, match="does not exist"):
        wc.validate_pair(*args)


# ------------------------------------------------------------------ installing

def test_install_writes_files_with_right_modes_keeps_previous_and_requests_restart(tls):
    old = live(tls, cn="uapp.local")
    new_crt, new_key = put(tls, cn="uapp.corp.example.com", issuer_cn="Test Root")
    res = wc.install(new_crt, new_key)
    assert res["changed"] is True and res["info"]["subject_cn"] == "uapp.corp.example.com"
    assert wc.read_info()["subject_cn"] == "uapp.corp.example.com"
    assert oct(os.stat(wc.key_path()).st_mode & 0o777) == "0o600"          # the private key is never world-readable
    assert oct(os.stat(wc.cert_path()).st_mode & 0o777) == "0o644"
    prev_crt, prev_key = wc.prev_paths()
    assert wc.read_info(prev_crt)["fingerprint"] == old["fingerprint"]       # exactly one previous generation kept
    assert oct(os.stat(prev_key).st_mode & 0o777) == "0o600"
    assert os.path.exists(wc.marker_path())
    assert wc.last_apply()["result"] == "pending"
    assert not [f for f in os.listdir(tls) if f.endswith(".new")]            # no temp files left behind


def test_install_of_the_same_pair_does_nothing_and_does_not_restart(tls):
    crt, key = put(tls)
    wc.install(crt, key)
    os.unlink(wc.marker_path())
    res = wc.install(crt, key)
    assert res["changed"] is False
    assert not os.path.exists(wc.marker_path())          # a redeploy of an unchanged cert must not bounce the UI


def test_install_refuses_bad_input_and_leaves_the_current_cert_alone(tls, tmp_path):
    before = live(tls)
    crt, _ = put(tls, cn="a.example.com")
    _, other_key = put(tls, name="y", cn="b.example.com")
    with pytest.raises(wc.WebCertError, match="does not match"):
        wc.install(crt, other_key)
    assert wc.read_info()["fingerprint"] == before["fingerprint"]
    assert not os.path.exists(wc.marker_path()) and not os.path.exists(wc.prev_paths()[0])


def test_first_install_with_nothing_to_back_up(tls):
    crt, key = put(tls)
    assert wc.install(crt, key)["changed"] is True
    assert not os.path.exists(wc.prev_paths()[0])


def test_a_damaged_current_pair_is_not_kept_as_the_previous_one(tls):
    live(tls)
    open(wc.key_path(), "w").write("garbage")                 # current cert/key no longer match or parse
    crt, key = put(tls, cn="n.example.com")
    wc.install(crt, key)
    assert not os.path.exists(wc.prev_paths()[0]) or wc.validate_pair(*wc.prev_paths(), allow_expired=True)


def test_install_never_writes_through_a_planted_symlink(tls, tmp_path):
    live(tls)
    victim = tmp_path / "victim.txt"
    victim.write_text("precious")
    os.symlink(victim, wc.key_path() + ".new")                 # attacker plants the temp name
    crt, key = put(tls, cn="z.example.com")
    wc.install(crt, key)
    assert victim.read_text() == "precious"
    assert not os.path.islink(wc.key_path())


def test_files_written_by_root_take_the_directory_owner(tls, monkeypatch):
    """The console runs this as root; the web UI (service account) must still be able to read what it wrote."""
    chowned = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(wc.yamlstore, "dir_owner", lambda p: (4242, 4343))
    monkeypatch.setattr(os, "fchown", lambda fd, u, g: chowned.append((os.readlink(f"/proc/self/fd/{fd}"), u, g)))
    monkeypatch.setattr(os, "lchown", lambda p, u, g: chowned.append((p, u, g)))
    crt, key = put(tls)
    wc.install(crt, key)
    done = {c[0] for c in chowned}
    assert wc.key_path() + ".new" in done and wc.cert_path() + ".new" in done and wc.marker_path() in done
    assert all(c[1:] == (4242, 4343) for c in chowned)


def test_install_reports_whether_the_restart_watcher_is_active(tls, monkeypatch):
    crt, key = put(tls)
    monkeypatch.setattr(system, "unit_active", lambda name: name == wc.WATCHER_UNIT)
    assert wc.install(crt, key)["watcher_active"] is True
    crt2, key2 = put(tls, name="n", cn="n.example.com")
    monkeypatch.setattr(system, "unit_active", lambda name: False)
    assert wc.install(crt2, key2)["watcher_active"] is False


# ------------------------------------------------------------------ rolling back

def test_rollback_restores_the_previous_pair_and_keeps_the_failed_one(tls):
    old = live(tls, cn="uapp.local")
    crt, key = put(tls, cn="new.example.com")
    wc.install(crt, key)
    new_fp = wc.read_info()["fingerprint"]
    info = wc.rollback()
    assert info["fingerprint"] == old["fingerprint"] and wc.read_info()["fingerprint"] == old["fingerprint"]
    assert wc.read_info(wc.cert_path() + ".failed")["fingerprint"] == new_fp      # kept for diagnosis
    assert wc.last_apply()["result"] == "rolled_back"
    wc.validate_pair(wc.cert_path(), wc.key_path())                                # the restored pair is consistent
    assert wc.rollback()["fingerprint"] == old["fingerprint"]                      # repeatable


def test_rollback_without_a_previous_certificate_is_a_clear_error(tls):
    live(tls)
    with pytest.raises(wc.WebCertError, match="no previous web certificate"):
        wc.rollback()


# ------------------------------------------------------------------ status record

def test_last_apply_round_trip_and_tolerates_damage(tls):
    assert wc.last_apply() is None
    wc.record("ok", "x" * 900)
    got = wc.last_apply()
    assert got["result"] == "ok" and len(got["detail"]) == 500 and got["at"].endswith("Z")
    open(wc.status_path(), "w").write("{not json")
    assert wc.last_apply() is None


# ------------------------------------------------------------------ probing a live TLS listener

class TlsServer:
    """Stands in for gunicorn: serves HTTP/1.0 over TLS using the given cert/key."""
    def __init__(self, crt, key):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.ctx, self.stop = ctx, False
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                with self.ctx.wrap_socket(c, server_side=True) as t:
                    t.recv(1024)
                    t.sendall(b"HTTP/1.0 302 Found\r\nLocation: /login\r\n\r\n")
            except (ssl.SSLError, OSError):
                pass

    def close(self):
        self.stop = True
        self.t.join(2)
        self.sock.close()


@pytest.fixture
def server(tmp_path):
    made = []

    def start(**kw):
        crt, key = make_pair(tmp_path / "srv", **kw)
        s = TlsServer(crt, key)
        made.append(s)
        return s, crt
    yield start
    for s in made:
        s.close()


def test_probe_ok_and_checks_the_served_certificate_is_the_expected_one(server, tmp_path):
    s, crt = server()
    ok, msg = wc.probe(port=s.port)
    assert ok and "up" in msg
    assert wc.probe(port=s.port, expect_file=crt)[0] is True
    other, _ = make_pair(tmp_path / "other", name="o", cn="other.example.com")
    ok, msg = wc.probe(port=s.port, expect_file=other)
    assert not ok and "different certificate" in msg                 # a stale cert would be caught here


def test_probe_fails_when_nothing_is_listening_or_it_is_not_https():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    ok, msg = wc.probe(port=port, timeout=1)
    assert not ok and "did not complete a TLS handshake" in msg
    plain = socket.socket()
    plain.bind(("127.0.0.1", 0))
    plain.listen(1)
    threading.Thread(target=lambda: (plain.accept()[0].close()), daemon=True).start()
    ok, _ = wc.probe(port=plain.getsockname()[1], timeout=1)
    assert not ok
    plain.close()


def test_probe_wait_retries_until_the_listener_appears(tmp_path):
    crt, key = make_pair(tmp_path / "late")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    started = []

    def late():
        import time
        time.sleep(1.5)
        started.append(TlsServerOnPort(crt, key, port))
    threading.Thread(target=late, daemon=True).start()
    ok, _ = wc.probe_wait(8, port=port, timeout=1, expect_file=crt)
    assert ok
    started[0].close()


class TlsServerOnPort(TlsServer):
    def __init__(self, crt, key, port):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(5)
        self.port, self.ctx, self.stop = port, ctx, False
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()


def test_web_port_override(monkeypatch):
    assert wc.web_port() == 8443
    monkeypatch.setenv("UAPP_WEB_PORT", "9443")
    assert wc.web_port() == 9443
    monkeypatch.setenv("UAPP_WEB_PORT", "junk")
    assert wc.web_port() == 8443


def test_fingerprint_matches_what_openssl_reports(tmp_path):
    import subprocess
    crt, _ = make_pair(tmp_path)
    out = subprocess.run(["openssl", "x509", "-in", crt, "-noout", "-fingerprint", "-sha256"],
                         capture_output=True, text=True).stdout
    assert out.split("=")[1].strip().replace(":", "").lower() == wc.file_fingerprint(crt)
    assert hashlib.sha256(wc._first_cert_der(crt)).hexdigest() == wc.file_fingerprint(crt)
