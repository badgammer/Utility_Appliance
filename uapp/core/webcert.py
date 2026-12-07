"""
The appliance's OWN web UI certificate (/etc/uapp/web-tls/webui.crt + webui.key, the files uapp-web.service
hands to gunicorn).

This is core, not a plugin: the web UI is core. A plugin that can obtain a certificate (pa-acme) installs it
through install() below, and the console can inspect or roll it back (`uappctl webcert ...`).

HOW A NEW CERTIFICATE TAKES EFFECT
    1. install() validates the pair, keeps ONE previous copy (webui.crt.prev / webui.key.prev), replaces the
       two files atomically, and drops a marker file (restart-requested).
    2. uapp-web-restart.path (root) sees the marker and runs libexec/restart-web-after-cert.sh, which restarts
       uapp-web and then PROBES the live HTTPS listener: it must answer, and it must present the certificate
       that is now on disk. (It does not wait for background jobs: they run in uapp-worker.service, so a web
       restart cannot touch them, including the renewal that installed this certificate.)
    3. If it does not, the script runs `uappctl webcert rollback` as the service account, restarts again, and
       raises an alert. A bad certificate therefore cannot leave you locked out of the UI.

Nothing in this module needs root. The web process and the timers (service account) do all the file work; root
only restarts the service. If root runs a function here anyway (the console), files take the owner of the
directory they live in, so the web UI can still read them.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import time

from uapp.core import paths, system, yamlstore

CRT_NAME = "webui.crt"
KEY_NAME = "webui.key"
MARKER_NAME = "restart-requested"
STATUS_NAME = "last-apply.json"
WATCHER_UNIT = "uapp-web-restart.path"
DEFAULT_PORT = 8443


class WebCertError(Exception):
    """Message is safe to show an operator."""


# ------------------------------------------------------------------ paths

def tls_dir() -> str:
    return paths.web_tls_dir()


def cert_path() -> str:
    return os.path.join(tls_dir(), CRT_NAME)


def key_path() -> str:
    return os.path.join(tls_dir(), KEY_NAME)


def prev_paths() -> tuple:
    return cert_path() + ".prev", key_path() + ".prev"


def marker_path() -> str:
    return os.path.join(tls_dir(), MARKER_NAME)


def status_path() -> str:
    return os.path.join(tls_dir(), STATUS_NAME)


def web_port() -> int:
    try:
        return int(os.environ.get("UAPP_WEB_PORT") or DEFAULT_PORT)
    except ValueError:
        return DEFAULT_PORT


# ------------------------------------------------------------------ openssl helpers

def _openssl(args: list, timeout: int = 20) -> tuple:
    try:
        r = subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise WebCertError("openssl is not installed on this appliance.") from exc
    except subprocess.TimeoutExpired as exc:
        raise WebCertError("openssl timed out.") from exc
    return r.returncode, r.stdout, r.stderr


def _parse_openssl_date(value: str) -> datetime.datetime:
    return datetime.datetime.strptime(" ".join(value.split()), "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=datetime.timezone.utc)


def _cn(dn: str) -> str:
    m = re.search(r"(?:^|,)CN=((?:[^,\\]|\\.)+)", dn)
    return m.group(1).replace("\\,", ",") if m else ""


def _org(dn: str) -> str:
    m = re.search(r"(?:^|,)O=((?:[^,\\]|\\.)+)", dn)
    return m.group(1).replace("\\,", ",") if m else ""


def _first_cert_der(path: str) -> bytes:
    with open(path, "r", errors="replace") as f:
        text = f.read()
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S)
    if not m:
        raise WebCertError(f"{path} does not contain a PEM certificate.")
    return base64.b64decode("".join(m.group(1).split()))


def file_fingerprint(path: str) -> str:
    """SHA-256 of the FIRST certificate in a PEM file (the leaf), lowercase hex."""
    return hashlib.sha256(_first_cert_der(path)).hexdigest()


def read_info(path: str = None):
    """Details of the certificate in `path` (default: the live web cert), or None if there is no such file."""
    path = path or cert_path()
    if not os.path.exists(path):
        return None
    rc, out, err = _openssl(["x509", "-in", path, "-noout", "-subject", "-issuer", "-startdate", "-enddate",
                             "-nameopt", "RFC2253"])
    if rc != 0:
        raise WebCertError(f"{path} is not a readable certificate: {(err or out).strip()[:160]}")
    fields = {}
    for line in out.splitlines():
        k, _, v = line.partition("=")
        fields[k.strip()] = v.strip()
    try:
        not_before = _parse_openssl_date(fields["notBefore"])
        not_after = _parse_openssl_date(fields["notAfter"])
    except (KeyError, ValueError) as exc:
        raise WebCertError(f"Could not read the validity dates of {path}.") from exc
    sans = []
    rc2, out2, _ = _openssl(["x509", "-in", path, "-noout", "-ext", "subjectAltName"])
    if rc2 == 0:
        sans = re.findall(r"DNS:([^,\s]+)", out2)
    subject, issuer = fields.get("subject", ""), fields.get("issuer", "")
    now = datetime.datetime.now(datetime.timezone.utc)
    return {
        "path": path, "subject": subject, "subject_cn": _cn(subject), "issuer": issuer,
        "issuer_name": _org(issuer) or _cn(issuer) or issuer, "sans": sans,
        "not_before": not_before, "not_after": not_after,
        "days_left": (not_after - now).total_seconds() / 86400.0,
        "self_signed": bool(subject) and subject == issuer,
        "fingerprint": file_fingerprint(path),
    }


def validate_pair(cert: str, key: str, allow_expired: bool = False) -> dict:
    """Raise WebCertError unless `cert` is a usable certificate and `key` is its UNENCRYPTED private key."""
    for label, p in (("certificate", cert), ("private key", key)):
        if not os.path.isfile(p):
            raise WebCertError(f"The {label} file {p} does not exist.")
    info = read_info(cert)
    if info["days_left"] <= 0 and not allow_expired:
        raise WebCertError(f"The certificate expired on {info['not_after']:%Y-%m-%d}; refusing to install it.")
    # '-passin pass:' makes an encrypted key fail immediately instead of waiting for a prompt forever.
    rc, key_pub, err = _openssl(["pkey", "-in", key, "-pubout", "-passin", "pass:"])
    if rc != 0:
        raise WebCertError("The private key could not be read (it may be passphrase-protected, which the web "
                           f"service cannot use): {err.strip()[:120]}")
    rc, cert_pub, err = _openssl(["x509", "-in", cert, "-noout", "-pubkey"])
    if rc != 0:
        raise WebCertError(f"Could not read the certificate's public key: {err.strip()[:120]}")
    if key_pub.strip() != cert_pub.strip():
        raise WebCertError("The private key does not match the certificate.")
    return info


# ------------------------------------------------------------------ writing

def _write(path: str, data: bytes, mode: int) -> None:
    """Atomic replace, never through a symbolic link, owned like the directory (matters when root runs this)."""
    owner = yamlstore.dir_owner(path)
    tmp = path + ".new"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    yamlstore.adopt(owner, fd=fd)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def record(result: str, detail: str = "") -> None:
    """Remember the outcome of the last attempt to apply a certificate, for the UI and `uappctl webcert status`."""
    try:
        body = json.dumps({"result": result, "detail": detail[:500],
                           "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
        _write(status_path(), body.encode(), 0o644)
    except OSError:
        pass


def last_apply():
    try:
        with open(status_path()) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def request_restart() -> None:
    """Ask the root watcher to restart the web UI (see uapp-web-restart.path)."""
    path = marker_path()
    owner = yamlstore.dir_owner(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o644)
    yamlstore.adopt(owner, fd=fd)
    with os.fdopen(fd, "w") as f:
        f.write(datetime.datetime.now(datetime.timezone.utc).isoformat())


def restart_watcher_active() -> bool:
    return system.unit_active(WATCHER_UNIT)


def install(cert_src: str, key_src: str) -> dict:
    """
    Validate and install a certificate for the web UI, then request a restart.
    Returns {"changed": bool, "info": {...}, "watcher_active": bool}. Raises WebCertError.
    A pair identical to the one already installed changes nothing and does NOT restart the UI.
    """
    info = validate_pair(cert_src, key_src)
    new_cert, new_key = _read(cert_src), _read(key_src)
    os.makedirs(tls_dir(), exist_ok=True)
    cur_cert, cur_key = cert_path(), key_path()
    if os.path.exists(cur_cert) and os.path.exists(cur_key):
        try:
            if _read(cur_cert) == new_cert and _read(cur_key) == new_key:
                return {"changed": False, "info": info, "watcher_active": restart_watcher_active()}
        except OSError:
            pass
        prev_cert, prev_key = prev_paths()
        try:
            validate_pair(cur_cert, cur_key, allow_expired=True)      # only keep a previous pair that works
            _write(prev_key, _read(cur_key), 0o600)
            _write(prev_cert, _read(cur_cert), 0o644)
        except (WebCertError, OSError):
            pass
    try:
        _write(cur_key, new_key, 0o600)           # key first: a cert is never visible without its key
        _write(cur_cert, new_cert, 0o644)
    except OSError as exc:
        raise WebCertError(f"Could not write the web certificate files in {tls_dir()}: {exc}") from exc
    record("pending", f"Installed a certificate for {info['subject_cn'] or 'this host'}; waiting for the web UI restart.")
    try:
        request_restart()
    except OSError as exc:
        raise WebCertError(f"Installed, but could not request the web UI restart: {exc}") from exc
    return {"changed": True, "info": info, "watcher_active": restart_watcher_active()}


def rollback() -> dict:
    """Put the previous certificate back (the current one is kept as *.failed). Does not restart the UI."""
    prev_cert, prev_key = prev_paths()
    if not (os.path.exists(prev_cert) and os.path.exists(prev_key)):
        raise WebCertError("There is no previous web certificate to restore.")
    info = validate_pair(prev_cert, prev_key, allow_expired=True)
    cur_cert, cur_key = cert_path(), key_path()
    try:
        if os.path.exists(cur_cert):
            _write(cur_cert + ".failed", _read(cur_cert), 0o644)
        if os.path.exists(cur_key):
            _write(cur_key + ".failed", _read(cur_key), 0o600)
        _write(cur_key, _read(prev_key), 0o600)
        _write(cur_cert, _read(prev_cert), 0o644)
    except OSError as exc:
        raise WebCertError(f"Could not restore the previous certificate: {exc}") from exc
    record("rolled_back", f"Restored the previous certificate ({info['subject_cn'] or 'unknown subject'}).")
    return info


# ------------------------------------------------------------------ probing the live listener

def probe(host: str = "127.0.0.1", port: int = None, timeout: float = 5.0, expect_file: str = None) -> tuple:
    """(ok, message). A TLS handshake and an HTTP reply must succeed; with expect_file, the certificate served
    must be exactly the one in that file (proves the service loaded the NEW certificate, not a stale one)."""
    port = port or web_port()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw) as tls:
                der = tls.getpeercert(binary_form=True)
                tls.sendall(b"GET /login HTTP/1.0\r\nHost: localhost\r\n\r\n")
                line = tls.recv(64)
    except (OSError, ssl.SSLError) as exc:
        return False, f"{host}:{port} did not complete a TLS handshake: {exc}"
    if not line.startswith(b"HTTP/"):
        return False, f"{host}:{port} completed TLS but did not answer HTTP."
    if expect_file:
        try:
            want = file_fingerprint(expect_file)
        except (OSError, WebCertError) as exc:
            return False, f"Could not read {expect_file} to compare: {exc}"
        if hashlib.sha256(der).hexdigest() != want:
            return False, f"{host}:{port} is serving a different certificate than {expect_file}."
    return True, f"{host}:{port} is up and serving the expected certificate."


def probe_wait(wait: float = 0, **kw) -> tuple:
    """probe(), retried every second for up to `wait` seconds (the service takes a moment to bind)."""
    deadline = time.time() + wait
    while True:
        ok, msg = probe(**kw)
        if ok or time.time() >= deadline:
            return ok, msg
        time.sleep(1)
