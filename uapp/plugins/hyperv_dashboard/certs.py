r"""
Certificates: cleaning what an operator pastes, looking at what a host actually presents, and saying WHY the appliance does or does not
accept it.

WHY THIS EXISTS. The connection to a node is HTTPS, and the appliance checks the node's certificate. For a host with no certificate
authority behind it (a single host in a workgroup) the installer makes a self-signed certificate and the operator pastes it into the
appliance. When that does not work, the usual causes are all invisible from a single "not trusted" message:
  * the host was listed by an address or a name that is not inside the certificate (the most common),
  * what was pasted was altered on the way (console line wraps, a prompt, indentation, a missing header),
  * what was pasted is not the certificate the host presents (an old one, the wrong host's),
  * the certificate has expired, or is not yet valid.
So instead of guessing, `inspect()` connects, takes the certificate the host presents, and compares it with the names, the dates and
the saved trust, in plain words. `normalize_pem()` makes a pasted certificate survive the usual damage. Neither one sends any
credential: the inspection is a bare TLS handshake that stops before anything is asked of the host.

"TRUST THIS CERTIFICATE" IS PINNING. Accepting a certificate that was fetched over a connection that was not yet verified proves only
that the same certificate is there now. So the report shows the SHA-256 fingerprint (the installer prints the same one on the host),
the operator compares them, and trusting re-fetches and refuses if the fingerprint changed in between. It is offered only for a
SELF-SIGNED certificate that covers the host's name or address and is within its dates: OpenSSL (and so requests) does not accept a
certificate issued by someone else as its own trust anchor, so for that case the issuing CA is what has to be pasted.

`cryptography` (a dependency of pypsrp, which `plugin enable` installs) is used to read certificates. It is imported when needed; without
it the fingerprint and the TLS verdict are still given, only the names and dates are missing.
"""
import base64
import binascii
import datetime
import hashlib
import ipaddress
import re
import socket
import ssl
import time

MAX_CERTS = 10
MAX_PEM_BYTES = 40000
_BLOCK_RE = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)
_B64_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")


class CertError(ValueError):
    """Message is safe to show an operator."""


def _x509():
    try:
        from cryptography import x509
        return x509
    except ImportError:                                           # pragma: no cover - cryptography comes with pypsrp
        return None


def fingerprint(der: bytes) -> str:
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def der_to_pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n-----END CERTIFICATE-----\n"


def pem_to_ders(pem: str) -> list:
    out = []
    for m in _BLOCK_RE.finditer(pem or ""):
        try:
            out.append(base64.b64decode("".join(m.group(1).split()), validate=True))
        except (binascii.Error, ValueError):
            continue
    return out


def _looks_like_a_certificate(der: bytes) -> bool:
    """A DER certificate is a SEQUENCE: 0x30, then a length. If cryptography is present it must also parse."""
    if len(der) < 64 or der[0] != 0x30:
        return False
    x509 = _x509()
    if x509 is None:
        return True
    try:
        x509.load_der_x509_certificate(der)
        return True
    except ValueError:
        return False


# ------------------------------------------------------------------ cleaning what was pasted
def normalize_pem(text: str) -> str:
    """One or more certificates, however they were pasted, as clean PEM; '' for nothing. Raises CertError saying what is wrong.

    Handles: Windows line endings, indentation, a base64 body broken into lines of any length, extra text around the certificate (a
    prompt, a heading), several certificates, and a certificate pasted WITHOUT its BEGIN/END lines. Refuses private keys."""
    raw = str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not raw:
        return ""
    if len(raw.encode("utf-8", "replace")) > MAX_PEM_BYTES:
        raise CertError("The certificate text is too long.")
    if "PRIVATE KEY" in raw:
        raise CertError("That contains a private key. Never paste a private key here: paste only the certificate (-----BEGIN CERTIFICATE-----).")
    bodies = [m.group(1) for m in _BLOCK_RE.finditer(raw)]
    if not bodies:
        if "-----BEGIN" in raw:
            raise CertError("That is not a certificate (it must start -----BEGIN CERTIFICATE-----) or its -----END CERTIFICATE----- line is missing.")
        bodies = [raw]                                           # no markers at all: maybe just the base64, copied without them
    ders = []
    for body in bodies:
        compact = "".join(body.split())
        if not compact:
            raise CertError("A certificate in what you pasted is empty.")
        if not _B64_RE.match(compact):
            odd = sorted({c for c in compact if not re.match(r"[A-Za-z0-9+/=]", c)})[:5]
            raise CertError("The certificate contains characters that are not part of one (" + " ".join(repr(c) for c in odd) + "). Line breaks are fine; something else was "
                            "pasted with it, or the text was altered on the way. Copy the lines from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE----- again, "
                            "or copy the .pem file the installer saved.")
        try:
            der = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            raise CertError("The certificate text is damaged (it is cut short, or a character was lost). Copy it again, all of it.") from None
        if not _looks_like_a_certificate(der):
            raise CertError("That decodes, but it is not an X.509 certificate (it may be cut short, or be something else, such as a key or a request).")
        ders.append(der)
    seen, out = set(), []
    for der in ders:
        fp = fingerprint(der)
        if fp not in seen:
            seen.add(fp)
            out.append(der_to_pem(der))
    if len(out) > MAX_CERTS:
        raise CertError(f"At most {MAX_CERTS} certificates.")
    return "".join(out)


def append_pem(existing: str, new_pem: str) -> str:
    """`existing` plus the certificates of `new_pem` that are not already in it (by fingerprint)."""
    have = {fingerprint(d) for d in pem_to_ders(existing)}
    add = [d for d in pem_to_ders(new_pem) if fingerprint(d) not in have]
    return normalize_pem((existing or "") + "".join(der_to_pem(d) for d in add))


# ------------------------------------------------------------------ reading one
def _utc(cert, name) -> int:
    """A certificate date as epoch seconds. `cryptography` before 42 only has the naive (but UTC) form."""
    v = getattr(cert, name + "_utc", None)
    if v is not None:
        return int(v.timestamp())
    return int(getattr(cert, name).replace(tzinfo=datetime.timezone.utc).timestamp())


def describe(der: bytes) -> dict:
    """What can be said about a certificate. {} when it cannot be read (no `cryptography`, or not a certificate)."""
    x509 = _x509()
    info = {"fingerprint": fingerprint(der)}
    if x509 is None:
        return info
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return info
    dns, ips = [], []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = list(san.get_values_for_type(x509.DNSName))
        ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    server_auth = None
    try:
        from cryptography.x509.oid import ExtendedKeyUsageOID
        server_auth = ExtendedKeyUsageOID.SERVER_AUTH in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        server_auth = None                                       # no EKU at all: allowed for any purpose
    except Exception:  # noqa: BLE001
        server_auth = None
    key = cert.public_key()
    bits = getattr(key, "key_size", None)
    sig = getattr(getattr(cert, "signature_hash_algorithm", None), "name", None)
    info.update(subject=cert.subject.rfc4514_string() or "(empty)", issuer=cert.issuer.rfc4514_string() or "(empty)",
                dns=dns, ips=ips, not_before=_utc(cert, "not_valid_before"), not_after=_utc(cert, "not_valid_after"),
                self_signed=cert.issuer == cert.subject, server_auth=server_auth, key=f"{type(key).__name__.replace('PublicKey', '').strip('_')} {bits}".strip(),
                signature=sig, serial=format(cert.serial_number, "X"))
    return info


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def covers(info: dict, host: str):
    """True / False: do the certificate's names include `host` (an address or a DNS name)? None if the names are unknown."""
    if "dns" not in info:
        return None
    host = (host or "").strip().rstrip(".").lower()
    if _is_ip(host):
        want = ipaddress.ip_address(host)
        return any(ipaddress.ip_address(i) == want for i in info.get("ips", []))
    for name in info.get("dns", []):
        n = name.lower().rstrip(".")
        if n == host:
            return True
        if n.startswith("*.") and host.count(".") >= 1 and host.split(".", 1)[1] == n[2:]:
            return True
    return False


# ------------------------------------------------------------------ talking to the host
def fetch(host: str, port: int, timeout: float = 8.0) -> bytes:
    """The certificate the host presents, as DER. A bare TLS handshake with nothing checked and nothing sent."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise CertError("The host completed the TLS handshake but did not present a certificate.")
    return der


def verify(host: str, port: int, ca_pem: str, timeout: float = 8.0) -> tuple:
    """(ok, reason). Does a TLS connection to `host` verify the way the appliance's real connection does: against ONLY the saved CA
    certificates if there are any, otherwise against the usual public CA bundle (what `requests` uses), with the name or address checked."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        if (ca_pem or "").strip():
            ctx.load_verify_locations(cadata=ca_pem)
        else:
            import certifi
            ctx.load_verify_locations(cafile=certifi.where())
    except (ssl.SSLError, OSError, ImportError) as exc:
        return False, f"The saved certificate could not be loaded: {exc}"
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True, ""
    except ssl.SSLCertVerificationError as exc:
        return False, (exc.verify_message or str(exc)).strip()
    except (ssl.SSLError, OSError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _when(ts) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts)) if ts else "-"


def inspect(host: str, port: int, saved_pem: str, now: float = None, fetch_fn=fetch, verify_fn=verify) -> dict:
    """The full report for one host: what it presents, how that compares with the host's address and with the saved trust, and a list
    of plain-English findings. Never raises: a failure to connect is the report."""
    now = time.time() if now is None else now
    rep = {"host": host, "port": port, "connected": False, "error": "", "findings": [], "can_trust": False, "trusted_now": False}
    try:
        der = fetch_fn(host, port)
    except CertError as exc:
        rep["error"] = str(exc)
        return rep
    except (OSError, ssl.SSLError) as exc:
        rep["error"] = _connect_error(host, port, exc)
        return rep
    info = describe(der)
    rep.update(info)
    rep.update(connected=True, pem=der_to_pem(der))
    saved_fps = {fingerprint(d) for d in pem_to_ders(saved_pem)}
    rep["saved_count"] = len(saved_fps)
    rep["saved_matches"] = info["fingerprint"] in saved_fps if saved_fps else None
    rep["covers_host"] = covers(info, host)
    ok, why = verify_fn(host, port, saved_pem)
    rep["trusted_now"], rep["verify_error"] = ok, why
    expired = bool(info.get("not_after")) and info["not_after"] < now
    early = bool(info.get("not_before")) and info["not_before"] > now
    rep["expired"], rep["not_yet_valid"] = expired, early
    f = rep["findings"]
    if ok:
        f.append("This certificate is accepted: the appliance trusts it and the name or address matches. If a node still fails, the certificate is not the cause.")
    if rep["covers_host"] is False:
        have = ", ".join(info.get("dns", []) + info.get("ips", [])) or "no names at all"
        f.append(f"{host} is not one of the names or addresses in the certificate (it has: {have}). A certificate is only accepted for the names and addresses inside it, "
                 "so trusting it cannot help. Either list the host on the Nodes page by a name that IS in the list, or create the certificate again with the address "
                 "you use: download a new Install-HvDash.ps1 from the Nodes page (it is filled in from the host you listed) and run it again on the host. It replaces "
                 "a certificate it made earlier when the names no longer match. Then trust the new one here.")
    if expired:
        f.append(f"The certificate expired on {_when(info['not_after'])}. Create a new one: download a new Install-HvDash.ps1 from the Nodes page and run it again on the host (it replaces an expired certificate it made).")
    if early:
        f.append(f"The certificate is not valid until {_when(info['not_before'])}. Check the clock on the host and on this appliance.")
    if not ok and saved_fps and not rep["saved_matches"]:
        f.append(f"{len(saved_fps)} certificate(s) are saved, and none of them is the one this host presents. What was pasted is a different certificate "
                 "(an older one, or another host's). Use the button below to trust the one the host presents, or paste the right one.")
    if not ok and not saved_fps and info.get("self_signed"):
        f.append("No certificate is saved on the Nodes page, and this one is self-signed (it is its own authority), so nothing here can vouch for it yet.")
    if info.get("server_auth") is False:
        f.append("The certificate is not marked for server authentication, so clients refuse it for HTTPS. Create it again with the installer.")
    if not ok and why and not f:                                  # nothing above explained it: say what TLS said
        f.append(f"The TLS check said: {why}.")
    rep["can_trust"] = bool(info.get("self_signed") and rep["covers_host"] is not False and not expired and not early and info.get("server_auth") is not False
                            and not (ok and rep["saved_matches"]))
    if info.get("self_signed") is False and not ok:
        f.append("This certificate was issued by another authority (" + info.get("issuer", "?") + "). Trusting the certificate itself does not work for these: paste the "
                 "issuing authority's certificate instead.")
    return rep


def _connect_error(host: str, port: int, exc: Exception) -> str:
    if isinstance(exc, socket.timeout):
        return f"{host} did not answer on port {port} within a few seconds. Is the HTTPS WinRM listener created, and does the host's firewall allow this appliance?"
    if isinstance(exc, ConnectionRefusedError):
        return f"{host} refused the connection on port {port}: nothing is listening there. On the host, check: winrm enumerate winrm/config/listener (look for Transport = HTTPS)."
    if isinstance(exc, socket.gaierror):
        return f"The name {host} does not resolve from this appliance. Use its IP address, or fix DNS."
    if isinstance(exc, ssl.SSLError):
        return f"{host} answered on port {port}, but not with TLS ({exc.reason or exc}). Port 5986 is for HTTPS; plain HTTP is 5985 (untick 'Use HTTPS' to use it)."
    return f"Could not connect to {host} on port {port}: {exc}"
