"""Certificates and a real TLS server for the hyperv-dashboard certificate tests. Certificates are minted with `cryptography` so dates, names, key usage and the
issuer can be set exactly (the real cases: an address missing from the certificate, an expired one, a CA-issued one, one without server-auth usage)."""
import datetime
import ipaddress
import socket
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_KEY = None


def _key():
    global _KEY
    if _KEY is None:
        _KEY = rsa.generate_private_key(65537, 2048)
    return _KEY


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


class Made:
    def __init__(self, cert, key):
        self.cert, self.key = cert, key

    @property
    def der(self):
        return self.cert.public_bytes(serialization.Encoding.DER)

    @property
    def pem(self):
        return self.cert.public_bytes(serialization.Encoding.PEM).decode()

    @property
    def key_pem(self):
        return self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()

    def write(self, directory, name="srv"):
        crt, key = directory / f"{name}.crt", directory / f"{name}.key"
        crt.write_text(self.pem)
        key.write_text(self.key_pem)
        return str(crt), str(key)


def make(names=(), ips=(), *, cn=None, days_before=1, days_after=365, eku="server", issuer=None, ca=False, key=None):
    """A certificate. issuer=None: self-signed. issuer=<Made>: issued by that CA. eku: 'server', 'client' or None (no extension)."""
    key = key or _key()
    now = utcnow()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn or (names[0] if names else "hvhost"))])
    signer_key, issuer_name = (key, subject) if issuer is None else (issuer.key, issuer.cert.subject)
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=days_before)).not_valid_after(now + datetime.timedelta(days=days_after)))
    sans = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    if eku == "server":
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    elif eku == "client":
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    return Made(b.sign(signer_key, hashes.SHA256()), key)


def make_ca(cn="Test CA"):
    return make(cn=cn, eku=None, ca=True, key=rsa.generate_private_key(65537, 2048))


class TlsServer:
    """A TLS server on 127.0.0.1 that presents one certificate and answers with a tiny HTTP reply (so requests can use it too)."""
    def __init__(self, crt, key, plain=False):
        self.plain, self.stop_flag = plain, False
        self.ctx = None
        if not plain:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(crt, key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        self.sock.settimeout(0.2)
        while not self.stop_flag:
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                if self.plain:
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    c.close()
                    continue
                with self.ctx.wrap_socket(c, server_side=True) as t:
                    t.recv(2048)
                    t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except (ssl.SSLError, OSError):
                pass

    def close(self):
        self.stop_flag = True
        self.sock.close()


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def damage(pem: str, how: str) -> str:
    """What a certificate looks like after the usual ways of being damaged on the way from a console to a text box."""
    lines = pem.strip().splitlines()
    head, body, tail = lines[0], "".join(lines[1:-1]), lines[-1]
    if how == "crlf":
        return pem.replace("\n", "\r\n")
    if how == "indent":
        return "\n".join("    " + l for l in lines) + "\n"
    if how == "wrap76":
        return "\n".join([head] + [body[i:i + 76] for i in range(0, len(body), 76)] + [tail])
    if how == "wrap20":
        return "\n".join([head] + [body[i:i + 20] for i in range(0, len(body), 20)] + [tail])
    if how == "one_line":
        return head + body + tail
    if how == "spaces_in_body":
        return "\n".join([head] + [" ".join(body[i:i + 8] for i in range(j, min(j + 64, len(body)), 8)) for j in range(0, len(body), 64)] + [tail])
    if how == "prompt_text":
        return "PS C:\\Users\\Administrator> Get-Content .\\hvdash.pem\n" + pem + "\nPS C:\\Users\\Administrator> "
    if how == "no_markers":
        return "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    if how == "leading_trailing_blank":
        return "\n\n  \n" + pem + "\n\n\n"
    raise ValueError(how)
