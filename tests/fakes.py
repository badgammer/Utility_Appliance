"""Shared test fakes: a tiny in-process SMTP server, a Microsoft Graph stand-in, and helpers."""
import base64
import json
import socket
import ssl
import subprocess
import threading
from email import message_from_bytes

from uapp.core import notifications as n


class Form(dict):
    "Like Flask's request.form for our purposes."
    def getlist(self, key):
        v = self.get(key, [])
        return v if isinstance(v, list) else [v]


def _make_cert(tmp_path, name="smtp", days=30, san=None):
    key, crt = str(tmp_path / f"{name}.key"), str(tmp_path / f"{name}.crt")
    cmd = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
           "-keyout", key, "-out", crt, "-days", str(days), "-subj", f"/CN={name}"]
    if san:
        cmd += ["-addext", "subjectAltName=" + ",".join(f"DNS:{d}" for d in san)]
    subprocess.run(cmd, check=True, capture_output=True)
    return key, crt


class FakeSMTP:
    def __init__(self, tmp_path, implicit_tls=False, user="u", password="p"):
        self.messages, self.logins, self.implicit_tls = [], [], implicit_tls
        self.user, self.password = user, password
        key, crt = _make_cert(tmp_path)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(crt, key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.stop = True
        self.sock.close()

    def _accept(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            if self.implicit_tls:
                conn = self.ctx.wrap_socket(conn, server_side=True)
            f = conn.makefile("rwb", buffering=0)

            def say(line):
                f.write((line + "\r\n").encode())

            say("220 fake ESMTP")
            mail_from, rcpts, authed = None, [], False
            while True:
                line = f.readline().decode(errors="replace").strip()
                if not line:
                    return
                cmd = line.split(" ", 1)[0].upper()
                if cmd in ("EHLO", "HELO"):
                    f.write(b"250-fake\r\n250-AUTH PLAIN\r\n" + (b"250-STARTTLS\r\n" if not isinstance(conn, ssl.SSLSocket) else b"")
                            + b"250 8BITMIME\r\n")
                elif cmd == "STARTTLS":
                    say("220 go ahead")
                    conn = self.ctx.wrap_socket(conn, server_side=True)
                    f = conn.makefile("rwb", buffering=0)
                elif cmd == "AUTH":
                    parts = line.split()
                    _, user, pw = base64.b64decode(parts[2]).decode().split("\0")
                    if (user, pw) == (self.user, self.password):
                        authed = True
                        self.logins.append(user)
                        say("235 ok")
                    else:
                        say("535 5.7.8 bad credentials")
                elif cmd == "MAIL":
                    mail_from = line
                    say("250 ok")
                elif cmd == "RCPT":
                    rcpts.append(line.split(":", 1)[1].strip(" <>"))
                    say("250 ok")
                elif cmd == "DATA":
                    say("354 end with .")
                    data = b""
                    while True:
                        ln = f.readline()
                        if ln in (b".\r\n", b""):
                            break
                        data += ln[1:] if ln.startswith(b"..") else ln
                    self.messages.append((rcpts, message_from_bytes(data), authed))
                    rcpts = []
                    say("250 queued")
                elif cmd == "QUIT":
                    say("221 bye")
                    return
                else:
                    say("250 ok")
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


def _smtp_settings(port, **smtp):
    s = n.default_settings()
    s.update(enabled=True, transport="smtp", from_address="alerts@appliance.test", from_name="ACME",
             recipients=["ops@x.com", "oncall@x.com"], subject_prefix="[ACME]")
    s["smtp"].update(host="127.0.0.1", port=port, security="none", username="", password="", verify_tls=False)
    s["smtp"].update(smtp)
    return s



def _jwt(roles):
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'none'})}.{b64({'roles': roles})}.sig"


class FakeGraph:
    def __init__(self, roles=("Mail.Send",), token_status=200, send_status=202, send_error=None):
        self.roles, self.token_status, self.send_status, self.send_error = roles, token_status, send_status, send_error
        self.calls = []

    def post(self, url, data=None, json=None, headers=None, timeout=None):
        self.calls.append((url, data, json, headers))
        r = type("R", (), {})()
        if "login.microsoftonline.com" in url:
            r.status_code, r.ok = self.token_status, self.token_status == 200
            body = ({"access_token": _jwt(list(self.roles))} if r.ok
                    else {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret.\r\nTrace"})
        else:
            r.status_code, r.ok = self.send_status, self.send_status < 400
            body = self.send_error or {}
        r.json = lambda: body
        r.text = str(body)
        return r


def _m365_settings():
    s = n.default_settings()
    s.update(enabled=True, transport="m365", from_address="acme-alerts@contoso.com", recipients=["ops@x.com"])
    s["m365"].update(tenant_id="tenant-guid", client_id="client-guid", client_secret="shh")
    return s


