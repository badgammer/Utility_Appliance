"""
A fake Microsoft login endpoint and Microsoft Graph sendMail endpoint, as a REAL HTTP server on 127.0.0.1, so the relay's
Graph client, delivery loop and daemon are exercised over real sockets with nothing mocked in between.

    g = FakeGraph()
    os.environ["UAPP_GRAPH_URL"] = os.environ["UAPP_LOGIN_URL"] = g.url
    g.script = [429, 503, 202]       # answers for the next sendMail calls (then 202 forever)
    g.sent                           # [Sent(mailbox, mime bytes, headers)] for every accepted (202) message
    g.requests                       # every sendMail request, accepted or not
    g.token_requests                 # every token request (the form fields)
"""
import base64
import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote


@dataclass
class Sent:
    mailbox: str
    mime: bytes
    headers: dict = field(default_factory=dict)


class FakeGraph:
    def __init__(self, secret="s3cret", tenant="tenant-guid", client="client-guid"):
        self.secret, self.tenant, self.client = secret, tenant, client
        self.script, self.sent, self.requests, self.token_requests = [], [], [], []
        self.token_mode = "ok"                 # ok | bad_secret | down | slow_ok
        self.token_ttl = 3600
        self.issued = []
        self.deny = {}                         # mailbox -> status, e.g. {"ceo@x.com": 403}
        self.retry_after = "7"
        self.lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body=None, headers=None):
                raw = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                data = self.rfile.read(length)
                path = self.path
                with outer.lock:
                    if path.endswith("/oauth2/v2.0/token"):
                        return self._token(path, data)
                    return self._sendmail(path, data)

            def _token(self, path, data):
                form = {k: v[0] for k, v in parse_qs(data.decode()).items()}
                outer.token_requests.append(form)
                if outer.token_mode == "down":
                    return self._send(503, {"error": "temporarily_unavailable"})
                if (form.get("client_secret") != outer.secret or form.get("client_id") != outer.client
                        or unquote(path.split("/")[1]) != outer.tenant or outer.token_mode == "bad_secret"):
                    return self._send(401, {"error": "invalid_client",
                                            "error_description": "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"})
                token = f"tok-{len(outer.issued) + 1}"
                outer.issued.append(token)
                return self._send(200, {"access_token": token, "token_type": "Bearer", "expires_in": outer.token_ttl})

            def _sendmail(self, path, data):
                prefix, suffix = "/v1.0/users/", "/sendMail"
                mailbox = unquote(path[len(prefix):-len(suffix)]) if path.startswith(prefix) and path.endswith(suffix) else ""
                auth = self.headers.get("Authorization", "")
                req = {"mailbox": mailbox, "auth": auth, "content_type": self.headers.get("Content-Type"), "raw": data}
                outer.requests.append(req)
                if not auth.startswith("Bearer ") or auth[7:] not in outer.issued[-1:]:
                    return self._send(401, {"error": {"code": "InvalidAuthenticationToken", "message": "Access token is invalid."}})
                status = outer.deny.get(mailbox) or (outer.script.pop(0) if outer.script else 202)
                if status == 202:
                    try:
                        mime = base64.b64decode(data, validate=True)
                    except ValueError:
                        return self._send(400, {"error": {"code": "ErrorMimeContentInvalidBase64String",
                                                         "message": "Invalid base64 string for MIME content."}})
                    outer.sent.append(Sent(mailbox, mime, dict(self.headers)))
                    return self._send(202)
                bodies = {401: ("InvalidAuthenticationToken", "Access token has expired."),
                          403: ("ErrorAccessDenied", "Access is denied. Check credentials and try again."),
                          404: ("ErrorInvalidUser", "The requested user is invalid."),
                          400: ("ErrorInvalidRecipients", "At least one recipient is not valid."),
                          413: ("ErrorMessageSizeExceeded", "The message is too large."),
                          429: ("TooManyRequests", "Application is over its MailboxConcurrency limit."),
                          503: ("ServiceUnavailable", "Try again later.")}
                code, msg = bodies.get(status, ("Error", f"status {status}"))
                headers = {"Retry-After": outer.retry_after} if status in (429, 503) else {}
                return self._send(status, {"error": {"code": code, "message": msg}}, headers)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True)
        self.thread.start()

    def credentials(self):
        return {"tenant_id": self.tenant, "client_id": self.client, "client_secret": self.secret}

    def close(self):
        self.server.shutdown()
        self.server.server_close()
