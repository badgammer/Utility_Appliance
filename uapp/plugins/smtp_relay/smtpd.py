"""
The SMTP listener (aiosmtpd). It does three things and nothing else:

  1. decides, for every command, whether this client may do it (policy.py), and says no with a proper SMTP reply if not;
  2. turns an accepted message into queue items (mime.py) and commits them (spool.py) BEFORE answering "250";
  3. keeps counters and a rate-limited record of refusals for the status page and the log.

It never talks to Microsoft: that is the delivery loop's job. So a Microsoft outage cannot make the listener slow or
unavailable, and a client is never held waiting for Microsoft.

EHLO, NOOP, RSET, QUIT and STARTTLS work for any client (so a monitoring check can see the listener is up). The network
check is made at MAIL FROM: a client outside `allowed_networks` gets "554 5.7.1 Relay access denied" and goes no further.

Settings are read through `runtime()` on every command, so a change saved in the web UI applies to the very next message
without restarting the daemon (and without dropping other clients' connections).
"""
import asyncio
import logging
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

try:
    from aiosmtpd.controller import Controller
except ImportError as exc:                                  # pragma: no cover - exercised by test_relay_fresh_install
    raise ImportError("The Python package aiosmtpd is not installed. It is installed when the plugin is enabled: run "
                      "'sudo uappctl plugin enable smtp-relay' (safe to repeat).") from exc

from uapp.plugins.smtp_relay import config, mime, policy, spool

log = logging.getLogger("smtp-relay")

IDENT = "Utility Appliance SMTP relay"
HARD_SIZE_LIMIT = 26 * 1024 * 1024        # a little over the largest configurable limit; the real limit is checked per message
CONNECTION_TIMEOUT = 120


@dataclass
class Runtime:
    """A snapshot of everything the listener consults. Replaced as a whole (never edited in place), so a command never
    sees half of an old setting and half of a new one."""
    cfg: dict
    own_mailbox: str = ""
    ready: bool = False           # Microsoft 365 credentials and a sender mailbox are configured
    problem: str = ""             # why not, for the 451 reply and the status page


@dataclass
class Counters:
    started: float = field(default_factory=time.time)
    accepted: int = 0
    refused: dict = field(default_factory=dict)         # reason -> count
    last_accepted: float = 0.0
    last_refused: float = 0.0

    def refuse(self, reason: str) -> None:
        self.refused[reason] = self.refused.get(reason, 0) + 1
        self.last_refused = time.time()

    def snapshot(self) -> dict:
        return {"started": self.started, "accepted": self.accepted, "refused": dict(self.refused),
                "last_accepted": self.last_accepted, "last_refused": self.last_refused}


class RefusalLog:
    """A relay on a network that gets scanned would write a log line per refused connection, forever. This records the
    FIRST refusal of each (client, reason) per hour and stays quiet about the rest (they are still counted)."""

    def __init__(self, every: float = 3600.0, limit: int = 2000, clock=time.time):
        self.every, self.limit, self.clock = every, limit, clock
        self._seen = {}

    def should_log(self, ip: str, reason: str) -> bool:
        now = self.clock()
        key = (ip, reason)
        last = self._seen.get(key)
        if last is not None and now - last < self.every:
            return False
        if len(self._seen) >= self.limit:
            self._seen = {k: t for k, t in self._seen.items() if now - t < self.every}
            if len(self._seen) >= self.limit:
                self._seen.clear()
        self._seen[key] = now
        return True


def make_tls_context(cert: str, key: str):
    """A server TLS context for STARTTLS from the appliance's web certificate, or None if there is none to use."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        return ctx
    except (OSError, ssl.SSLError):
        return None


def reload_tls(ctx, cert: str, key: str) -> bool:
    """Load a new certificate into the SAME context: connections that start after this use it, nothing is dropped."""
    try:
        ctx.load_cert_chain(cert, key)
        return True
    except (OSError, ssl.SSLError):
        return False


class RelayHandler:
    def __init__(self, ctx, runtime, counters: Counters = None, refusals: RefusalLog = None, hostname: str = None):
        self.ctx, self.runtime = ctx, runtime                # runtime: a function returning the current Runtime
        self.counters = counters or Counters()
        self.refusals = refusals or RefusalLog()
        self.hostname = hostname or socket.getfqdn() or "relay"
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="relay-spool")
        self._conn = None

    def close(self) -> None:
        def _close():
            if self._conn is not None:
                self._conn.close()
        try:
            self._pool.submit(_close).result(timeout=10)
        except Exception:  # noqa: BLE001
            pass
        self._pool.shutdown(wait=False)

    # ------------------------------------------------------------------ helpers
    def _refuse(self, session, reason: str, detail: str = "") -> None:
        self.counters.refuse(reason)
        ip = str(policy.peer_ip(session.peer) or session.peer)
        if self.refusals.should_log(ip, reason):
            log.warning("refused %s: %s %s", ip, reason, detail)

    def _spool(self):
        """Runs in the single spool thread, which owns the one database connection."""
        if self._conn is None:
            self._conn = spool.connect(self.ctx)
        return self._conn

    async def _run(self, fn, *args):
        return await asyncio.get_running_loop().run_in_executor(self._pool, fn, *args)

    def _has_room(self, incoming: int) -> bool:
        return spool.room(self._spool(), incoming=incoming)

    def _store(self, prepared, envelope_from, peer_text, retry_hours):
        return spool.enqueue(self._spool(), prepared, envelope_from, peer_text, retry_hours)

    # ------------------------------------------------------------------ SMTP commands
    async def handle_MAIL(self, server, session, envelope, address, mail_options):
        rt = self.runtime()
        if not policy.network_allowed(session.peer, rt.cfg["allowed_networks"]):
            self._refuse(session, "network not allowed")
            return "554 5.7.1 Relay access denied"
        if rt.cfg["require_tls"] and session.ssl is None:
            self._refuse(session, "TLS required")
            return "530 5.7.0 Must issue a STARTTLS command first"
        if not rt.ready:
            self._refuse(session, "not configured", rt.problem)
            return "451 4.3.0 The mail relay is not configured yet; try again later"
        limit = int(rt.cfg["max_message_mb"]) * 1024 * 1024
        for opt in mail_options:
            if opt.startswith("SIZE=") and opt[5:].isdigit() and int(opt[5:]) > limit:
                self._refuse(session, "message too large")
                return f"552 5.3.4 Message is larger than the {rt.cfg['max_message_mb']} MB this relay accepts"
        try:
            if not await self._run(self._has_room, 0):
                self._refuse(session, "queue full")
                return "452 4.3.1 The relay queue is full; try again later"
        except Exception:  # noqa: BLE001
            log.exception("queue check failed")
            return "451 4.3.0 Temporary local problem, try again later"
        envelope.mail_from = address
        envelope.mail_options.extend(mail_options)
        return "250 OK"

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        rt = self.runtime()
        if not policy.network_allowed(session.peer, rt.cfg["allowed_networks"]):
            self._refuse(session, "network not allowed")
            return "554 5.7.1 Relay access denied"
        addr = address.strip().lower()
        if not config.valid_email(addr):
            return "553 5.1.3 That recipient address is not valid"
        if len(envelope.rcpt_tos) >= int(rt.cfg["max_recipients"]):
            self._refuse(session, "too many recipients")
            return f"452 4.5.3 Too many recipients (the limit is {rt.cfg['max_recipients']} per message)"
        ok, why = policy.recipients_allowed([addr], rt.cfg["allowed_recipient_domains"])
        if not ok:
            self._refuse(session, "recipient domain not allowed", addr)
            return "550 5.7.1 " + why
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        rt = self.runtime()
        if not policy.network_allowed(session.peer, rt.cfg["allowed_networks"]):
            return "554 5.7.1 Relay access denied"
        raw = envelope.original_content if envelope.original_content is not None else envelope.content
        ip = policy.peer_ip(session.peer)
        peer_text = f"{session.host_name or 'unknown'} [{ip or session.peer}]"
        try:
            prepared = mime.prepare(raw or b"", envelope.mail_from, list(envelope.rcpt_tos), rt.cfg, rt.own_mailbox,
                                    peer_text=peer_text, hostname=self.hostname, tls=session.ssl is not None)
        except mime.MessageRejected as exc:
            self._refuse(session, "message rejected", exc.text)
            return exc.reply()
        try:
            if not await self._run(self._has_room, sum(len(c.mime) for c in prepared.copies)):
                self._refuse(session, "queue full")
                return "452 4.3.1 The relay queue is full; try again later"
            await self._run(self._store, prepared, envelope.mail_from, str(ip or ""), rt.cfg["retry_hours"])
        except Exception:  # noqa: BLE001 - the client must be told to retry, never "accepted"
            log.exception("could not queue a message")
            return "451 4.3.0 Temporary local problem, try again later"
        self.counters.accepted += 1
        self.counters.last_accepted = time.time()
        log.info("accepted %s from %s as %s: %d copy(ies), %d byte(s), \"%s\"%s", prepared.message_id[:12], ip,
                 prepared.mailbox, len(prepared.copies), prepared.size, prepared.subject[:60],
                 f" ({'; '.join(prepared.notes)})" if prepared.notes else "")
        return f"250 2.0.0 OK queued as {prepared.message_id[:12]}"


def start(handler: RelayHandler, bind: str, port: int, tls_context=None) -> Controller:
    """Start the listener in its own thread. Raises OSError (with a useful message) if it cannot listen."""
    ctrl = Controller(handler, hostname=bind, port=port, tls_context=tls_context, require_starttls=False,
                      ident=IDENT, data_size_limit=HARD_SIZE_LIMIT, timeout=CONNECTION_TIMEOUT,
                      server_hostname=handler.hostname)
    ctrl.start()
    return ctrl
