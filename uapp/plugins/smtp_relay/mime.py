"""
Turn what an SMTP client sent into what Microsoft Graph's sendMail will deliver faithfully.

GRAPH TAKES RECIPIENTS FROM THE MESSAGE HEADERS, NOT FROM THE SMTP ENVELOPE. Microsoft's own MIME examples show only the
To and Cc headers being used, and there are reports of a Bcc header in raw MIME not being routed. I could not confirm
that against a live tenant, so this module never relies on a Bcc header. Instead it works out, from the envelope (who
the client asked to deliver to) and the headers (who Graph would deliver to), exactly which COPIES must be sent so that
the right people, and only the right people, get the message:

  envelope recipients E     what the client put in RCPT TO
  header recipients  H      the addresses in the To and Cc headers (what Graph would use)
  visible            V      E and H (named in the headers and in the envelope): one shared copy
  hidden             X      E but not H (a real "Bcc"): one separate copy EACH, addressed to just that person,
                            so nobody learns who else was blind-copied
  extra                     H but not E (named in the headers but the client did not ask for them): NOT delivered.
                            If there are any, the shared copy's To header is rewritten to V and Cc is dropped, so Graph
                            cannot deliver to them either.

Message BODIES and the header lines that are not touched are passed through as the original bytes: nothing is parsed and
re-serialised, so attachments, character sets and signatures survive exactly as sent.
"""
import base64
import email.policy
import email.utils
import re
import time
import uuid
from dataclasses import dataclass, field
from email.parser import BytesHeaderParser

from uapp.plugins.smtp_relay import policy

MAX_HOPS = 30
SUBJECT_KEEP = 200
_NAME_RE = re.compile(rb"^([!-9;-~]+):")


class MessageRejected(Exception):
    """The message must be refused. `code` is the SMTP reply, `text` the explanation sent to the client."""

    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.code, self.text = code, text

    def reply(self) -> str:
        return f"{self.code} {self.text}"


@dataclass
class Copy:
    to: list                 # the addresses this copy delivers to (for the queue display and the failure digest)
    mime: bytes


@dataclass
class Prepared:
    message_id: str
    mailbox: str             # the mailbox Graph sends as (the URL), always the effective From address
    copies: list
    subject: str
    size: int
    rewritten: bool = False
    notes: list = field(default_factory=list)


# ------------------------------------------------------------------ raw header handling

def _split(raw: bytes) -> tuple:
    """(header_block, eol, body). The block excludes the blank line; body starts after it. Tolerates bare LF."""
    for eol in (b"\r\n", b"\n"):
        sep = eol + eol
        i = raw.find(sep)
        if i != -1 and (eol == b"\r\n" or b"\r\n" not in raw[:i + 2]):
            return raw[:i], eol, raw[i + len(sep):]
    # no blank line: headers only (or no headers at all)
    eol = b"\r\n" if b"\r\n" in raw else b"\n"
    return raw.rstrip(b"\r\n"), eol, b""


def _headers(block: bytes, eol: bytes) -> list:
    """[(lowercase name or '', raw bytes including continuation lines)] in original order."""
    out = []
    for line in block.split(eol):
        if line[:1] in (b" ", b"\t") and out:
            out[-1] = (out[-1][0], out[-1][1] + eol + line)
            continue
        m = _NAME_RE.match(line)
        out.append((m.group(1).decode("ascii").lower() if m else "", line))
    return out


def _rebuild(headers: list, eol: bytes, body: bytes) -> bytes:
    # CRLF throughout: Graph and Exchange expect RFC 5322 line endings
    block = eol.join(raw for _name, raw in headers)
    out = block + eol + eol + body
    if eol != b"\r\n":
        out = out.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return out


def _without(headers: list, *names) -> list:
    drop = {n.lower() for n in names}
    return [h for h in headers if h[0] not in drop]


def _first(headers: list, name: str):
    for n, raw in headers:
        if n == name:
            return raw
    return None


def _addresses(parsed, name: str) -> list:
    """Lower-cased addresses from a parsed header (To, Cc, From...). Group syntax and display names are handled by the
    standard library; anything it cannot read yields nothing rather than a guess."""
    out = []
    for value in parsed.get_all(name, []):
        try:
            for a in value.addresses:
                if a.addr_spec:
                    out.append(a.addr_spec.lower())
        except Exception:  # noqa: BLE001 - a malformed header is "no addresses", not a crash
            continue
    return out


def _parse(block: bytes):
    return BytesHeaderParser(policy=email.policy.default).parsebytes(block + b"\r\n")


def _display_name(parsed, name: str) -> str:
    for value in parsed.get_all(name, []):
        try:
            for a in value.addresses:
                return a.display_name or ""
        except Exception:  # noqa: BLE001
            pass
    return ""


def _clean_line(text: str, limit: int = SUBJECT_KEEP) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in str(text))[:limit]


def _header(name: str, value: str) -> tuple:
    value = re.sub(r"[\r\n]+", " ", value)
    return name.lower(), f"{name}: {value}".encode("utf-8", "replace")


# ------------------------------------------------------------------ the main entry point

def prepare(raw: bytes, envelope_from: str, envelope_rcpts: list, cfg: dict, own_mailbox: str, *,
            peer_text: str = "unknown", hostname: str = "relay", tls: bool = False, now: float = None) -> Prepared:
    """
    Validate a message against the policy and build the copies to send. Raises MessageRejected with the SMTP reply to
    give the client. `cfg` is the settings dict (see config.py); `own_mailbox` is the mailbox the relay itself owns.
    """
    now = time.time() if now is None else now
    max_bytes = int(cfg["max_message_mb"]) * 1024 * 1024
    if len(raw) > max_bytes:
        raise MessageRejected(552, f"5.3.4 Message is larger than the {cfg['max_message_mb']} MB this relay accepts.")
    rcpts, seen = [], set()
    for r in envelope_rcpts:
        a = r.strip().strip("<>").lower()
        if a and a not in seen:
            seen.add(a)
            rcpts.append(a)
    if not rcpts:
        raise MessageRejected(554, "5.5.1 No valid recipients.")
    if len(rcpts) > int(cfg["max_recipients"]):
        raise MessageRejected(452, f"4.5.3 Too many recipients (the limit is {cfg['max_recipients']}).")
    ok, why = policy.recipients_allowed(rcpts, cfg.get("allowed_recipient_domains"))
    if not ok:
        raise MessageRejected(550, "5.7.1 " + why)

    block, eol, body = _split(raw)
    if not block.strip():
        raise MessageRejected(554, "5.6.0 The message has no headers.")
    headers = _headers(block, eol)
    if sum(1 for n, _ in headers if n == "received") > MAX_HOPS:
        raise MessageRejected(554, "5.4.6 Too many Received headers: this message looks like it is in a mail loop.")
    parsed = _parse(block)

    froms = _addresses(parsed, "from")
    if len(set(froms)) > 1:
        raise MessageRejected(550, "5.6.0 A message with more than one From address cannot be relayed.")
    notes, rewritten = [], False
    env_from = (envelope_from or "").strip().strip("<>").lower()
    from_address = froms[0] if froms else env_from
    if not from_address:
        raise MessageRejected(550, "5.1.7 The message has no sender (no From header and an empty MAIL FROM).")
    action, mailbox, reason = policy.decide_sender(from_address, cfg, own_mailbox)
    if action == "reject":
        raise MessageRejected(550, "5.7.1 " + reason)

    edits = list(headers)
    if not froms:
        edits = _without(edits, "from") + [_header("From", from_address)]
        notes.append("added a From header from the envelope sender")
    if action == "rewrite":
        rewritten = True
        # A device with no display name is shown by its local part ("scanner"), never by its address: an address inside
        # a display name looks like spoofing to mail filters. The full original address is in Reply-To.
        display = (_display_name(parsed, "from") or from_address.partition("@")[0]).replace("@", " ").replace("<", " ").replace(">", " ")
        edits = _without(edits, "from")
        edits.append(_header("From", email.utils.formataddr((_clean_line(display, 80), mailbox))))
        if _first(edits, "reply-to") is None and from_address != mailbox:
            edits.append(_header("Reply-To", from_address))
        edits.append(_header("X-Original-From", from_address))
        notes.append(f"sent as {mailbox} instead of {from_address}")

    # Nothing the client put in these may reach Graph as an instruction.
    edits = _without(edits, "bcc", "return-path", "x-uapp-relay")
    msg_id = uuid.uuid4().hex
    if _first(edits, "message-id") is None:
        edits.append(_header("Message-ID", f"<{msg_id}@{hostname}>"))
    if _first(edits, "date") is None:
        edits.append(_header("Date", email.utils.formatdate(now, usegmt=True)))
    via = "ESMTPS" if tls else "ESMTP"
    received = _header("Received", f"from {_clean_line(peer_text, 80)} by {_clean_line(hostname, 80)} with {via} "
                                   f"id {msg_id}; {email.utils.formatdate(now, usegmt=True)}")
    edits.insert(0, received)
    edits.append(_header("X-UAPP-Relay", msg_id))

    header_rcpts = list(dict.fromkeys(_addresses(parsed, "to") + _addresses(parsed, "cc")))
    visible = [r for r in rcpts if r in set(header_rcpts)]
    hidden = [r for r in rcpts if r not in set(header_rcpts)]
    extra = [h for h in header_rcpts if h not in set(rcpts)]

    copies = []
    if visible:
        if extra:
            shared = _without(edits, "to", "cc") + [_header("To", ", ".join(visible))]
            notes.append(f"{len(extra)} address(es) in the To/Cc headers were not requested by the client and were not delivered")
        else:
            shared = edits
        copies.append(Copy(visible, _rebuild(shared, eol, body)))
    for h in hidden:
        solo = _without(edits, "to", "cc") + [_header("To", h)]
        copies.append(Copy([h], _rebuild(solo, eol, body)))
    if hidden:
        notes.append(f"{len(hidden)} blind-copied recipient(s) are delivered as separate messages")

    subject = _clean_line(str(parsed.get("subject", "") or ""))
    return Prepared(msg_id, mailbox, copies, subject, len(raw), rewritten, notes)


def graph_body(mime: bytes) -> bytes:
    """The request body Graph's sendMail wants for MIME: the whole message, base64-encoded, as text/plain."""
    return base64.b64encode(mime)


def build_test_message(sender: str, recipient: str, hostname: str, now: float = None) -> bytes:
    """A small plain-text message for the Queue page's "send a test" button and `uappctl run smtp-relay send-test`."""
    now = time.time() if now is None else now
    return (f"From: {sender}\r\nTo: {recipient}\r\nSubject: Test message from the appliance SMTP relay\r\n"
            f"Date: {email.utils.formatdate(now, usegmt=True)}\r\nMessage-ID: <{uuid.uuid4().hex}@{hostname}>\r\n"
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            "If you can read this, the appliance's SMTP relay can deliver mail through Microsoft 365.\r\n").encode()
