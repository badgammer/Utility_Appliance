"""Builders shared by the smtp-relay tests."""
from uapp.core import notifications as n
from uapp.plugins.smtp_relay import config, mime


def cfg(**over):
    c = {**config.DEFAULTS, "allowed_networks": ["10.0.0.0/8", "127.0.0.0/8"], "allowed_senders": ["@contoso.com"]}
    c.update(over)
    return c


def raw(frm="Scanner <scan@contoso.com>", to="bob@example.org", cc=None, subject="Scan 42", body="hello\r\n", extra="",
        bcc=None, eol="\r\n"):
    lines = []
    if frm is not None:
        lines.append(f"From: {frm}")
    if to is not None:
        lines.append(f"To: {to}")
    if cc:
        lines.append(f"Cc: {cc}")
    if bcc:
        lines.append(f"Bcc: {bcc}")
    if subject is not None:
        lines.append(f"Subject: {subject}")
    if extra:
        lines.append(extra.rstrip("\r\n"))
    return (eol.join(lines) + eol + eol + body.replace("\r\n", eol)).encode()


def prep(data, mail_from="scan@contoso.com", rcpts=("bob@example.org",), own="relay@contoso.com", **c):
    return mime.prepare(data, mail_from, list(rcpts), cfg(**c), own, peer_text="printer1 [10.0.0.5]", hostname="uapp.test",
                        now=1_700_000_000.0)


def save_m365(secret="s3cret", tenant="tenant-guid", client="client-guid", mailbox="relay@contoso.com", url=None):
    """Put the Microsoft 365 app registration on the core Notifications page, as the operator would."""
    s = n.default_settings()
    s.update(from_address=mailbox)
    s["m365"].update(tenant_id=tenant, client_id=client, client_secret=secret)
    n.save_settings(s)
