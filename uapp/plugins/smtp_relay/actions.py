"""Things an operator can do to the relay, shared by the web pages and the console commands."""
import socket

from uapp.core import notifications
from uapp.plugins.smtp_relay import config, mime, spool


def own_mailbox(ctx) -> str:
    cfg = config.load(ctx)
    core = notifications.load_settings()
    own = cfg["default_sender"] or (core.get("from_address") or "").strip().lower()
    return own if config.valid_email(own) else ""


def send_test(ctx, recipient: str) -> tuple:
    """Queue a small message to `recipient`, sent as the relay's own mailbox, straight into the queue (it does not go
    through the SMTP listener, so it works whatever the network rules are). Returns (ok, message)."""
    recipient = (recipient or "").strip().lower()
    if not config.valid_email(recipient):
        return False, "Enter one recipient email address."
    sender = own_mailbox(ctx)
    if not sender:
        return False, ("There is no sender mailbox to send the test from. Set the sender on the Notifications page or a "
                       "default sender in the relay settings.")
    cfg = config.load(ctx)
    host = socket.getfqdn() or "relay"
    try:
        prepared = mime.prepare(mime.build_test_message(sender, recipient, host), sender, [recipient],
                                {**cfg, "allowed_recipient_domains": []}, sender, peer_text="console", hostname=host)
        conn = spool.connect(ctx)
        try:
            ids = spool.enqueue(conn, prepared, sender, "console", cfg["retry_hours"])
        finally:
            conn.close()
    except mime.MessageRejected as exc:
        return False, exc.text
    except spool.SpoolError as exc:
        return False, str(exc)
    return True, f"Test message queued (item #{ids[0]}) from {sender} to {recipient}. The queue shows whether Microsoft accepted it."
