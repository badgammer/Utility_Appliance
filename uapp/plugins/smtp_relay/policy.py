"""
Who may use the relay, as whom, and to whom. Pure functions: no network, no database, no clock.

THE THREE QUESTIONS (every one must be answered "yes" before a message is accepted)

1. May this CLIENT relay? Only connections from `allowed_networks`. There is no password: the devices this relay exists
   for (printers, scanners, old applications) cannot do modern authentication, so the network is the credential.
   An empty list allows nobody.

2. May this SENDER be used? The Microsoft 365 app registration the relay shares with the appliance's own alerts can be
   permitted to send as ANY mailbox in the tenant (an unscoped Mail.Send grant). Left alone, anything that can reach the
   relay could then send mail "from" the CEO. So the From address is checked too:
     reject   only `allowed_senders` (and the relay's own mailbox) may be used; anything else is refused.
     rewrite  anything not allowed is sent as the relay's own mailbox instead (the original address is kept in
              Reply-To and X-Original-From), so a device with a fixed or odd From address still gets its mail out.

3. May these RECIPIENTS be mailed? Any, unless `allowed_recipient_domains` is set, in which case only those domains.
"""
import ipaddress


def peer_ip(peer):
    """The ipaddress object for an aiosmtpd session.peer ((ip, port) or a 4-tuple for IPv6), or None if unusable.
    An IPv4 address that arrives mapped into IPv6 (::ffff:10.0.0.5) is treated as the IPv4 address."""
    try:
        ip = ipaddress.ip_address(peer[0] if isinstance(peer, (tuple, list)) else peer)
    except (ValueError, TypeError, IndexError):
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def network_allowed(peer, networks) -> bool:
    ip = peer_ip(peer)
    if ip is None:
        return False
    for n in networks or ():
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            continue
        if ip.version == net.version and ip in net:
            return True
    return False


def is_loopback(peer) -> bool:
    ip = peer_ip(peer)
    return ip is not None and ip.is_loopback


def split_address(addr: str):
    """('local', 'domain') for 'local@domain', lower-cased; (addr, '') if there is no @."""
    addr = (addr or "").strip().strip("<>").lower()
    local, at, domain = addr.rpartition("@")
    return (local, domain) if at else (addr, "")


def sender_allowed(address: str, allowed_senders, own_mailbox: str = "") -> bool:
    """Is `address` an exact entry, in an '@domain' entry, or the relay's own mailbox?"""
    a = (address or "").strip().strip("<>").lower()
    if not a or "@" not in a:
        return False
    if own_mailbox and a == own_mailbox.strip().lower():
        return True
    domain = a.rpartition("@")[2]
    for entry in allowed_senders or ():
        e = entry.strip().lower()
        if e.startswith("@"):
            if domain == e[1:]:
                return True
        elif a == e:
            return True
    return False


def decide_sender(from_address: str, cfg: dict, own_mailbox: str):
    """
    (action, mailbox_to_send_as, reason)
      action 'send'     use from_address as it is (and as the mailbox)
      action 'rewrite'  send as own_mailbox, with the original kept in Reply-To
      action 'reject'   refuse; `reason` says why
    own_mailbox is the default sender (config) or, failing that, the Notifications page's sender mailbox.
    """
    if sender_allowed(from_address, cfg.get("allowed_senders"), own_mailbox):
        return "send", from_address.strip().lower(), ""
    if cfg.get("sender_policy") == "rewrite":
        if not own_mailbox:
            return "reject", "", "The relay has no default sender mailbox to rewrite this message to."
        return "rewrite", own_mailbox.strip().lower(), ""
    return "reject", "", f"The sender address {from_address} is not one this relay may send as."


def recipients_allowed(addresses, allowed_domains) -> tuple:
    """(ok, reason). No allowed_domains means any recipient is fine."""
    if not allowed_domains:
        return True, ""
    allowed = {d.lower().lstrip("@") for d in allowed_domains}
    for a in addresses:
        domain = split_address(a)[1]
        if domain not in allowed:
            return False, f"The recipient domain {domain or '(none)'} is not one this relay delivers to."
    return True, ""
