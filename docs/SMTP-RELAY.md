# SMTP Relay (`smtp-relay`)

Takes mail from devices that cannot do modern authentication (printers, scanners, copiers, old line-of-business
applications) and delivers it through Microsoft 365. It uses the **same Microsoft 365 app registration** as the
appliance's own alert emails (Notifications page), so there is nothing new to register. Mail is saved to disk **before**
the device is told it was accepted, so a Microsoft outage cannot lose it.

Enable it from the Plugins page (or `sudo uappctl plugin enable smtp-relay`). That installs `aiosmtpd`, writes and starts
`uapp-plugin-smtp-relay-daemon.service`, and opens `25/tcp` in firewalld.

## Read this first: it refuses everyone until you tell it who to trust

An SMTP relay that works out of the box is an open relay. This one does not:

1. **Nobody may relay until you list networks** (Settings > Allowed networks). Devices are identified by their address;
   there is no password, because the devices this exists for cannot send one. `0.0.0.0/0` is refused by name.
2. **The From address is checked.** An unscoped Microsoft 365 `Mail.Send` grant lets the app send as *any* mailbox in the
   tenant; left alone, anything that could reach the relay could send as the CEO. The relay only sends as the addresses
   or domains you list (and its own mailbox). A message from anything else is either **refused** (default) or **sent as
   the relay's mailbox instead** with the original address in `Reply-To` (Settings > "A message from any other address").
3. **Do not expose port 25 to the Internet.** The firewall rule that `enable` adds lets connections reach the daemon; the
   daemon then refuses everyone not on the list, but there is no reason to let the Internet try. Restrict it at the
   network edge, or in firewalld, for example:

   ```
   sudo firewall-cmd --permanent --remove-port=25/tcp
   sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="10.0.5.0/24" port port="25" protocol="tcp" accept'
   sudo firewall-cmd --reload
   ```

   `plugin enable` and `plugin upgrade` add the open-port rule again, so re-apply this after either.
4. For defence in depth, scope the app to the mailboxes it should send as with Exchange Online **RBAC for Applications**
   (see docs/NOTIFICATIONS.md). Then even a mistake in the allowed-senders list cannot send as anyone else.

## Setting it up

1. **Notifications page:** enter the Microsoft 365 tenant ID, client ID, client secret and the sender mailbox (the same ones
   the alert emails use). The relay does not need the alert transport set to Microsoft 365, only these fields filled in.
2. **Mail relay > Settings:** list the networks your devices are on, and the sender addresses or `@domains` they use.
3. **Every sender address must be a real mailbox** (a shared mailbox is fine and needs no licence) that the app may send
   as. A message from an address that is not a mailbox fails with "mailbox not found".
4. **Mail relay > Overview > Send a test message** to confirm Microsoft accepts it.
5. Point the device at the appliance's hostname, **port 25**, no authentication, no encryption (or STARTTLS if it can; the
   relay offers it using the appliance's web certificate when one is installed, see "A trusted certificate for the
   appliance itself" in the README). Use one of the allowed sender addresses as the device's From address.

Test from any machine on an allowed network:

```
curl -v smtp://uapp.corp.example.com:25 --mail-from scan@example.com --mail-rcpt you@example.org -T message.txt
```

where `message.txt` starts with `From: scan@example.com`, `To: you@example.org`, `Subject: test`, a blank line, then text.

## What the relay does with a message

| Step | What happens |
|---|---|
| Connect | Anyone may connect and say `EHLO` (so a monitoring check can see it is up). |
| `MAIL FROM` | A client outside the allowed networks gets `554 5.7.1 Relay access denied`. If `Require STARTTLS` is on, a client that has not started TLS gets `530`. If the Microsoft 365 credentials are not set, `451` (the device keeps the mail and retries). |
| `RCPT TO` | Too many recipients is `452`; a recipient outside the allowed domains (if set) is `550`. |
| After `DATA` | The From address is checked against the sender policy (`550` if refused). The message is built into one or more Graph requests, committed to the queue, **and only then** acknowledged with `250 OK queued as <id>`. If it cannot be saved, the client gets `451` and keeps its copy. |
| Delivery | A separate loop sends queued items to Microsoft one at a time. The device is never made to wait for Microsoft. |

### Who actually receives it

Microsoft Graph takes the recipients from the message's **To and Cc headers**, not from the SMTP envelope, and I could not
confirm how it treats a `Bcc:` header in raw MIME (a support thread reports it being ignored), so the relay never relies on
one. It works out from the envelope and the headers which copies to send:

* people named in both the headers and the envelope share **one copy**, headers untouched;
* a **blind-copied** recipient (in the envelope but not the headers) gets a **separate copy addressed only to them**, so nobody
  learns who else was blind-copied. Each costs one request, so a message blind-copied to 20 people is 21 requests;
* an address in the headers that the client did **not** ask for is **not delivered to**: the shared copy's To header is
  rewritten to the requested recipients and Cc is dropped.

Bodies, attachments and character sets are passed through as the original bytes; only the headers listed here are touched
(a `Received` header is added, `Message-ID`/`Date` are added if missing, `Bcc`/`Return-Path` are removed).

## When Microsoft cannot take a message

| Microsoft's answer | The relay |
|---|---|
| 429 (throttled), 5xx, a timeout, no connection | **Retries** after 1 min, 5 min, 15 min, 1 h, 4 h, then every 12 h (longer if `Retry-After` says so), for `Keep trying` hours (default 48). The whole loop also pauses briefly, so it does not hammer a service that is already refusing. |
| 403 (the app may not send as that mailbox), 404 (no such mailbox), 400 or 413 (bad or too large) | **Fails** the message at once. It is kept on the appliance and reported. |
| The app's own credentials rejected (bad or **expired client secret**, app deleted) | **Holds** every message, does not use up their tries, retries every two minutes, and raises one alert. Fix the secret on the Notifications page and held mail is sent **immediately**; no restart is needed. |

The client secret expiring is the most likely way this stops working one day. There is an alert for it.

## Alerts

All three go through the appliance's one email sender (Notifications page) and can be switched off there.

| Alert | When |
|---|---|
| `smtp-relay.delivery_failed` | Messages could not be delivered. **One summary email** listing up to 20, not one per message. If it cannot be sent (mail is down), the failures stay owed and go out later. |
| `smtp-relay.credentials_rejected` | Microsoft rejected the app's credentials. At most every 6 hours. |
| `smtp-relay.queue_backlog` | A message has been waiting 30 minutes or more (and credentials are not the reason). At most every 6 hours. |

## Limits and things to know

* **Microsoft's limits.** One mailbox can send **30 messages a minute** and **10,000 recipients a day**, and Graph allows **4
  concurrent requests** for one app and mailbox ([sending limits](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-sending-limits-troubleshoot),
  [Graph throttling](https://learn.microsoft.com/en-us/graph/throttling-limits)). The relay sends one at a time and defaults to
  20 a minute because the appliance's own alert emails use the same mailbox. A large burst (a scanner emptying a folder) is
  queued and trickles out; it is not rejected.
* **Sent Items.** Sending MIME through Graph saves each message in the sending mailbox's Sent Items
  ([documented](https://learn.microsoft.com/en-us/graph/api/user-sendmail)); there is no option to turn that off for MIME. A busy
  relay mailbox will accumulate sent mail. Put a retention policy on it that deletes old Sent Items.
* **Message size.** The default is 10 MB (up to 25 MB). I could not find a documented request-size limit for the MIME
  `sendMail` call; if Microsoft refuses a large message it fails as "permanent" with Microsoft's own error, and the message stays in the
  queue for you to see. Base64 adds about a third to the size of the request.
* **IPv4 only.** The listener binds `0.0.0.0`; the allow-list itself understands IPv6 addresses.
* **No SMTP authentication.** There is no username and password, only the network allow-list. A device on an allowed network
  can send as any allowed sender. If you need per-device credentials, this is not that.
* **No bounce messages.** A failed message is reported to you, never mailed back to the sender: a relay that bounces to forged
  senders is a backscatter source.
* **The queue is on one disk.** Up to 5,000 waiting messages or 512 MB; beyond that the relay answers `452` and devices retry. Sent
  and failed records are kept 14 days (Settings), and a message body is dropped as soon as it is sent.
* **Sending twice (rarely).** If the daemon is killed after Microsoft accepted a message but before that was recorded, it is
  sent again on restart. The relay errs on the side of delivering.

## Operating it

```
sudo uappctl run smtp-relay status             # daemon, queue, allowed networks, counters
sudo uappctl run smtp-relay queue [--state failed] [-n 100]
sudo uappctl run smtp-relay retry <id>         # or: retry --failed
sudo uappctl run smtp-relay delete <id>
sudo uappctl run smtp-relay send-test you@example.org
sudo systemctl status uapp-plugin-smtp-relay-daemon
sudo journalctl -u uapp-plugin-smtp-relay-daemon -n 50
```

| What | Where |
|---|---|
| Queue and records | `/var/lib/uapp/plugins/smtp-relay/relay.db` (SQLite, 0600, owned by `uapp`) |
| Settings | `/etc/uapp/plugins/smtp-relay/config.yaml` |
| Daemon log | Logs page > smtp-relay (`/var/log/uapp/plugins/smtp-relay.log`) and the journal. One line per accepted message and per failure; repeated refusals from one client are logged once an hour and counted. |

Changes to Settings and to the Microsoft 365 credentials apply to the running daemon within a second; nobody is
disconnected. A renewed web certificate is picked up for STARTTLS the same way. Upgrading the plugin restarts the daemon (mail is
safe in the queue; a connected device simply retries).

The commands run as the service account even under `sudo` (the manifest says `run_as: service`), because the queue database
must never be created by root. Run the daemon by hand for debugging with the real one stopped:
`sudo systemctl stop uapp-plugin-smtp-relay-daemon; sudo uappctl serve smtp-relay daemon --port 2525 --bind 127.0.0.1`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Device says "relay access denied" or "554 5.7.1" | Its address is not in Settings > Allowed networks (or the list is empty). |
| Device says "550 5.7.1 The sender address ... is not one this relay may send as" | Add that address or its `@domain` under Allowed senders, or choose "sent as the default sender". |
| Device says "451 ... not configured yet" | The Microsoft 365 tenant ID, client ID or secret, or the sender mailbox, is missing on the Notifications page. |
| Overview says the daemon is **not running**; journal says "Permission denied" on port 25 | The unit lacks the capability to bind a port below 1024. Run `sudo uappctl plugin upgrade smtp-relay` to rewrite it. |
| Journal says "Another program ... already listening" | A mail server (postfix) is already using port 25. Stop and disable it. |
| Messages sit in the queue with "rejected the app credentials" | The client secret is wrong or expired. Create a new one in Entra and paste its **Value** (not the Secret ID) on the Notifications page. |
| Messages fail with "may not send as <mailbox>" (403) | The app is not permitted to send as that mailbox: check the Mail.Send grant or the RBAC scope. |
| Messages fail with "mailbox ... was not found" (404) | The From address is not a real mailbox in the tenant. |

## Not yet verified on a real host

The relay has been tested end to end with real sockets, a real SMTP client and a fake Microsoft Graph, but **not against
Microsoft 365**, and not under a real systemd. Specifically unverified: Graph's actual responses to the MIME requests
(including how it treats the To header of a per-recipient copy), the request size limit, the generated unit's ambient
capability binding port 25 under SELinux enforcing, and firewalld. Send a test message and a blind-copied message to a
mailbox you control before pointing real devices at it.
