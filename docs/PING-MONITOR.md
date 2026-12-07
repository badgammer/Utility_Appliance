# Device Up/Down Monitor (`ping-monitor`)

Watches a list of devices once a minute and emails you when one goes down or comes back. Enable it from the Plugins
page (or `sudo uappctl plugin enable ping-monitor`); it installs nothing and opens no firewall port.

## Using it

**Monitor > Add device** (or **Bulk add**: paste one device per line, `name, host [, check [, parent]]`).

| Check | Counts as up when |
|---|---|
| **ping** | an ICMP echo request gets a reply |
| **TCP port** | a connection to that port is accepted (nothing is sent over it) |

The overview shows every device, worst first, with a 24-hour strip (green = all checks good, amber = some failed, red =
all failed, grey = no data) and 24-hour uptime. A device's own page has its state changes, 24-hour and 30-day uptime.
**Run a sweep now** queues a check immediately instead of waiting for the next minute.

## When a device is reported down

- **Not on the first missed reply.** A device is DOWN after *Failed checks before DOWN* failed sweeps in a row (default 3,
  so about three minutes), and recovered after *Good checks before recovered* good ones in a row (default 2). Both are under
  **Monitor > Settings**; a device can override the first on its own page.
- **Each check tries more than once** (default 2 tries, 2 seconds each); one reply is enough.
- **One outage is one email (parents).** Say a switch sits behind a firewall: set the switch's *Sits behind* to the
  firewall. If the firewall goes down, the switch (which now cannot answer either) is shown as **unreachable** and sends
  nothing. Chains work (firewall, switch, host). If the firewall is fine and the switch still fails, the switch is DOWN and
  emails as usual.
- **Emails are owed, not fired.** A DOWN or recovery email that cannot be sent (mail server down) is retried every 5 minutes
  until it goes out, or is 24 hours old and dropped. A recovery email is only sent if the DOWN email was; you are never told
  about a recovery from something you were not told about. A long outage does not repeat the email.

Alerts go through the appliance's one email sender (Notifications page), where the three events can be switched off:
*A device went down*, *A device that was down is answering again*, *The monitor itself cannot run its checks*.

## The monitor itself failing is not a device outage

If the appliance cannot run a check (it is not allowed to send ICMP, or it is out of file descriptors), every result would
say "failed". The monitor does not treat that as devices being down: those results are kept out of every device's state, you
get one **Monitor problem** email, the plugin shows as failed on the dashboard and Plugins page, and a visible failed job
appears on the Jobs page (once, then at most hourly, not once a minute).

### ICMP permission (the one setup step that may be needed)

Ping uses unprivileged "ping sockets", not the `ping` program: the worker runs with `NoNewPrivileges`, which also switches
off the file capability `ping` relies on. A ping socket needs the service account's group to be inside the kernel setting
`net.ipv4.ping_group_range`. Check on the appliance:

```
cat /proc/sys/net/ipv4/ping_group_range                    # "1 0" means nobody is allowed
sudo -u uapp python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP); print('ok')"
```

If it is not allowed, as root:

```
sysctl -w net.ipv4.ping_group_range="0 2147483647"
echo 'net.ipv4.ping_group_range = 0 2147483647' > /etc/sysctl.d/90-uapp-ping.conf
```

TCP checks need none of this. I have not seen this setting on a Rocky Linux 10 host; the monitor reports the exact fix
if the socket is refused.

## Operating it

```
sudo uappctl run ping-monitor status             # every device and its state
sudo uappctl run ping-monitor sweep --dry-run    # check everything now, change and send nothing
sudo uappctl jobs enqueue ping-monitor sweep     # queue a real sweep
sudo uappctl plugin status ping-monitor
```

These commands run as the service account even under `sudo` (the manifest says `run_as: service`), because the monitor's
database must never be created by root.

| What | Where |
|---|---|
| Devices, state, history | `/var/lib/uapp/plugins/ping-monitor/monitor.db` (SQLite, 0600, owned by `uapp`) |
| Settings | `/etc/uapp/plugins/ping-monitor/config.yaml` |
| State changes and problems | Logs page > ping-monitor (`/var/log/uapp/plugins/ping-monitor.log`); quiet sweeps write nothing |
| Every sweep | the Jobs page, **Show routine jobs**; successful sweeps are kept 6 hours, failures 30 days |

Individual check results are kept 48 hours (Settings), daily totals and state changes 400 days.

## Limits

- **Resolution is one minute**, and a device takes `failed checks x 1 minute` to be reported. It is not a real-time system.
- **Name lookups use this appliance's DNS.** If DNS is unavailable to it, every device checked *by name* looks down.
  Prefer IP addresses for network gear.
- **If the appliance loses its own network,** every device looks down and the DOWN emails cannot be sent. They are retried
  for 24 hours; on recovery you receive the recoveries. Model your topology with parents so a break in the middle is one
  outage.
- **A sweep takes a worker slot** (there are 2) for a few seconds each minute. A renewal plus one other long job running at
  the same time would hold both slots and delay sweeps until one finishes; the plugin's health reports "no sweep has
  completed for N minutes" if that ever lasts.
- **Each minute the timer starts one short Python process, and the worker starts another** to run the sweep. systemd also
  logs the timer firing to the journal every minute; filter it with
  `journalctl -u 'uapp-plugin-ping-monitor-sweep*' --since today -p warning`.
- Up to 1000 devices; the overview draws one small chart per device, so it is happiest with a few hundred or fewer.
- IPv6 literals work; IPv6 zone suffixes (`fe80::1%eth0`) are refused.
