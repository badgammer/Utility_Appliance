# System page: host name and IP address

The **System** page (top menu) can change the appliance's **host name** and its **IPv4 address**, in addition to OS updates. Both need a
Linux sudo-user's password, like the other privileged actions. An IP change is made safely: it is a *proposal* until you confirm it from the
new address, and it undoes itself if you do not.

## Changing the host name

Type the new name, enter a Linux username and password (a member of the `wheel` group), and press **Change host name**. It takes effect at once and needs no
restart. Rules: lower-case letters, digits and hyphens, parts separated by dots, at most 64 characters in all (a Linux limit), the last part not all digits.
Capitals are turned into lower case. `localhost` and anything containing `?`, `$`, spaces or underscores is refused (systemd expands `?` and `$` in
`/etc/hostname`, so the name that was set would not be the name typed).

What it does **not** update, because they are not the host name:

- DNS records and monitoring entries that use the old name;
- the web UI's own **self-signed** certificate, which keeps the name it was made for (a certificate issued through the Let's Encrypt feature is unaffected);
- the SMTP relay's mail headers, until the relay is next restarted (it reads the name when it starts).

Only the *static* and *transient* host names are set; a "pretty" host name, if someone set one, is left alone.

## Changing the IP address

**System > Network** lists the Ethernet interface(s) with their addressing, address, gateway, DNS and MAC. Choose **Automatic (DHCP)** or **Static address**.
The form starts from what the appliance has right now (switching from DHCP to static begins with the current lease, gateway and DNS, not a blank).

| Field | Rules |
|---|---|
| IP address | A normal unicast IPv4 address: not `0.x`, loopback, multicast, reserved or link-local (`169.254.x.x`, which is what a failed DHCP leaves behind). Not the subnet's network or broadcast address. |
| Subnet mask | `255.255.255.0` or `24`, from `/8` to `/30`. A non-contiguous mask, `/0` and `/32` are refused. |
| Default gateway | Optional. Must be a different host **inside** the subnet. Without one the appliance reaches only its own subnet: no OS updates, certificate renewals or Microsoft 365 mail. |
| DNS servers | Optional, up to 3. Without any the appliance cannot look up names. |
| Search domains | Optional, up to 6. Prefilled from what is in force, so switching to static does not lose the domain suffix that DHCP was providing. |

IPv6 is **not** touched: its settings are never read for editing and never written.

### What happens, step by step

1. **Checking.** The interface and its connection profile are found. If the profile has any setting this page changes that cannot be **parsed and written back exactly**
   (for example `ipv4.dns` entries with a port, or `~` routing domains), **nothing is changed** and you are told to use `nmcli` on the console: this feature never alters
   what it cannot restore. A static address is probed with ARP and **refused if another device already answers for it**.
2. **Applying.** The old settings are saved to a root-only record (`/var/lib/uapp-network/pending.json`), then the profile is changed in **one** `nmcli connection modify` call
   and re-activated. The new address must really appear on the interface, and the gateway must answer ARP, or the old settings are put back **at once**.
3. **Waiting (3 minutes).** A banner on **every page** shows the countdown with **Confirm** and **Revert now** buttons. Confirming needs only your web login. It can only be
   given by someone who can reach the appliance **at its new address** and sign in there (a session is per address, so you sign in again), which is exactly what has to work.
4. **Done.** Confirmed: the change is kept and the record is deleted. **Revert**, or no answer: the old settings are put back. The result is shown on the System page.

If the address changes, the confirmation message tells you the new URL (the same port you used). For DHCP the new address is not known in advance: find it on your DHCP
server or on the VM console.

### What is protected, and what is not

- Protected: a wrong value, a typo, a gateway that is not there, a subnet you cannot reach from where you are, an address in use, a firewall that does not allow your
  network to the web UI. None of these survive without your confirmation.
- Protected against interruption: if the action process is killed or times out, `ExecStopPost` runs `settle`, which puts the old settings back. If the machine **restarts** while
  a change is unconfirmed, `uapp-network-recover.service` puts them back at boot (the record is per boot).
- **Not** protected: confirming a change that works for you but breaks other users of the appliance (for example moving it to a subnet that the devices it monitors, or the
  printers sending it mail, cannot reach). Confirmation means "I can reach it", nothing more. Update the DNS record, the DHCP reservation and any firewall rules that name the
  old address yourself.
- Like the other privileged pages, the password prompt stops someone who has only a logged-in browser session. It does not stop a compromised web process, which could write
  the request and call the same sudoers rule itself (see ARCHITECTURE.md, "Enabling a plugin from the web UI").

### Limits

- IPv4 only; one interface at a time; Ethernet interfaces that are up with an active connection profile. Bonds, VLANs, bridges and Wi-Fi are not edited here.
- A profile with several IPv4 addresses has them all replaced by the one you enter (the page says so).
- One change at a time: while one is applying or waiting, the forms are hidden and a new request is refused.
- A static address is checked for use with ARP, which sees only the local network segment. It cannot see an address in use on another VLAN.

## If you lose contact

On the VM console (or any shell on the appliance):

```
sudo uappctl network status      # is a change waiting, how long is left, and what the previous settings were
sudo uappctl network revert      # put the old settings back now, without waiting
```

If the automatic restore itself fails, the message on the System page and in `uappctl network status` ends with the exact `nmcli` commands that restore the old settings by hand.
The log of the last run is `/run/uapp/system/network-action.log`; the unit's output is in `journalctl -u uapp-network-action`.

## How it works

The same privilege pattern as enabling a plugin (ARCHITECTURE.md): the web process validates what was typed, requires the Linux password, writes
`/run/uapp/network-request.json` and starts `uapp-network-action.service` through one exact sudoers line. The unit takes no arguments and re-validates **everything** from
scratch (`uapp/core/netcfg.py` is shared, so there is one definition of a valid name and a valid configuration). It builds argument **lists** for `nmcli` and `hostnamectl`
from the parsed values and never uses a shell.

| Piece | What it is |
|---|---|
| `uapp/core/netcfg.py` | Validation, parsing of `nmcli` output, reading the current state. No privileged operation. |
| `uapp/core/network_action.py` | The web-side request/confirm/revert functions and the root-side state machine, `settle` and `recover`. |
| `systemd/uapp-network-action.service` | Root, oneshot, started on demand. `ExecStopPost` runs `settle`. |
| `systemd/uapp-network-recover.service` | Root, at boot, only when `/var/lib/uapp-network/pending.json` exists. |
| `iso-build/sudoers.d/uapp-updates` | One added line: `systemctl start --no-block uapp-network-action.service`. |
| `/run/uapp/network-request.json`, `network-confirm`, `network-revert` | Written by the web account, read by root as **hostile input** (regular file, `O_NOFOLLOW`, no blocking on a planted FIFO, owner checked, 4 KB). |
| `/var/lib/uapp-network/pending.json` | Root-only (`0700`/`0600`), outside the web account's tree. The previous settings, the connection, and the boot it was written in. |
| `/run/uapp/system/network-status.json` | What the page and the banner read. |

### The commands that run

Everything the root side sends, in the order it sends it (these are also asserted in the test suite; compare them with `man nmcli`):

```
nmcli -t -f DEVICE,TYPE,STATE device status
nmcli -t -f NAME,UUID,TYPE,DEVICE connection show --active
nmcli -t -f ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns,ipv4.dns-search,ipv4.ignore-auto-dns connection show uuid <uuid>
nmcli -t -f IP4.ADDRESS device show <interface>
arping -c 1 -w 3 -I <interface> -D <new address>            # duplicate-address check (skipped if arping is missing)
nmcli connection modify uuid <uuid> ipv4.method manual ipv4.addresses <a/p> ipv4.gateway <gw> ipv4.dns <d1,d2> ipv4.dns-search <s1,s2> ipv4.ignore-auto-dns yes
nmcli -w 30 connection up uuid <uuid>
nmcli -t -f IP4.ADDRESS device show <interface>             # the address must have appeared
arping -c 1 -w 3 -I <interface> <gateway>                   # the gateway must answer (ping if there is no arping)
   ... wait for confirmation ...
nmcli connection modify uuid <uuid> <the saved previous values>      # only if not confirmed
nmcli -w 30 connection up uuid <uuid>
hostnamectl set-hostname --static --transient <name>          # host name changes
hostnamectl --static
```

A test fails if the root side ever runs any other `nmcli` verb (nothing is added, deleted or disconnected; no property other than the six above is written).

## What has and has not been tested

**Tested** (`tests/test_netcfg.py`, `test_network_action.py`, `test_network_web.py`, `test_network_contract.py`): every validation rule; parsing of `nmcli`'s terse output, including
escaped colons and `--` for empty; the whole state machine against a model of NetworkManager with a controllable clock, including the 180-second timeout, a confirmation in the
last second, early revert, every failure (modify refused, connection not coming up, address never appearing, gateway silent, duplicate address, unrestorable profile, interface missing),
a failed restore, a kill, and recovery after a restart; hostile request, marker and signal files (symlinks, FIFOs, wrong owner, oversize, tampered contents); the web routes, step-up,
CSRF, escaping, the banner on every page; three end-to-end runs where the web request and the runner execute concurrently; and the sudoers line, the unit files and the installer.

**Not tested, because it needs a real appliance:** this was never run against a real NetworkManager. The model is built from `nmcli`'s documentation and common usage, and checked against
it, but that is not the same thing. In particular, unverified on a real Rocky Linux 10 host:

- the exact output format of `nmcli -t -f ... connection show uuid <uuid>` for each property (an unexpected format makes the page refuse to edit the profile; it cannot make it
  change something wrongly);
- that `nmcli connection modify` with all six properties in one call, then `connection up`, behaves as modelled (including the method change from `auto` to `manual` in one call);
- `arping`'s output and options in Rocky's `iputils` (duplicate-address and gateway checks; both are skipped, with a note, if the output is not understood);
- `hostnamectl set-hostname --static --transient`, and `hostnamectl --static` printing only the static name;
- the two systemd units under real systemd, SELinux enforcing, and `ExecStopPost` after a real kill;
- the recovery after a real restart in the middle of a change.

**First use:** try it from the VM console on a lab appliance (or one whose address you can fix from the hypervisor), with a change you can afford to lose: first a DNS-only change
(the address stays), then a new address on the same subnet, then let one time out on purpose to see it revert.

## If something is wrong

| Symptom | Cause and fix |
|---|---|
| "Could not start the network change ... a password is required" | The sudoers file is from before this feature. Re-run `sudo bash ./install.sh` from the current copy: it adds the line, installs both units and enables the recovery unit. |
| "NetworkManager (nmcli) is not available here" | `nmcli` is not installed or NetworkManager is not running on the host. |
| An interface "cannot be changed here: ..." | Its profile has a setting that cannot be put back exactly (the reason is shown). Change it with `nmcli` on the console. |
| "... already answers on this network: another device is using it" | ARP found another device with that address. Choose a free one. |
| "The gateway ... did not answer on the new settings" | The gateway address is wrong or not on that network. Nothing was kept: the old settings are back. |
| "No confirmation arrived within 180 seconds ... restored" | You did not reach the new address and confirm in time (wrong subnet, a firewall, a DNS name that points at the old address). The old settings are back; try again. |
| The banner says "Applying a network change" for a long time | The action may be stuck on a slow `nmcli`. It gives up on its own; see `sudo uappctl network status`. |
| "The previous settings could NOT be restored automatically" | Run the `nmcli` commands printed in the message on the console. |
