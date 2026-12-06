# Moving an existing PA-LE-APP appliance to the utility appliance

The importer copies configuration; it never modifies or deletes anything on the old appliance, so you
can run both side by side until you are happy. **Do not leave both renewing the same certificates**
(both would issue and deploy). Disable the old timer once the new one is verified:
`sudo systemctl disable --now acme-renew.timer acme-notify-check.timer` on the old host.

## Steps

1. Build the new host (or use another VM), then `sudo ./install.sh` and `sudo uappctl plugin enable pa-acme`.
2. Make the old data reachable on the new host, for example copy `/etc/acme-appliance` to `/root/old-acme`
   (it contains private keys and API credentials, so move it over a trusted channel and delete the copy afterwards).
3. Preview, then import:

   ```
   sudo uappctl run pa-acme import-legacy --from /root/old-acme --dry-run
   sudo uappctl run pa-acme import-legacy --from /root/old-acme
   ```

4. Open `https://<new-host>:8443/`. The old admin accounts came across, so log in with your existing
   username and password (sessions and the web TLS key are new; the old self-signed certificate was copied if present).
5. Open Certificates, then **Test connection** on each DNS provider and deploy target.
6. **Network allow-lists use the appliance's source IP, and it has changed.** Update: Palo Alto management
   access / API restrictions, the Namecheap API IP whitelist (`client_ip` as well), and anything else that
   admits the old appliance's address.
7. Try a staging renewal of one domain before trusting production: Certificates > Settings > ACME server =
   Staging, then `sudo uappctl run pa-acme renew <domain> --force`; switch back to Production afterwards.
8. Check Notifications (the sender and recipients were imported; event names are now `pa-acme.*`), send a test email,
   then retire the old appliance.

## What maps where

| Old | New |
|---|---|
| `/etc/acme-appliance/appliance.yaml` (domains, DNS providers, deploy targets, ACME account) | `/etc/uapp/plugins/pa-acme/appliance.yaml` |
| `notifications:` block (sender, recipients, events) | `/etc/uapp/core.yaml`; events renamed `pa-acme.*`; `expiry_warn_days` moves to the plugin (`alerts:`) |
| `/etc/acme-appliance/letsencrypt` (accounts, issued certs) | `/etc/uapp/plugins/pa-acme/letsencrypt`; `renewal/*.conf` paths are rewritten so certbot keeps working |
| `users.yaml` | `/etc/uapp/users.yaml` (only if the new host has no accounts yet) |
| `acme-renew.timer` / `acme-notify-check.timer` | `uapp-plugin-pa-acme-renew.timer` / `...-check-expiry.timer` |
| `bin/acme-renew.sh [domain] [--force]` | `uappctl run pa-acme renew [domain] [--force]` |
| `bin/redeploy-cert.sh <domain>` | `uappctl run pa-acme redeploy <domain>` |
| `bin/acme-notify.py check-expiry` | `uappctl run pa-acme check-expiry [--dry-run]` |
| `/var/log/acme-appliance.log` | `/var/log/uapp/plugins/pa-acme.log` (Logs page > pa-acme) |

## Not carried over

- The **MSP Console** and `--msp` profile (multi-customer on one host). Run one appliance per customer.
- MSP-wide email sender and the `inherit` delivery option.
- The old web session secret (everyone logs in again).

## If something goes wrong

Re-running with `--force` backs up the plugin's `appliance.yaml` (in `backups/`) and moves an existing
`letsencrypt/` aside as `letsencrypt.bak-<timestamp>` before copying again.
