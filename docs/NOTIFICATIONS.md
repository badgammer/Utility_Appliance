# Email alerting

One email sender serves the whole appliance. It is configured on the **Notifications** page
(stored in `/etc/uapp/core.yaml`, mode 0600) and nothing is sent until you turn it on there. Each
**enabled** plugin lists the alerts it can raise on that page; alerts are named `<plugin-id>.<event>`.

Alerts never block the work that raised them: a mail problem is written to the log and the renewal,
deploy or probe carries on.

## Delivery methods

| Method | Use it when |
|---|---|
| **Microsoft 365 (OAuth 2.0 via Microsoft Graph)** | The sender is a Microsoft 365 mailbox. No user sign-in, no redirect URI, no token refresh: an app registration with a client secret (client-credentials flow). |
| **SMTP** | Any other mail server or internal relay. STARTTLS (587), SSL/TLS (465) or none (25), optional login. |

Why Graph instead of SMTP for Microsoft 365: Exchange Online is retiring Basic authentication for SMTP AUTH
(see Microsoft's current Exchange Online deprecation notices for the dates). Graph with OAuth is unaffected.

### Microsoft 365 setup (about 10 minutes)

1. Entra admin center > **App registrations > New registration** (single tenant, no redirect URI).
2. Copy the **Directory (tenant) ID** and **Application (client) ID** into the Notifications page.
3. **Certificates & secrets > New client secret**. Paste the secret **Value** (not the Secret ID). Note its expiry date:
   when it expires, alerts stop until you paste a new one.
4. Choose the sender mailbox, for example `alerts@yourdomain.com`. A shared mailbox works and needs no license. Enter it as "Send as".
5. Authorize the app to send **as that one mailbox**. The Graph `Mail.Send` *application* permission lets an app send as
   **any** mailbox in the tenant, so do not grant it tenant-wide unless this is a lab. Use Exchange Online
   **RBAC for Applications**: `New-ServicePrincipal` for the app, a `New-ManagementScope` that matches only the alert
   mailbox, then `New-ManagementRoleAssignment` with the *Application Mail.Send* role, and verify with
   `Test-ServicePrincipalAuthorization`. Do not also leave an unscoped Mail.Send grant in Entra ID: the two add together.
   *Lab shortcut:* Entra **API permissions > Add a permission > Microsoft Graph > Application permissions > Mail.Send**, then **Grant admin consent**.
6. On the page click **Test connection** (checks the app can sign in), then **Send test email** (proves the mailbox can send).

The test buttons use what is currently typed in the form, so you can test before saving. After a successful
*Test connection* the page may say no tenant-wide Mail.Send grant was found; that is expected for the scoped setup.

## Rate limiting

Each event has a minimum interval between repeats of the same alert for the same subject (for example one
`pa-acme.renewal_failed` email per domain every 6 hours). State is kept in `/var/lib/uapp/notification-state.json`.

## Command line

```
uappctl notify test
uappctl notify event <plugin-id>.<event> --key <subject> --detail "text"     # always exits 0
```

## ping-monitor alerts

| Alert | When it fires | Default |
|---|---|---|
| `ping-monitor.device_down` | A device failed its checks several sweeps in a row (default 3, one sweep a minute) and its parent, if any, is not down. Sent once per outage, retried every 5 minutes if it could not be sent, dropped after 24 hours. | on |
| `ping-monitor.device_up` | A device that was reported down has answered for several sweeps in a row. Only sent if the DOWN email was. | on |
| `ping-monitor.monitor_error` | The appliance itself cannot run checks (for example it is not allowed to send ICMP). Once per problem, then at most every 6 hours. | on |

A device behind a down parent is shown as unreachable and sends nothing of its own. Details: `docs/PING-MONITOR.md`.

## hyperv-dashboard alerts

| Alert | When it fires | Default |
|---|---|---|
| `hyperv-dashboard.node_unreachable` | A host has not answered for 90 seconds (adjustable), or never answered three tries in a row. | on |
| `hyperv-dashboard.cluster_problem` | The cluster reports a node Down or Isolated, a volume is offline, or a volume has been in redirected I/O for 10 minutes. | on |
| `hyperv-dashboard.capacity` | A cluster volume, or a single host's own disk (named with its host, for example `HV01 C:`), is under 15% free (warning) or 8% (critical) for 5 minutes. | on |
| `hyperv-dashboard.storage_health` | A storage pool, virtual disk or physical disk is not Healthy for 2 minutes, or an SSD reports 90% wear. | on |
| `hyperv-dashboard.vm_problem` | A VM is in a Critical state, or the cluster reports it Failed or PartialOnline. | on |
| `hyperv-dashboard.collector_failing` | A collector has failed three times in a row on a reachable host and has not worked for 5 minutes (typically a missing right). At most every 6 hours per collector. | on |
| `hyperv-dashboard.findings` | A hidden checkpoint chain, orphaned disk files, or a VM spread over several volumes, still present after 2 hours. Info-level findings are never emailed. | **off** |
| `hyperv-dashboard.resolved` | An alert that was emailed has cleared. | on |

Three or more alerts of one kind arriving together are sent as one digest. A failed send is retried every 5 minutes for 24 hours.
Details: `docs/HYPERV-DASHBOARD.md`.

## smtp-relay alerts

| Alert | When it fires | Default |
|---|---|---|
| `smtp-relay.delivery_failed` | The relay could not deliver one or more messages. One summary listing up to 20 (at most every 15 minutes); failures that could not be reported stay owed. | on |
| `smtp-relay.credentials_rejected` | Microsoft 365 rejected the app's credentials (for example the client secret expired). Messages are held, not failed. At most every 6 hours. | on |
| `smtp-relay.queue_backlog` | A message has been waiting 30 minutes or more and credentials are not the reason. At most every 6 hours. | on |

The relay uses the Microsoft 365 app registration entered above, so a client secret that expires stops the relay **and** the
appliance's own emails if they also use Microsoft 365, which means the `credentials_rejected` alert cannot reach you either. To still be
told, set the alert delivery method to an SMTP server, or watch the plugin's health on the dashboard (it goes red and says why).
Details: `docs/SMTP-RELAY.md`.

## pa-acme alerts

| Alert | When it fires | Default |
|---|---|---|
| `pa-acme.cert_expiring` | Daily scan (07:30): a certificate is within `alerts.expiry_warn_days` (default 14) of expiry, or expired. One digest; repeats every 3 days, daily once 3 days or less remain. Only certificates matching a configured domain are reported. | on |
| `pa-acme.dns_failure` | A DNS-01 TXT record could not be added or removed (once per domain per 6 h) | on |
| `pa-acme.renewal_failed` | certbot failed for a domain; the email includes the tail of certbot's output (once per domain per 6 h) | on |
| `pa-acme.deploy_failed` | One or more deploy targets rejected the certificate; lists failing and succeeding targets (once per domain per 6 h) | on |
| `pa-acme.appliance_cert_rollback` | A new certificate for the appliance's own web UI could not be used, so the previous one was restored (or, if even that failed, console access is needed). Raised by the restart watcher, not by certbot. | on |
| `pa-acme.renewal_success` | certbot issued or renewed a certificate (not for "not due yet", not for a Redeploy) | off |
| `pa-acme.deploy_success` | Every deploy target for a domain succeeded (also for a Redeploy) | off |

One failed DNS challenge normally produces two emails (`dns_failure` with the provider's exact error, then `renewal_failed`
when certbot gives up); untick whichever you find redundant.

Run the scan by hand without sending anything: `sudo -u uapp uappctl run pa-acme check-expiry --dry-run`.

## Troubleshooting

| Message | Meaning |
|---|---|
| Microsoft sign-in rejected the app credentials: AADSTS7000215 ... | Wrong or expired client secret, or you pasted the Secret ID instead of the Value. |
| Microsoft Graph sendMail failed (HTTP 403) | The app may not send as that mailbox: scope/consent missing, or the mailbox is outside the RBAC scope. |
| ... (HTTP 404) ... mailbox ... was not found | The "Send as" address is not a real mailbox. |
| SMTP login rejected | Bad username/password, or that account may not use SMTP AUTH. |
| Could not connect to SMTP server ... certificate verify failed | Untrusted certificate: fix it, or untick "Verify the server's TLS certificate" for an internal relay. |
| Nothing arrives, no error | Check recipients and the spam folder, then the appliance log (Logs page) for `notifications` lines. |
