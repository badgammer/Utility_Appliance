#!/usr/bin/env bash
#
# Main entry point: issues/renews a Let's Encrypt certificate for every
# domain in appliance.yaml (or just one) using DNS-01 validation (via
# dns_dispatcher) and deploys the result to every configured deploy
# target (PAN-OS firewall, IIS server, etc. -- see deploy_providers/) via
# deploy_certificate.
#
# Usage:
#   acme-renew.sh                     # process every configured domain entry
#   acme-renew.sh <domain>            # process only the entry containing <domain>
#   acme-renew.sh <domain> --force    # same, ignoring certbot's 30-day renewal window
#
# NOTE on additional_names / cross-zone SAN certificates: each name
# passed to certbot's -d flag below comes from cert_naming.all_names(),
# which flattens BOTH plain-string additional_names entries AND
# {"name": ..., "dns_provider": ...} per-name provider override dicts
# into a simple list of name strings -- certbot itself doesn't need to
# know which DNS provider validates which name, only dns_dispatcher.py
# (invoked per-name as certbot's --manual-auth-hook) does, and it
# resolves the correct provider for each name independently via
# cert_naming.resolve_dns_provider_for_name().

set -euo pipefail

# Code root: this script lives at <root>/uapp/plugins/pa_acme/scripts/.
APPLIANCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
export PYTHONPATH="$APPLIANCE_DIR${PYTHONPATH:+:$PYTHONPATH}"

# Everything below defaults to this plugin's private directories (see uapp/core/paths.py).
export UAPP_ETC="${UAPP_ETC:-/etc/uapp}" UAPP_VAR="${UAPP_VAR:-/var/lib/uapp}" UAPP_LOG="${UAPP_LOG:-/var/log/uapp}"
PLUGIN_ETC="$UAPP_ETC/plugins/pa-acme"
CONFIG="${ACME_APPLIANCE_CONFIG:-$PLUGIN_ETC/appliance.yaml}"

# Use the appliance's own virtualenv Python for everything below -- INCLUDING the
# certbot hooks -- when it exists. The hooks used to run under whatever bare
# "python3" is first on PATH (the system Python), which does not have the
# packages that live only in the venv (dnspython for the rfc2136 / cname_alias DNS
# providers, boto3 for route53, pywinrm for IIS). Falls back to python3 on a host
# with no venv.
if [ -x "$APPLIANCE_DIR/venv/bin/python" ]; then
  PYTHON="$APPLIANCE_DIR/venv/bin/python"
else
  PYTHON="python3"
fi
LOG="${ACME_APPLIANCE_LOG:-$UAPP_LOG/plugins/pa-acme.log}"

LE_CONFIG_DIR="${ACME_APPLIANCE_LE_CONFIG_DIR:-$PLUGIN_ETC/letsencrypt}"
LE_WORK_DIR="${ACME_APPLIANCE_LE_WORK_DIR:-$UAPP_VAR/plugins/pa-acme/letsencrypt}"
LE_LOGS_DIR="${ACME_APPLIANCE_LE_LOGS_DIR:-$UAPP_LOG/plugins/pa-acme/letsencrypt}"

ONLY_DOMAIN=""
FORCE_FLAG=""
for arg in "$@"; do
  case "$arg" in
    --force) FORCE_FLAG="--force-renewal" ;;
    *) ONLY_DOMAIN="$arg" ;;
  esac
done

log() { echo "$(date -u +'%Y-%m-%dT%H:%M:%SZ') acme-renew.sh: $*" | tee -a "$LOG"; }

# Email alert for a failed renewal (see docs/NOTIFICATIONS.md). Best effort: this can
# never fail the renewal run, and it sends nothing unless alerts are enabled on the
# Notifications page. Usage: notify <event-name> --key <subject> --detail-file <file>
notify() {
  local event="$1"; shift
  "$PYTHON" -m uapp notify event "pa-acme.$event" "$@" >> "$LOG" 2>&1 || true
}

if [ ! -f "$CONFIG" ]; then
  log "ERROR: config not found at $CONFIG"
  exit 1
fi

if ! command -v certbot >/dev/null 2>&1; then
  log "ERROR: certbot is not installed or not on PATH."
  log "Install it with: sudo dnf install -y epel-release certbot"
  exit 1
fi

IP_LOGGING_FLAG=""
CERTBOT_VERSION_RAW="$(certbot --version 2>&1 || true)"
CERTBOT_MAJOR="$(echo "$CERTBOT_VERSION_RAW" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 | cut -d. -f1)"
if [[ "$CERTBOT_MAJOR" =~ ^[0-9]+$ ]] && [ "$CERTBOT_MAJOR" -lt 3 ]; then
  IP_LOGGING_FLAG="--manual-public-ip-logging-ok"
  log "Detected certbot major version $CERTBOT_MAJOR (< 3) -- including --manual-public-ip-logging-ok"
else
  log "Detected certbot version '${CERTBOT_VERSION_RAW:-unknown}' -- --manual-public-ip-logging-ok not needed/accepted (removed in certbot 3.0+), omitting it"
fi

for dir in "$LE_CONFIG_DIR" "$LE_WORK_DIR" "$LE_LOGS_DIR"; do
  if ! mkdir -p "$dir" 2>/tmp/acme-renew-mkdir-err.$$; then
    log "ERROR: could not create '$dir': $(cat /tmp/acme-renew-mkdir-err.$$ 2>/dev/null)"
    rm -f /tmp/acme-renew-mkdir-err.$$
    exit 1
  fi
  rm -f /tmp/acme-renew-mkdir-err.$$
done

EMAIL=$("$PYTHON" -c "import yaml,sys; print(yaml.safe_load(open('$CONFIG'))['acme']['email'])")
SERVER=$("$PYTHON" -c "import yaml,sys; print(yaml.safe_load(open('$CONFIG'))['acme']['server'])")

if [ -z "$EMAIL" ] || [[ "$EMAIL" == *"@example.com" ]] || [[ "$EMAIL" == *"@example.org" ]] || [[ "$EMAIL" == *"@example.net" ]]; then
  log "ERROR: acme.email in $CONFIG is not set to a real address (currently: '$EMAIL')."
  log "Let's Encrypt rejects placeholder domains like example.com/.org/.net during"
  log "account registration. Set a real, monitored email via the web UI's Settings"
  log "page, or edit $CONFIG directly."
  exit 1
fi

ALL_ENTRIES=$("$PYTHON" -c "
import yaml
from uapp.plugins.pa_acme.cert_naming import safe_cert_name, all_names
cfg = yaml.safe_load(open('$CONFIG'))
for d in cfg.get('domains', []):
    print(safe_cert_name(d['name']) + '\t' + d['name'] + '\t' + ' '.join(all_names(d)))
")

if [ -n "$ONLY_DOMAIN" ]; then
  RESOLVED=$("$PYTHON" -c "
import yaml
from uapp.plugins.pa_acme.cert_naming import safe_cert_name, all_names
cfg = yaml.safe_load(open('$CONFIG'))
target = '$ONLY_DOMAIN'
for d in cfg.get('domains', []):
    names = all_names(d)
    if target == d['name'] or target in names:
        print(safe_cert_name(d['name']) + '\t' + d['name'] + '\t' + ' '.join(names))
        break
")
  if [ -z "$RESOLVED" ]; then
    log "ERROR: '$ONLY_DOMAIN' does not match any domains[] entry in $CONFIG"
    exit 1
  fi
  ENTRIES="$RESOLVED"
  log "Single-domain run requested for $ONLY_DOMAIN${FORCE_FLAG:+ (forced)}"
else
  ENTRIES="$ALL_ENTRIES"
fi

if [ -z "$ENTRIES" ]; then
  log "No domains configured in $CONFIG - nothing to do"
  exit 0
fi

# certbot's output for the entry being processed, kept so a failure alert can include it.
CERTBOT_OUT="$(mktemp "${TMPDIR:-/tmp}/acme-renew-certbot.XXXXXX")"
trap 'rm -f "$CERTBOT_OUT"' EXIT

FAILURES=0
while IFS=$'\t' read -r CERT_NAME ENTRY_NAME NAME_LIST; do
  [ -z "$ENTRY_NAME" ] && continue

  DOMAIN_ARGS=()
  for NAME in $NAME_LIST; do
    DOMAIN_ARGS+=(-d "$NAME")
  done

  log "Processing $ENTRY_NAME (cert-name: $CERT_NAME, names: $NAME_LIST)"
  : > "$CERTBOT_OUT"
  if ACME_APPLIANCE_CONFIG="$CONFIG" certbot certonly \
      --non-interactive --agree-tos \
      --email "$EMAIL" \
      --server "$SERVER" \
      --preferred-challenges dns \
      --manual $IP_LOGGING_FLAG \
      --manual-auth-hook "$PYTHON -m uapp.plugins.pa_acme.dns_dispatcher add" \
      --manual-cleanup-hook "$PYTHON -m uapp.plugins.pa_acme.dns_dispatcher remove" \
      --deploy-hook "$PYTHON -m uapp.plugins.pa_acme.deploy_certificate" \
      --config-dir "$LE_CONFIG_DIR" \
      --work-dir "$LE_WORK_DIR" \
      --logs-dir "$LE_LOGS_DIR" \
      --cert-name "$CERT_NAME" \
      $FORCE_FLAG \
      "${DOMAIN_ARGS[@]}" 2>&1 | tee -a "$LOG" "$CERTBOT_OUT"; then
    log "OK: $ENTRY_NAME"
  else
    log "FAILED: $ENTRY_NAME (certbot output above; full log also at $LE_LOGS_DIR/letsencrypt.log)"
    FAILURES=$((FAILURES + 1))
    notify renewal_failed --key "$ENTRY_NAME" --detail-file "$CERTBOT_OUT"
  fi
done <<< "$ENTRIES"

if [ "$FAILURES" -gt 0 ]; then
  log "$FAILURES certificate(s) failed this run"
  exit 1
fi

if [ -n "$ONLY_DOMAIN" ]; then
  log "$ONLY_DOMAIN processed successfully"
else
  log "All domains processed successfully"
fi
