#!/usr/bin/env bash
#
# Re-runs ONLY the import/attach/commit (or WinRM import/bind) steps for
# a certificate that has ALREADY been issued and is sitting on disk -- no
# new ACME issuance, no DNS-01 challenge, no Let's Encrypt rate-limit
# usage at all. Works against EVERY deploy target configured for the
# domain, regardless of type (PAN-OS firewall, IIS server, or any future
# deploy_providers/ type) -- useful when the certificate itself is fine
# but one or more target-side deployments failed or need to be redone
# (e.g. after fixing an SSL/TLS profile name, adding a new deploy
# target, or fixing IIS binding settings).
#
# This is intentionally a thin wrapper: it locates the existing certbot
# lineage directory for the given domain and hands it to
# deploy_certificate via the exact same RENEWED_LINEAGE / RENEWED_DOMAINS
# environment variables that certbot's own --deploy-hook mechanism uses --
# deploy_certificate has no idea (and does not need to know) whether it
# was invoked by certbot after a real renewal or by this script against
# an already-issued certificate.
#
# Usage:
#   redeploy-cert.sh <domain-entry-name>
#
# <domain-entry-name> must match a domains[].name value EXACTLY (the
# web UI always passes this correctly since it reads the name directly
# from appliance.yaml -- if running by hand, use the same name shown on
# the Domains page, including a leading "*." for wildcard entries).

set -euo pipefail

APPLIANCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
export PYTHONPATH="$APPLIANCE_DIR${PYTHONPATH:+:$PYTHONPATH}"
export UAPP_ETC="${UAPP_ETC:-/etc/uapp}" UAPP_VAR="${UAPP_VAR:-/var/lib/uapp}" UAPP_LOG="${UAPP_LOG:-/var/log/uapp}"
PLUGIN_ETC="$UAPP_ETC/plugins/pa-acme"
CONFIG="${ACME_APPLIANCE_CONFIG:-$PLUGIN_ETC/appliance.yaml}"
LOG="${ACME_APPLIANCE_LOG:-$UAPP_LOG/plugins/pa-acme.log}"
LE_CONFIG_DIR="${ACME_APPLIANCE_LE_CONFIG_DIR:-$PLUGIN_ETC/letsencrypt}"

# Prefer the appliance's own virtualenv (see the same block in acme-renew.sh): the deploy
# providers (pywinrm for IIS) live there, not in the system Python.
if [ -x "$APPLIANCE_DIR/venv/bin/python" ]; then
  PYTHON="$APPLIANCE_DIR/venv/bin/python"
else
  PYTHON="python3"
fi

log() { echo "$(date -u +'%Y-%m-%dT%H:%M:%SZ') redeploy-cert.sh: $*" | tee -a "$LOG"; }

DOMAIN="${1:-}"
if [ -z "$DOMAIN" ]; then
  echo "Usage: redeploy-cert.sh <domain-entry-name>" >&2
  exit 1
fi

if [ ! -f "$CONFIG" ]; then
  log "ERROR: config not found at $CONFIG"
  exit 1
fi

# Confirm this is actually a configured domains[] entry (matches primary
# name only -- redeploy targets one specific certificate/lineage, so we
# deliberately do NOT also match on additional_names here the way
# acme-renew.sh's single-domain mode does; the web UI always passes the
# entry's primary name).
KNOWN=$("$PYTHON" -c "
import yaml
cfg = yaml.safe_load(open('$CONFIG'))
target = '$DOMAIN'
print('yes' if any(d['name'] == target for d in cfg.get('domains', [])) else 'no')
")
if [ "$KNOWN" != "yes" ]; then
  log "ERROR: '$DOMAIN' does not match any domains[] entry's name in $CONFIG"
  exit 1
fi

SAFE_NAME=$("$PYTHON" -c "
from uapp.plugins.pa_acme.cert_naming import safe_cert_name
print(safe_cert_name('$DOMAIN'))
")

LINEAGE_DIR="$LE_CONFIG_DIR/live/$SAFE_NAME"

if [ ! -f "$LINEAGE_DIR/fullchain.pem" ] || [ ! -f "$LINEAGE_DIR/privkey.pem" ]; then
  log "ERROR: no certificate found at $LINEAGE_DIR for '$DOMAIN' -- nothing to redeploy."
  log "Issue a certificate first (use 'Renew now' on the Domains page)."
  exit 1
fi

log "Redeploying existing certificate for '$DOMAIN' from $LINEAGE_DIR"
log "(no new ACME issuance -- this does not use any Let's Encrypt rate-limit headroom)"

# ACME_APPLIANCE_REDEPLOY=1 tells deploy_certificate this is NOT a fresh issuance, so it does
# not send a "certificate renewed" email (it still sends the deploy success/failure alerts).
if RENEWED_LINEAGE="$LINEAGE_DIR" RENEWED_DOMAINS="$DOMAIN" ACME_APPLIANCE_CONFIG="$CONFIG" \
    ACME_APPLIANCE_REDEPLOY=1 \
    "$PYTHON" -m uapp.plugins.pa_acme.deploy_certificate 2>&1 | tee -a "$LOG"; then
  log "OK: redeployed '$DOMAIN' to its configured deploy target(s)"
else
  log "FAILED: redeploy of '$DOMAIN' (see output above; full deploy log entries are also in $LOG)"
  exit 1
fi
