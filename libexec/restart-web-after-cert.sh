#!/bin/bash
# Runs as ROOT, started by uapp-web-restart.path when /etc/uapp/web-tls/restart-requested exists.
#
# What root does here is deliberately tiny: remove the marker, wait for background jobs, `systemctl restart`.
# Everything that reads or writes certificate files (probe, rollback, alert) runs as the service account via
# `runuser`, so a symbolic link planted in the service account's directories can never make root overwrite
# an arbitrary file.
#
# Environment overrides exist so the script can be tested off-appliance; under systemd none are set.
set -u

HOME_DIR="${UAPP_HOME:-/opt/uapp}"
ETC_DIR="${UAPP_ETC:-/etc/uapp}"
RUN_DIR="${UAPP_RUN:-/run/uapp}"
SVC_USER="${UAPP_USER:-uapp}"
TLS_DIR="${UAPP_WEB_TLS_DIR:-$ETC_DIR/web-tls}"
LOG_FILE="${UAPP_LOG_FILE:-${UAPP_LOG:-/var/log/uapp}/uapp.log}"
MARK="$TLS_DIR/restart-requested"
WAIT_IDLE="${UAPP_RESTART_WAIT_IDLE:-900}"      # seconds to wait for running jobs before restarting anyway
POLL="${UAPP_RESTART_POLL:-5}"
PROBE_WAIT="${UAPP_PROBE_WAIT:-45}"             # seconds to wait for the UI to answer after a restart
PY="$HOME_DIR/venv/bin/python"
export PYTHONPATH="$HOME_DIR${PYTHONPATH:+:$PYTHONPATH}" PYTHONDONTWRITEBYTECODE=1
export UAPP_ETC="$ETC_DIR" UAPP_RUN="$RUN_DIR"

log() {
  local line
  line="$(date -u +%Y-%m-%dT%H:%M:%SZ) web-cert: $*"
  echo "$line"
  # Append only to a log that already exists (the installer creates it owned by the service account);
  # creating it here as root would lock the service account out of its own log.
  [ -f "$LOG_FILE" ] && echo "$line" >> "$LOG_FILE"
}
as_svc() { runuser -u "$SVC_USER" -- "$@"; }
# probe WAIT [--record]: --record stores the result for the UI. It is used ONLY for the first probe: the probe
# after a rollback must not record "ok", or it would overwrite the "rolled_back" outcome the operator needs to see.
probe() { local wait="$1"; shift; as_svc "$PY" -m uapp webcert probe --wait "$wait" --expect-file "$TLS_DIR/webui.crt" "$@"; }

[ -e "$MARK" ] || { log "no restart marker; nothing to do"; exit 0; }
rm -f "$MARK"        # first, so nothing below can retrigger this unit in a loop

# A job started from the web UI runs inside the web service's cgroup and is killed by a restart.
start=$(date +%s)
announced=""
while find "$RUN_DIR/plugins" -name '*.lock' -type f 2>/dev/null | grep -q .; do
  if [ $(( $(date +%s) - start )) -ge "$WAIT_IDLE" ]; then
    log "jobs still running after ${WAIT_IDLE}s (stale lock?); restarting anyway"
    break
  fi
  [ -z "$announced" ] && { log "waiting for running jobs to finish before restarting the web UI"; announced=1; }
  sleep "$POLL"
done

rm -f "$MARK"        # coalesce certificates installed while we were waiting into this one restart
log "restarting uapp-web.service to load the new certificate"
systemctl restart uapp-web.service

if probe "$PROBE_WAIT" --record; then
  log "web UI is up and serving the new certificate"
  exit 0
fi

log "the web UI did not come up with the new certificate; rolling back to the previous one"
as_svc "$PY" -m uapp webcert rollback
rc=$?
systemctl restart uapp-web.service
if [ "$rc" -eq 0 ] && probe "$PROBE_WAIT"; then
  log "rolled back: the web UI is serving the previous certificate again"
  detail="The new web certificate could not be used, so the previous one was restored."
else
  log "ROLLBACK DID NOT RESTORE THE WEB UI. On the console: sudo uappctl webcert status; sudo journalctl -u uapp-web -n 40"
  detail="The new web certificate could not be used and the automatic rollback did not bring the web UI back. Console access is needed."
fi
# pa-acme declares this event; if that plugin is not enabled the call does nothing and exits 0.
as_svc "$PY" -m uapp notify event pa-acme.appliance_cert_rollback --key "$(hostname)" --detail "$detail" >/dev/null 2>&1
exit 1
