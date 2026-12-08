#!/usr/bin/env bash
# Installs (or updates) the utility appliance core on Rocky Linux 10 (written and checked against EL10;
# EL9 should also work but is not the target). Idempotent: run it again
# after pulling new code. It installs the CORE only; plugins are enabled afterwards with
#
#     sudo uappctl plugin enable <id>        # e.g. pa-acme
#
# Usage (as root, from a checkout of this repository):
#     sudo bash ./install.sh
#
# What it does, in order:
#   1. OS packages the core needs (python3, openssl, git)
#   2. copies this tree to /opt/uapp (never .git, venv, tests, iso-build) and builds /opt/uapp/venv
#   3. creates the 'uapp' service account and /etc/uapp, /var/lib/uapp, /var/log/uapp, /run/uapp
#   4. generates a self-signed TLS certificate for the web UI (only if none exists)
#   5. installs the systemd units, the sudoers rule for System Updates, firewalld port 8443
#   6. starts the web UI, and re-applies every already-enabled plugin whose code changed (update path)
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOME_DIR="${UAPP_HOME:-/opt/uapp}"
SERVICE_USER="uapp"
ETC_DIR="${UAPP_ETC:-/etc/uapp}"
VAR_DIR="${UAPP_VAR:-/var/lib/uapp}"
LOG_DIR="${UAPP_LOG:-/var/log/uapp}"

log() { echo "[install] $*"; }

# Inside a kickstart %post chroot (or any host without a running systemd) units can only be enabled,
# not started, and daemon-reload / tmpfiles / firewall-cmd talk to a daemon that is not there.
SYSTEMD_UP=0
[ -d /run/systemd/system ] && SYSTEMD_UP=1

if [ "$(id -u)" -ne 0 ]; then
  echo "Must be run as root (use sudo)." >&2
  exit 1
fi
if [ ! -f "$SRC_DIR/uapp/__init__.py" ]; then
  echo "ERROR: $SRC_DIR does not look like the uapp source tree (uapp/__init__.py not found)." >&2
  exit 1
fi

# Rocky Linux 10 needs an x86-64-v3 CPU. If this script is running, the OS booted, so that is satisfied
# here; a VM can still lose it on migration if the hypervisor masks CPU features (see README).
EL_MAJOR="$( . /etc/os-release 2>/dev/null; echo "${VERSION_ID%%.*}" )"
case "$EL_MAJOR" in
  10) ;;
  9)  echo "NOTE: this is EL9. The appliance targets Rocky Linux 10; EL9 is expected to work but is not what it was prepared for." ;;
  *)  echo "WARNING: unrecognised OS (VERSION_ID major '${EL_MAJOR:-unknown}'). Only Rocky Linux 10 is supported; continuing anyway." >&2 ;;
esac

log "Installing OS packages (python3, python3-pip, openssl, git, rsync)..."
dnf install -y python3 python3-pip openssl git rsync

log "Copying the appliance code to $HOME_DIR..."
mkdir -p "$HOME_DIR"
# Replace code but keep the venv. Files removed upstream are removed here too (unlike the old appliance).
if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete --exclude '.git' --exclude 'venv' --exclude 'tests' --exclude 'iso-build' \
        --exclude '__pycache__' --exclude '*.pyc' "$SRC_DIR"/ "$HOME_DIR"/
else
  find "$SRC_DIR" -mindepth 1 -maxdepth 1 ! -name .git ! -name venv ! -name tests ! -name iso-build \
       -exec cp -r {} "$HOME_DIR"/ \;
fi
# The sudoers source is needed at install time below, so it is read from SRC_DIR, not HOME_DIR.
# A checkout made on Windows (or a zip) loses the executable bit and may carry CRLF line endings,
# either of which makes these fail with "command not found" / "bad interpreter". Fix both here so the
# installer works no matter how the source arrived.
for f in "$HOME_DIR"/bin/uappctl "$HOME_DIR"/libexec/*.sh "$HOME_DIR"/uapp/plugins/*/scripts/*.sh; do
  [ -f "$f" ] || continue
  sed -i 's/\r$//' "$f"
  chmod +x "$f"
done

log "Creating the Python virtual environment and installing core requirements..."
[ -d "$HOME_DIR/venv" ] || python3 -m venv "$HOME_DIR/venv"
"$HOME_DIR/venv/bin/pip" install --quiet --upgrade pip
"$HOME_DIR/venv/bin/pip" install --quiet -r "$HOME_DIR/requirements.txt"

log "Creating service account '$SERVICE_USER' and directories..."
id -u "$SERVICE_USER" >/dev/null 2>&1 || useradd --system --home "$HOME_DIR" --shell /sbin/nologin "$SERVICE_USER"
mkdir -p "$ETC_DIR/plugins" "$VAR_DIR/plugins" "$LOG_DIR/plugins"
touch "$LOG_DIR/uapp.log"
chown -R "$SERVICE_USER:$SERVICE_USER" "$ETC_DIR" "$VAR_DIR" "$LOG_DIR"
chmod 700 "$ETC_DIR"
# Code is owned by root and read-only to the service account: a compromised web process must not be
# able to rewrite its own source (or a plugin's).
chown -R root:root "$HOME_DIR"
chmod -R go-w "$HOME_DIR"

log "Installing runtime directory definitions (/run/uapp)..."
install -m 0644 "$SRC_DIR/systemd/uapp.tmpfiles.conf" /usr/lib/tmpfiles.d/uapp.conf
if [ "$SYSTEMD_UP" -eq 1 ]; then
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/uapp.conf
else
  mkdir -p /run/uapp/system && chown "$SERVICE_USER:$SERVICE_USER" /run/uapp
fi

log "Generating a self-signed TLS certificate for the web UI (if not already present)..."
sudo -u "$SERVICE_USER" env UAPP_ETC="$ETC_DIR" "$HOME_DIR/libexec/generate-selfsigned-cert.sh" "$(hostname -f 2>/dev/null || hostname)"

log "Installing systemd units..."
for unit in "$SRC_DIR"/systemd/uapp-*.service "$SRC_DIR"/systemd/uapp-*.path; do
  [ -f "$unit" ] || continue
  sed 's/\r$//' "$unit" > "/etc/systemd/system/$(basename "$unit")"
  chmod 0644 "/etc/systemd/system/$(basename "$unit")"
done
[ "$SYSTEMD_UP" -eq 1 ] && systemctl daemon-reload

log "Installing the sudoers rule for the System Updates and Plugins pages..."
SUDOERS_DST="/etc/sudoers.d/uapp-updates"
sed 's/\r$//' "$SRC_DIR/iso-build/sudoers.d/uapp-updates" > "$SUDOERS_DST"
chown root:root "$SUDOERS_DST"
chmod 0440 "$SUDOERS_DST"
if command -v visudo >/dev/null 2>&1 && ! visudo -c -f "$SUDOERS_DST" >/dev/null; then
  echo "ERROR: $SUDOERS_DST failed validation -- removing it. The System Updates page will not work." >&2
  rm -f "$SUDOERS_DST"
fi

log "Opening firewalld port 8443/tcp for the web UI (if firewalld is active)..."
if [ "$SYSTEMD_UP" -eq 1 ] && systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-port=8443/tcp
  firewall-cmd --reload
else
  echo "    firewalld is not active -- skipping (open 8443/tcp yourself if you enable a firewall later)."
fi

log "Installing the uappctl command..."
# /usr/sbin, NOT /usr/local/bin: on Rocky/RHEL sudo resets PATH to a secure_path that does not include
# /usr/local/bin, so "sudo uappctl ..." would say "command not found" for a link placed there.
ln -sf "$HOME_DIR/bin/uappctl" /usr/sbin/uappctl
[ -L /usr/local/bin/uappctl ] && rm -f /usr/local/bin/uappctl
# Prove it resolves the way sudo will see it (a minimal PATH), and that it runs.
if ! env -i PATH=/sbin:/bin:/usr/sbin:/usr/bin sh -c 'command -v uappctl >/dev/null'; then
  echo "ERROR: uappctl is not resolvable on sudo's default PATH. Use: sudo $HOME_DIR/bin/uappctl ..." >&2
elif ! /usr/sbin/uappctl plugin list >/dev/null 2>&1; then
  echo "WARNING: 'uappctl plugin list' failed. Run it by hand to see the error." >&2
fi

log "Enabling the web UI, the job worker, the web-certificate restart watcher and the network-change recovery unit..."
systemctl enable uapp-web.service uapp-worker.service uapp-web-restart.path uapp-network-recover.service
if [ "$SYSTEMD_UP" -eq 1 ]; then
  # The worker first: it must be up before timers start queueing work. A restart waits (up to its stop
  # timeout) for a running job to finish, so re-running this installer does not cut a renewal short.
  systemctl restart uapp-worker.service
  systemctl restart uapp-web.service
  systemctl start uapp-web-restart.path

  log "Moving enabled plugins' timers to the job queue (re-rendering their units)..."
  # Appliances installed before the queue existed have timers that run the command directly. This rewrites
  # them to queue a job instead. Idempotent, and a no-op when no enabled plugin has scheduled tasks.
  UAPP_HOME="$HOME_DIR" "$HOME_DIR/bin/uappctl" plugin refresh-units \
    || echo "    WARNING: could not refresh plugin timers; run 'sudo uappctl plugin refresh-units' to see why."

  log "Re-applying enabled plugins whose code changed..."
  # `plugin list` prints STATE 'upgrade' when the version on disk differs from the installed one.
  UAPP_HOME="$HOME_DIR" "$HOME_DIR/bin/uappctl" plugin list | awk '$3 == "upgrade" {print $1}' | while read -r pid; do
    [ -n "$pid" ] || continue
    log "  upgrading plugin $pid"
    UAPP_HOME="$HOME_DIR" "$HOME_DIR/bin/uappctl" plugin upgrade "$pid" \
      || echo "    WARNING: upgrade of $pid failed; run 'sudo uappctl plugin upgrade $pid' to see why."
  done
else
  log "systemd is not running here (kickstart chroot?): the web UI will start on first boot."
fi

cat <<DONE

===================================================================
 Utility appliance core installed.

   Web UI:   https://$(hostname -I 2>/dev/null | awk '{print $1}'):8443/   (first visit creates the admin account)
   Plugins:  open the web UI > Plugins and click Enable (asks for a Linux sudo-user password), or
             sudo uappctl plugin enable pa-acme

 Coming from a standalone PA-LE-APP appliance? After enabling pa-acme:
   sudo uappctl run pa-acme import-legacy --from /etc/acme-appliance --dry-run
===================================================================
DONE
