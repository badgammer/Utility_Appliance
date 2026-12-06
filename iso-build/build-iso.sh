#!/usr/bin/env bash
#
# Builds an unattended install ISO from a stock Rocky Linux 10 (or 9) boot/DVD/minimal ISO: adds this
# repo's source and ks.cfg, and edits the boot menu(s) to load the kickstart automatically.
#
# Unlike the previous version this does NOT mount the ISO or rebuild its boot records by hand. It asks
# xorriso to copy the original ISO and replay its existing boot configuration ("-boot_image any replay"),
# so it works whatever boot layout the base ISO has (UEFI-only, isolinux + UEFI, ...), and keeps the
# original volume label (which the installer's inst.stage2=hd:LABEL=... argument depends on). No root needed.
#
# NOTE: not tested against a real Rocky 10 ISO yet. Boot the result in a throwaway VM first.
#
# Requirements on YOUR build machine:   sudo dnf install -y xorriso
#
# Usage:
#   ./build-iso.sh /path/to/Rocky-10.x-x86_64-minimal.iso [output.iso]
set -euo pipefail

command -v xorriso >/dev/null || { echo "ERROR: xorriso not found (sudo dnf install -y xorriso)." >&2; exit 1; }

BASE_ISO="${1:?Usage: build-iso.sh /path/to/Rocky-10.x-x86_64-minimal.iso [output.iso]}"
OUT_ISO="${2:-uapp.iso}"
[ -f "$BASE_ISO" ] || { echo "ERROR: base ISO not found at $BASE_ISO" >&2; exit 1; }
[ "$(readlink -f "$BASE_ISO")" != "$(readlink -f "$OUT_ISO" 2>/dev/null || echo "$OUT_ISO")" ] \
  || { echo "ERROR: output must differ from the base ISO." >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "==> Staging appliance source (without .git, venv, tests, caches)..."
mkdir -p "$WORK_DIR/uapp-src"
tar -C "$REPO_ROOT" --exclude=.git --exclude=venv --exclude=tests --exclude=iso-build \
    --exclude=__pycache__ --exclude='*.pyc' -cf - . | tar -C "$WORK_DIR/uapp-src" -xf -
cp "$SCRIPT_DIR/ks.cfg" "$WORK_DIR/ks.cfg"

echo "==> Extracting the boot menus that need the kickstart argument..."
MAPS=()
PATCHED=0
for cfg in /EFI/BOOT/grub.cfg /boot/grub2/grub.cfg /isolinux/isolinux.cfg /EFI/BOOT/BOOT.conf; do
  dest="$WORK_DIR/menu$(echo "$cfg" | tr '/' '_')"
  if xorriso -osirrox on -indev "$BASE_ISO" -extract "$cfg" "$dest" >/dev/null 2>&1 && [ -s "$dest" ]; then
    chmod u+w "$dest"
    case "$cfg" in
      *isolinux.cfg) sed -i -E 's#^([[:space:]]*append[[:space:]].*)$#\1 inst.ks=cdrom:/ks.cfg#' "$dest" ;;
      *)             sed -i -E 's#^([[:space:]]*(linux|linuxefi)[[:space:]]+[^ ]*vmlinuz.*)$#\1 inst.ks=cdrom:/ks.cfg#' "$dest" ;;
    esac
    if grep -q 'inst.ks=cdrom:/ks.cfg' "$dest"; then
      MAPS+=(-map "$dest" "$cfg")
      PATCHED=$((PATCHED + 1))
      echo "    patched $cfg"
    else
      echo "    $cfg found but no kernel line matched; left unchanged"
    fi
  fi
done
if [ "$PATCHED" -eq 0 ]; then
  echo "ERROR: found no boot menu to patch in $BASE_ISO. Not producing an ISO that would not auto-install." >&2
  exit 1
fi

echo "==> Writing $OUT_ISO (original boot records replayed)..."
xorriso -indev "$BASE_ISO" -outdev "$OUT_ISO" \
  -map "$WORK_DIR/ks.cfg" /ks.cfg \
  -map "$WORK_DIR/uapp-src" /uapp-src \
  "${MAPS[@]}" \
  -boot_image any replay \
  -commit

echo ""
echo "==> Done: $OUT_ISO"
echo "    Hyper-V Gen 2: create the VM with the 'Microsoft UEFI Certificate Authority' Secure Boot template"
echo "    (or Secure Boot off), and confirm the VM sees an x86-64-v3 CPU (see README, Rocky 10 notes)."
