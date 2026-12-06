#!/usr/bin/env bash
# Remove the Open77 anti-DDoS guard. Run as root. Config, state and logs are kept.
set -euo pipefail

APP_DIR="${OPEN77_DDOS_DIR:-/opt/ddos}"
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo ./uninstall.sh" >&2; exit 1; }
if [[ ! "$APP_DIR" =~ ^(/[a-zA-Z0-9._-]+)+$ ]] || [ "$(realpath -ms -- "$APP_DIR")" != "$APP_DIR" ] ||
   [ "$(realpath -m -- "$APP_DIR")" != "$APP_DIR" ] || [ -L "$APP_DIR/ip" ]; then
  echo "OPEN77_DDOS_DIR must be a normalized absolute directory path without links" >&2
  exit 1
fi

# Stopping the service lifts the OPEN77_DDOS chain and every ban (clean shutdown).
systemctl disable --now open77-ddos 2>/dev/null || true
rm -f /etc/systemd/system/open77-ddos.service /etc/modules-load.d/open77-ddos.conf
systemctl daemon-reload

# If this folder (with install.sh) is the one living in $APP_DIR, those files are the sources: keep them.
if [ -f "$APP_DIR/install.sh" ]; then
  echo "Kept $APP_DIR (it holds the sources and install.sh)."
else
  rm -f "$APP_DIR"/*.py
  rm -f -- "$APP_DIR"/ip/[a-z][a-z].json
  rmdir "$APP_DIR/ip" 2>/dev/null || true
  rmdir "$APP_DIR" 2>/dev/null || true
fi
echo "Removed. Kept: /etc/open77-ddos (config), /var/lib/open77-ddos (state and audit), and any legacy logs in /var/log/open77-ddos."
