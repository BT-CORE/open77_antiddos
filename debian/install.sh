#!/usr/bin/env bash
# Install or update the Open77 anti-DDoS guard in /opt/ddos. Run as root from this folder.
# This folder can be anywhere, including /opt/ddos itself.
# Idempotent: an existing /etc/open77-ddos/config.json is never overwritten.
set -euo pipefail

APP_DIR="${OPEN77_DDOS_DIR:-/opt/ddos}"
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo ./install.sh" >&2; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

command -v python3 >/dev/null || apt-get install -y -qq python3
command -v iptables >/dev/null || apt-get install -y -qq iptables
command -v ss >/dev/null || apt-get install -y -qq iproute2

# UDP flow counting reads /proc/net/nf_conntrack, which only exists once the module is loaded.
modprobe nf_conntrack 2>/dev/null || echo "warning: nf_conntrack unavailable, UDP flow counting disabled" >&2
echo nf_conntrack > /etc/modules-load.d/open77-ddos.conf

install -d "$APP_DIR" /etc/open77-ddos
if [ "$HERE" != "$(cd "$APP_DIR" && pwd)" ]; then
  install -m 0644 "$HERE"/*.py "$APP_DIR/"
fi
[ -f /etc/open77-ddos/config.json ] || install -m 0644 "$HERE/config.json" /etc/open77-ddos/config.json
# The unit file always points at /opt/ddos; rewrite the path when another directory is used.
sed "s#/opt/ddos/#$APP_DIR/#" "$HERE/open77-ddos.service" > /etc/systemd/system/open77-ddos.service
chmod 0644 /etc/systemd/system/open77-ddos.service

# Validate the configuration before (re)starting the service.
OPEN77_DDOS_CONFIG=/etc/open77-ddos/config.json python3 -c \
  "import sys; sys.path.insert(0, '$APP_DIR'); from config import load_config; load_config(); print('config ok')"

python3 "$APP_DIR/antiflood.py" --banner
python3 "$APP_DIR/antiflood.py" --version

systemctl daemon-reload
systemctl enable --now open77-ddos
systemctl restart open77-ddos
echo "Follow the logs with: journalctl -a -f -u open77-ddos"
