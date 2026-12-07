#!/usr/bin/env bash
# Install or update the Open77 anti-DDoS guard in /opt/ddos. Run as root from this folder.
# This folder can be anywhere, including /opt/ddos itself.
# Idempotent: an existing /etc/open77-ddos/config.json is never overwritten.
set -euo pipefail

APP_DIR="${OPEN77_DDOS_DIR:-/opt/ddos}"
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo ./install.sh" >&2; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

require_trusted_path() {
  local path="$1" owner mode
  while [ "$path" != / ]; do
    if [ -L "$path" ]; then
      echo "refusing symbolic link: $path" >&2
      exit 1
    fi
    if [ -e "$path" ]; then
      read -r owner mode < <(stat -c '%u %a' -- "$path")
      if [ "$owner" != 0 ] || (( (8#$mode & 022) != 0 )); then
        echo "refusing path writable by non-root users: $path" >&2
        exit 1
      fi
    fi
    path="$(dirname -- "$path")"
  done
}

if [[ ! "$APP_DIR" =~ ^(/[a-zA-Z0-9._-]+)+$ ]] || [ "$(realpath -ms -- "$APP_DIR")" != "$APP_DIR" ]; then
  echo "OPEN77_DDOS_DIR must be a normalized absolute directory path" >&2
  exit 1
fi
require_trusted_path "$APP_DIR/ip"
require_trusted_path /etc/open77-ddos/config.json
require_trusted_path /etc/systemd/system/open77-ddos.service
require_trusted_path /etc/modules-load.d/open77-ddos.conf
require_trusted_path /var/lib/open77-ddos
if [ -d "$APP_DIR" ] && [ -n "$(find "$APP_DIR" -xdev \( -type l -o ! -user root -o -perm /022 \) -print -quit)" ]; then
  echo "refusing unsafe files in $APP_DIR" >&2
  exit 1
fi

command -v python3 >/dev/null || apt-get install -y -qq python3
command -v iptables >/dev/null || apt-get install -y -qq iptables
command -v ss >/dev/null || apt-get install -y -qq iproute2

# UDP flow counting uses procfs first and the conntrack command when procfs is unavailable.
modprobe nf_conntrack 2>/dev/null || echo "warning: could not load nf_conntrack" >&2
if [ ! -r /proc/net/nf_conntrack ] && ! command -v conntrack >/dev/null; then
  apt-get install -y -qq conntrack || echo "warning: could not install conntrack; UDP flow counting may be unavailable" >&2
fi
echo nf_conntrack > /etc/modules-load.d/open77-ddos.conf

install -d -o root -g root -m 0755 "$APP_DIR" /etc/open77-ddos
if [ "$HERE" != "$(cd "$APP_DIR" && pwd)" ]; then
  install -o root -g root -m 0644 "$HERE"/*.py "$APP_DIR/"
  install -d -o root -g root -m 0755 "$APP_DIR/ip"
  for file in "$HERE"/ip/[a-z][a-z].json; do
    [ -f "$file" ] && [ ! -L "$file" ] || { echo "missing or unsafe bundled country data" >&2; exit 1; }
    install -o root -g root -m 0644 "$file" "$APP_DIR/ip/"
  done
  for file in "$APP_DIR"/ip/[a-z][a-z].json; do
    [ -f "$HERE/ip/${file##*/}" ] || rm -f -- "$file"
  done
fi
[ -f /etc/open77-ddos/config.json ] || install -o root -g root -m 0644 "$HERE/config.json" /etc/open77-ddos/config.json
# The unit file always points at /opt/ddos; rewrite the path when another directory is used.
sed "s#/opt/ddos/#$APP_DIR/#" "$HERE/open77-ddos.service" > /etc/systemd/system/open77-ddos.service
chmod 0644 /etc/systemd/system/open77-ddos.service

# Validate the configuration before (re)starting the service.
OPEN77_DDOS_CONFIG=/etc/open77-ddos/config.json /usr/bin/python3 -EsB -c \
  'import sys
sys.path.insert(0, sys.argv[1])
from config import COUNTRY_DIR, load_config
from geofilter import CountryFilter, GeoFilterError
config = load_config()
try:
    CountryFilter.load(COUNTRY_DIR, config.country_filter)
except GeoFilterError as exc:
    print(f"warning: country filter disabled: {exc}", file=sys.stderr)
print("config ok")' "$APP_DIR"

/usr/bin/python3 -EsB "$APP_DIR/antiflood.py" --banner
/usr/bin/python3 -EsB "$APP_DIR/antiflood.py" --version

systemctl daemon-reload
systemctl enable --now open77-ddos
systemctl restart open77-ddos
echo "Follow the logs with: journalctl -a -f -u open77-ddos"
