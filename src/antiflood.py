#!/usr/bin/env python3
"""Open77 anti-flood guard: escalating temporary IP bans (60s x number of strikes).

Entry point shared by the Debian and Windows builds; the platform backend is
selected at import time.
"""

import argparse
import logging
import os
import signal
import sys
import threading

from banner import print_banner
from config import COUNTRY_DIR, ConfigError, load_config
from geofilter import CountryFilter, GeoFilterError
from guard import Guard, setup_audit_log
from version import __version__

if sys.platform == "win32":
    from firewall_windows import FirewallError, WindowsFirewall as Firewall
    from net_windows import read_tcp, read_udp_flows
else:
    from firewall_linux import FirewallError, LinuxFirewall as Firewall
    from net_linux import read_tcp, read_udp_flows

LOG = logging.getLogger("open77-ddos")


def _is_admin() -> bool:
    if sys.platform == "win32":
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def _run_loop(guard: Guard, interval: float, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            guard.scan_once()
        except Exception:  # keep guarding even if one scan fails
            LOG.exception("Scan failed")
        stop.wait(interval)


def main() -> int:
    parser = argparse.ArgumentParser(description="Open77 anti-flood guard")
    parser.add_argument("--config", help="path to config.json")
    parser.add_argument("--banner", action="store_true", help="print the RS77 logo and exit")
    parser.add_argument("--version", action="version", version=f"open77-ddos {__version__}")
    args = parser.parse_args()
    print_banner()
    if args.banner:
        return 0
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        LOG.error("Invalid configuration: %s", exc)
        return 2
    if not _is_admin():
        LOG.error("Administrator/root rights are required (firewall and socket control)")
        return 1

    setup_audit_log(config.ban_log_file)
    geo = None
    if config.country_filter:
        try:
            geo = CountryFilter.load(COUNTRY_DIR, config.country_filter)
        except GeoFilterError as exc:
            LOG.error("Country filter disabled: %s. Flood thresholds remain active.", exc)
        else:
            LOG.info("Country filter: %s (%d ranges)", ", ".join(c.upper() for c in geo.countries), geo.range_count())
            if not config.tcp_ports:
                LOG.warning("Country filter has no effect until a TCP port is configured")
    guard = Guard(config, Firewall(config), read_tcp, read_udp_flows, geo=geo)
    try:
        guard.start()
    except FirewallError as exc:
        LOG.error("Firewall setup failed: %s", exc)
        return 1

    LOG.info("open77-ddos v%s", __version__)
    LOG.info("Guarding TCP %s / UDP %s | ban %ss x strikes (max %ss) | firewall blocking: %s",
             list(config.tcp_ports), list(config.udp_ports), config.ban_base_seconds,
             config.ban_max_seconds, "ON" if config.enable_firewall_block else "OFF (dry run)")

    stop = threading.Event()
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stop.set())
    _run_loop(guard, config.poll_interval, stop)
    guard.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
