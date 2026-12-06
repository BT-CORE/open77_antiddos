"""Configuration loading and validation for open77-ddos."""

import ipaddress
import json
import logging
import math
import os
import sys
from dataclasses import dataclass

from targets import parse_target

LOG = logging.getLogger("open77-ddos")
IS_WINDOWS = sys.platform == "win32"
# Folder holding the program (the exe when frozen): config.json (Windows) and ip/ live here.
APP_DIR = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
COUNTRY_DIR = os.path.join(os.path.dirname(APP_DIR) if os.path.basename(APP_DIR) == "src"
                           and not getattr(sys, "frozen", False) else APP_DIR, "ip")
if IS_WINDOWS:
    _DATA_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "open77-ddos")
    # config.json sits next to the exe: the same file whether launched by hand or by the task.
    DEFAULT_CONFIG_PATH = os.path.join(APP_DIR, "config.json")
    _STATE_FILE = os.path.join(_DATA_DIR, "state.json")
    _BAN_LOG_FILE = os.path.join(_DATA_DIR, "bans.jsonl")
else:
    DEFAULT_CONFIG_PATH = "/etc/open77-ddos/config.json"
    _STATE_FILE = "/var/lib/open77-ddos/state.json"
    _BAN_LOG_FILE = "/var/lib/open77-ddos/bans.jsonl"
MAX_PORTS = 15  # iptables multiport limit

DEFAULTS = {
    "TcpPorts": [11779],
    "UdpPorts": [11778],
    "WindowSeconds": 5,
    "MaxTcpFlows": 100,
    "MaxSynRecv": 50,
    "MaxUdpFlows": 20,
    "PollIntervalSeconds": 1,
    "EnableFirewallBlock": True,
    "BanBaseSeconds": 60,
    "BanMaxSeconds": 86400,
    "StrikeResetSeconds": 86400,
    "Allowlist": ["127.0.0.0/8", "::1/128"],
    "UdpRateLimit": {"Enabled": True, "PerSecond": 2000, "Burst": 4000},
    "CountryFilter": [],
    "StateFile": _STATE_FILE,
    "BanLogFile": _BAN_LOG_FILE,
}


class ConfigError(ValueError):
    """Raised when the configuration file is invalid."""


@dataclass(frozen=True)
class Config:
    tcp_ports: tuple
    udp_ports: tuple
    window_seconds: float
    max_tcp_flows: int
    max_syn_recv: int
    max_udp_flows: int
    poll_interval: float
    enable_firewall_block: bool
    ban_base_seconds: int
    ban_max_seconds: int
    strike_reset_seconds: int
    allowlist: tuple
    udp_rate_enabled: bool
    udp_rate_per_second: int
    udp_rate_burst: int
    country_filter: tuple
    state_file: str
    ban_log_file: str


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ConfigError(message)


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _ports(value, key: str) -> tuple:
    ok = isinstance(value, list) and all(
        isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in value
    )
    _require(ok, f"{key} must be a list of ports between 1 and 65535")
    _require(len(value) <= MAX_PORTS, f"{key} accepts at most {MAX_PORTS} ports")
    return tuple(value)


def _number(value, key: str, minimum: float, integer: bool = False):
    ok = _is_number(value) and minimum <= value <= sys.maxsize and math.isfinite(value)
    if integer:
        ok = ok and isinstance(value, int)
    kind = "an integer" if integer else "a number"
    _require(ok, f"{key} must be {kind} >= {minimum}")
    return value


def _allowlist(value) -> tuple:
    _require(isinstance(value, list), "Allowlist must be a list of IPs or CIDRs")
    networks = []
    for entry in value:
        try:
            if not isinstance(entry, str) or "%" in entry:
                raise ValueError("expected an unscoped IP address or CIDR")
            networks.append(parse_target(str(ipaddress.ip_network(entry, strict=False))))
        except ValueError as exc:
            raise ConfigError(f"Allowlist entry {entry!r} is not an IP or CIDR") from exc
    return tuple(networks)


def _rate_limit(user_value) -> dict:
    _require(isinstance(user_value, dict), "UdpRateLimit must be an object")
    defaults = DEFAULTS["UdpRateLimit"]
    unknown = set(user_value) - set(defaults)
    _require(not unknown, f"Unknown UdpRateLimit keys: {sorted(unknown)}")
    merged = {**defaults, **user_value}
    _require(isinstance(merged["Enabled"], bool), "UdpRateLimit.Enabled must be a boolean")
    _number(merged["PerSecond"], "UdpRateLimit.PerSecond", 1, integer=True)
    _number(merged["Burst"], "UdpRateLimit.Burst", 1, integer=True)
    return merged


def _country_filter(value) -> tuple:
    """Two-letter country codes, as a list or a comma separated string ("ru, cn")."""
    if isinstance(value, str):
        value = [part for part in value.split(",") if part.strip()]
    _require(isinstance(value, list), "CountryFilter must be a list of country codes such as [\"ru\", \"cn\"]")
    codes = []
    for entry in value:
        code = entry.strip().lower() if isinstance(entry, str) else None
        _require(code is not None and len(code) == 2 and code.isascii() and code.isalpha(),
                 f"CountryFilter entry {entry!r} is not a two-letter country code")
        if code not in codes:
            codes.append(code)
    return tuple(codes)


def parse_config(user: dict) -> Config:
    """Validate a user config (partial allowed) and return a frozen Config."""
    _require(isinstance(user, dict), "Config root must be a JSON object")
    unknown = set(user) - set(DEFAULTS)
    _require(not unknown, f"Unknown config keys: {sorted(unknown)}")
    raw = {**DEFAULTS, **user}

    tcp_ports = _ports(raw["TcpPorts"], "TcpPorts")
    udp_ports = _ports(raw["UdpPorts"], "UdpPorts")
    _require(tcp_ports or udp_ports, "TcpPorts and UdpPorts cannot both be empty")
    _require(isinstance(raw["EnableFirewallBlock"], bool), "EnableFirewallBlock must be a boolean")
    rate = _rate_limit(raw["UdpRateLimit"])

    base = _number(raw["BanBaseSeconds"], "BanBaseSeconds", 1, integer=True)
    maximum = _number(raw["BanMaxSeconds"], "BanMaxSeconds", 1, integer=True)
    _require(maximum >= base, "BanMaxSeconds must be >= BanBaseSeconds")

    return Config(
        tcp_ports=tcp_ports,
        udp_ports=udp_ports,
        window_seconds=_number(raw["WindowSeconds"], "WindowSeconds", 1),
        max_tcp_flows=_number(raw["MaxTcpFlows"], "MaxTcpFlows", 0, integer=True),
        max_syn_recv=_number(raw["MaxSynRecv"], "MaxSynRecv", 0, integer=True),
        max_udp_flows=_number(raw["MaxUdpFlows"], "MaxUdpFlows", 0, integer=True),
        poll_interval=_number(raw["PollIntervalSeconds"], "PollIntervalSeconds", 0.1),
        enable_firewall_block=raw["EnableFirewallBlock"],
        ban_base_seconds=base,
        ban_max_seconds=maximum,
        strike_reset_seconds=_number(raw["StrikeResetSeconds"], "StrikeResetSeconds", 1, integer=True),
        allowlist=_allowlist(raw["Allowlist"]),
        udp_rate_enabled=rate["Enabled"],
        udp_rate_per_second=rate["PerSecond"],
        udp_rate_burst=rate["Burst"],
        country_filter=_country_filter(raw["CountryFilter"]),
        state_file=str(raw["StateFile"]),
        ban_log_file=str(raw["BanLogFile"]),
    )


def load_config(path=None) -> Config:
    """Load the config file; a missing file means built-in defaults."""
    path = path or os.environ.get("OPEN77_DDOS_CONFIG", DEFAULT_CONFIG_PATH)
    if not os.path.exists(path):
        LOG.warning("No config file at %s: using built-in defaults", path)
        return parse_config({})
    LOG.info("Using config file %s", path)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return parse_config(json.load(handle))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from exc
