"""Linux readers for the kernel connection tables (/proc and conntrack)."""

import ipaddress
import shutil
import socket
import struct
import subprocess
from dataclasses import dataclass
from typing import Iterator, Optional

TCP_ESTABLISHED = "ESTABLISHED"
TCP_SYN_RECV = "SYN_RECV"
_STATES = {"01": TCP_ESTABLISHED, "03": TCP_SYN_RECV}
CONNTRACK_PATH = "/proc/net/nf_conntrack"
CONNTRACK_TIMEOUT_SECONDS = 1


@dataclass(frozen=True)
class TcpRow:
    local_port: int
    remote_ip: str
    remote_port: int
    state: str


def normalize_ip(address) -> str:
    """Return the canonical text form; IPv4-mapped IPv6 collapses to IPv4.

    A dual-stack listener reports IPv4 clients as ::ffff:a.b.c.d in
    /proc/net/tcp6; without this they would escape IPv4 bans.
    """
    if address.version == 6 and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)


def _hex_to_ip(hexaddr: str, ipv6: bool) -> str:
    if not ipv6:
        return str(ipaddress.IPv4Address(socket.inet_ntoa(struct.pack("<L", int(hexaddr, 16)))))
    words = struct.unpack("<4I", bytes.fromhex(hexaddr))
    packed = b"".join(struct.pack(">I", word) for word in words)
    return normalize_ip(ipaddress.IPv6Address(packed))


def parse_proc_tcp(text: str, ipv6: bool) -> Iterator[TcpRow]:
    """Parse the content of /proc/net/tcp or /proc/net/tcp6, skipping bad rows."""
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4:
            continue
        try:
            _, local_port_hex = fields[1].split(":")
            remote_ip_hex, remote_port_hex = fields[2].split(":")
            yield TcpRow(
                local_port=int(local_port_hex, 16),
                remote_ip=_hex_to_ip(remote_ip_hex, ipv6),
                remote_port=int(remote_port_hex, 16),
                state=_STATES.get(fields[3], fields[3]),
            )
        except ValueError:
            continue


def read_tcp() -> Iterator[TcpRow]:
    for path, ipv6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
        except FileNotFoundError:
            continue
        yield from parse_proc_tcp(text, ipv6)


def parse_conntrack_udp(text: str, ports: frozenset) -> Iterator[tuple]:
    """Yield (source_ip, source_port) of UDP flows aimed at one of `ports`.

    Only the first (original direction) tuple of each conntrack row is read.
    """
    for line in text.splitlines():
        tokens = line.split()
        if len(tokens) < 3 or tokens[2] != "udp":
            continue
        values = {}
        for token in tokens[3:]:
            key, _, value = token.partition("=")
            if key in ("src", "sport", "dport") and key not in values:
                values[key] = value
        try:
            if int(values["dport"]) in ports:
                yield normalize_ip(ipaddress.ip_address(values["src"])), int(values["sport"])
        except (KeyError, ValueError):
            continue


def read_udp_flows(ports: frozenset) -> Optional[list]:
    """Prefer procfs and fall back to the read-only conntrack netlink interface."""
    try:
        with open(CONNTRACK_PATH, "r", encoding="utf-8") as handle:
            return list(parse_conntrack_udp(handle.read(), ports))
    except (FileNotFoundError, PermissionError):
        return _read_udp_flows_cli(ports)


def _read_udp_flows_cli(ports: frozenset) -> Optional[list]:
    tool = shutil.which("conntrack")
    if tool is None:
        return None
    arguments = [tool, "-L", "-p", "udp", "-o", "extended"]
    if len(ports) == 1:
        arguments += ["--dport", str(next(iter(ports)))]
    flows = []
    for family in ("ipv4", "ipv6"):
        try:
            result = subprocess.run(arguments + ["-f", family], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                                    timeout=CONNTRACK_TIMEOUT_SECONDS, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode:
            return None  # An incomplete snapshot would make surviving flows appear new.
        flows.extend(parse_conntrack_udp(result.stdout, ports))
    return flows
