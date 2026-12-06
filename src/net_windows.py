"""Windows readers for the TCP table, built on iphlpapi (no subprocess)."""

import ctypes
import ipaddress
import socket
import struct
from ctypes import wintypes
from dataclasses import dataclass
from typing import Iterator, Optional

from targets import parse_target

TCP_ESTABLISHED = "ESTABLISHED"
TCP_SYN_RECV = "SYN_RECV"

AF_INET = 2
AF_INET6 = 23
TCP_TABLE_OWNER_PID_ALL = 5
MIB_STATE_ESTAB = 5
MIB_STATE_SYN_RCVD = 4
MIB_STATE_DELETE_TCB = 12
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NOT_SUPPORTED = 50
NO_ERROR = 0
_STATES = {MIB_STATE_ESTAB: TCP_ESTABLISHED, MIB_STATE_SYN_RCVD: TCP_SYN_RECV}


@dataclass(frozen=True)
class TcpRow:
    local_port: int
    remote_ip: str
    remote_port: int
    state: str


class _Row4(ctypes.Structure):
    _fields_ = [("state", wintypes.DWORD), ("local_addr", wintypes.DWORD),
                ("local_port", wintypes.DWORD), ("remote_addr", wintypes.DWORD),
                ("remote_port", wintypes.DWORD), ("pid", wintypes.DWORD)]


class _Row6(ctypes.Structure):
    _fields_ = [("local_addr", ctypes.c_ubyte * 16), ("local_scope", wintypes.DWORD),
                ("local_port", wintypes.DWORD), ("remote_addr", ctypes.c_ubyte * 16),
                ("remote_scope", wintypes.DWORD), ("remote_port", wintypes.DWORD),
                ("state", wintypes.DWORD), ("pid", wintypes.DWORD)]


class _SetRow4(ctypes.Structure):
    _fields_ = [("state", wintypes.DWORD), ("local_addr", wintypes.DWORD),
                ("local_port", wintypes.DWORD), ("remote_addr", wintypes.DWORD),
                ("remote_port", wintypes.DWORD)]


def _port(value: int) -> int:
    """Ports are stored big-endian in the low 16 bits of a DWORD."""
    return socket.ntohs(value & 0xFFFF)


def _ip4(value: int) -> str:
    return socket.inet_ntoa(struct.pack("<L", value))


def _ip6(raw) -> str:
    address = ipaddress.IPv6Address(bytes(raw))
    return str(address.ipv4_mapped) if address.ipv4_mapped else str(address)


def _fetch_table(family: int) -> Optional[bytes]:
    iphlpapi = ctypes.windll.iphlpapi
    size = wintypes.DWORD(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
    for _ in range(3):  # the table can grow between the two calls
        buffer = ctypes.create_string_buffer(size.value)
        result = iphlpapi.GetExtendedTcpTable(
            buffer, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
        if result == NO_ERROR:
            return buffer.raw
        if result == ERROR_NOT_SUPPORTED:
            return None
        if result != ERROR_INSUFFICIENT_BUFFER:
            raise OSError(result, "GetExtendedTcpTable failed")
    raise OSError(ERROR_INSUFFICIENT_BUFFER, "TCP table changed repeatedly while reading")


def _rows(family: int, row_type) -> Iterator:
    raw = _fetch_table(family)
    if raw is None:
        return
    count = struct.unpack_from("<L", raw, 0)[0]
    stride = ctypes.sizeof(row_type)
    for index in range(count):
        yield row_type.from_buffer_copy(raw, 4 + index * stride)


def read_tcp() -> Iterator[TcpRow]:
    for row in _rows(AF_INET, _Row4):
        yield TcpRow(_port(row.local_port), _ip4(row.remote_addr), _port(row.remote_port),
                     _STATES.get(row.state, str(row.state)))
    for row in _rows(AF_INET6, _Row6):
        yield TcpRow(_port(row.local_port), _ip6(row.remote_addr), _port(row.remote_port),
                     _STATES.get(row.state, str(row.state)))


def read_udp_flows(ports: frozenset) -> Optional[list]:
    """Windows keeps no per-source table for UDP sockets: not available."""
    return None


def reset_ipv4_connections(target: str, ports: tuple) -> None:
    """Force-close established IPv4 connections from an IP or range (SetTcpEntry, admin only)."""
    network = parse_target(target)
    if not ports or network.version != 4:
        return
    for row in _rows(AF_INET, _Row4):
        if row.state != MIB_STATE_ESTAB or _port(row.local_port) not in ports:
            continue
        if ipaddress.IPv4Address(_ip4(row.remote_addr)) not in network:
            continue
        victim = _SetRow4(MIB_STATE_DELETE_TCB, row.local_addr, row.local_port,
                          row.remote_addr, row.remote_port)
        ctypes.windll.iphlpapi.SetTcpEntry(ctypes.byref(victim))
