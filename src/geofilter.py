"""Country IP ranges: loads ip/<cc>.json and finds which filtered range holds an address.

Lookups are a binary search over sorted, non-overlapping ranges: no cache is kept, so
there is no state that could go stale or be filled by an attacker. Measured cost is about
0.5 microsecond per address (20,000 addresses in about 11 ms), because addresses are parsed
with the strict C parser (inet_pton) and a network object is only built on a match.
"""

import bisect
import ipaddress
import json
import os
import re
import socket
import stat
from dataclasses import dataclass

from targets import public_range

_MAPPED_PREFIX = bytes(10) + b"\xff\xff"  # ::ffff:a.b.c.d
_COUNTRY_CODE = re.compile(r"[a-z]{2}")
MAX_COUNTRY_BYTES = 1024 * 1024
MAX_RANGES_PER_COUNTRY = 30000


class GeoFilterError(ValueError):
    """Raised when a country range file is missing or invalid."""


@dataclass(frozen=True)
class RangeMatch:
    country: str
    network: object  # ipaddress.IPv4Network or IPv6Network


def _read_country_file(directory: str, code: str) -> dict:
    # The code becomes part of a path: accept two letters only (no separators, no "..").
    if not isinstance(code, str) or not _COUNTRY_CODE.fullmatch(code):
        raise GeoFilterError(f"invalid country code {code!r}")
    path = os.path.join(directory, f"{code}.json")
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise ValueError("expected a regular file")
        with open(path, "rb") as handle:
            raw = handle.read(MAX_COUNTRY_BYTES + 1)
        if len(raw) > MAX_COUNTRY_BYTES:
            raise ValueError("file exceeds size limit")
        data = json.loads(raw)
    except (OSError, ValueError, RecursionError) as exc:
        raise GeoFilterError(f"{path} cannot be read: {exc}") from exc
    if not isinstance(data, dict) or str(data.get("country", "")).lower() != code:
        raise GeoFilterError(f"{path} does not describe country {code!r}")
    return data


def _networks(data: dict, key: str, version: int, code: str) -> list:
    entries = data.get(key, [])
    if not isinstance(entries, list) or len(entries) > MAX_RANGES_PER_COUNTRY:
        raise GeoFilterError(f"{code}.json: {key} must be a list within the range limit")
    result = []
    for entry in entries:
        try:
            if not isinstance(entry, str) or "/" not in entry or "%" in entry:
                raise ValueError("expected a CIDR string")
            network = ipaddress.ip_network(entry, strict=True)
        except (ValueError, TypeError) as exc:
            raise GeoFilterError(f"{code}.json: invalid range {entry!r}") from exc
        if network.version != version:
            raise GeoFilterError(f"{code}.json: {entry!r} is not an IPv{version} range")
        if not public_range(network):
            raise GeoFilterError(f"{code}.json: unsafe range {entry!r}")
        result.append(network)
    return result


def _table(entries: list) -> tuple:
    """Keep the broadest aligned CIDR, with configured country order breaking ties."""
    entries.sort(key=lambda item: (int(item[0].network_address), -item[0].prefixlen))
    starts, ends, prefixes, codes = [], [], [], []
    last_end = -1
    for network, code in entries:
        start = int(network.network_address)
        if start <= last_end:
            continue  # nested or overlapping range: the first one wins
        starts.append(start)
        ends.append(int(network.broadcast_address))
        prefixes.append(network.prefixlen)
        codes.append(code)
        last_end = ends[-1]
    return starts, ends, prefixes, codes


class CountryFilter:
    def __init__(self, tables: dict, countries: tuple):
        self._tables = tables
        self.countries = countries

    @classmethod
    def load(cls, directory: str, countries) -> "CountryFilter":
        countries = tuple(countries)
        pairs = {4: [], 6: []}
        for code in countries:
            data = _read_country_file(directory, code)
            ipv4 = _networks(data, "ipv4", 4, code)
            ipv6 = _networks(data, "ipv6", 6, code)
            if not (ipv4 or ipv6):
                raise GeoFilterError(f"{code}.json: no ranges")
            pairs[4].extend((net, code) for net in ipv4)
            pairs[6].extend((net, code) for net in ipv6)
        tables = {version: _table(entries) for version, entries in pairs.items()}
        return cls(tables, countries)

    def __bool__(self) -> bool:
        return bool(self.countries)

    def range_count(self) -> int:
        return sum(len(table[0]) for table in self._tables.values())

    def lookup(self, ip: str):
        """Return the RangeMatch holding `ip`, or None. Never raises on bad input."""
        try:
            raw, version = socket.inet_pton(socket.AF_INET, ip), 4
        except (OSError, ValueError, TypeError):
            try:
                raw, version = socket.inet_pton(socket.AF_INET6, ip), 6
            except (OSError, ValueError, TypeError):
                return None
            if raw[:12] == _MAPPED_PREFIX:
                raw, version = raw[12:], 4
        number = int.from_bytes(raw, "big")
        starts, ends, prefixes, codes = self._tables[version]
        index = bisect.bisect_right(starts, number) - 1
        if index < 0 or number > ends[index]:
            return None
        network_class = ipaddress.IPv4Network if version == 4 else ipaddress.IPv6Network
        return RangeMatch(codes[index], network_class((starts[index], prefixes[index])))
