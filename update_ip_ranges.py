#!/usr/bin/env python3
"""Regenerate ip/<cc>.json from the public RIR delegation files (dev tool, standard library only).

Usage: python -I update_ip_ranges.py [--countries ru cn ...]

The files come from the Regional Internet Registries (APNIC for Asia, RIPE NCC for Russia,
Europe and Central Asia). Each record says which country an address block was allocated to.
Data is read as plain text, line by line, and never executed. Adjacent blocks of one country
are merged, so a file holds ranges (CIDR), not single addresses.

Caveat: a registry records where a block was allocated, not where each device physically is.
"""

import argparse
import datetime
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))
from targets import public_range

SOURCES = {
    "apnic": "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest",
    "ripencc": "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest",
}
# Countries included in the distributable datasets.
DEFAULT_COUNTRIES = ["ru", "cn", "hk", "kp", "in", "pk", "bd", "vn", "id", "th", "my", "ph",
                     "ir", "iq", "kz", "uz", "mm", "kh", "lk", "np", "af", "tr", "fr", "ch"]
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ip")
TIMEOUT_SECONDS = 15
DOWNLOAD_DEADLINE_SECONDS = 180
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 4096
_CODE = re.compile(r"[a-z]{2}")


def parse_delegated(lines, wanted: set) -> dict:
    """Return {cc: {"ipv4": [networks], "ipv6": [networks]}} for the wanted countries."""
    found = {code: {"ipv4": [], "ipv6": []} for code in wanted}
    for line in lines:
        fields = line.strip().split("|")
        if len(fields) < 7 or fields[0].startswith("#"):
            continue
        _, code, kind, start, value, _, status = fields[:7]
        code = code.lower()
        if code not in wanted or status not in ("allocated", "assigned"):
            continue
        try:
            if kind == "ipv4":
                first = ipaddress.IPv4Address(start)
                last = ipaddress.IPv4Address(int(first) + int(value) - 1)
                networks = tuple(ipaddress.summarize_address_range(first, last))
                if all(public_range(network) for network in networks):
                    found[code]["ipv4"].extend(networks)
            elif kind == "ipv6":
                network = ipaddress.IPv6Network(f"{start}/{int(value)}", strict=True)
                if public_range(network):
                    found[code]["ipv6"].append(network)
        except ValueError:
            continue  # a malformed record is skipped, never trusted
    return found


def merge(found: dict, extra: dict) -> None:
    for code, families in extra.items():
        for family, networks in families.items():
            found[code][family] += networks


def write_files(found: dict, today: str) -> None:
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    for code, families in sorted(found.items()):
        document = {
            "country": code.upper(),
            "generated": today,
            "source": "RIR delegation files (APNIC, RIPE NCC)",
            "ipv4": _merged_ranges(families["ipv4"], 10),
            "ipv6": _merged_ranges(families["ipv6"], 18),
        }
        path = os.path.join(OUTPUT_DIR, f"{code}.json")
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                             dir=OUTPUT_DIR, delete=False) as handle:
                temp_path = handle.name
                json.dump(document, handle, indent=0)
                handle.write("\n")
            os.replace(temp_path, path)
        finally:
            if temp_path and os.path.exists(temp_path):
                os.unlink(temp_path)
        print(f"{code}.json: {len(document['ipv4'])} IPv4 ranges, {len(document['ipv6'])} IPv6 ranges")


def _merged_ranges(networks, minimum_prefix: int) -> list:
    merged = []
    for network in ipaddress.collapse_addresses(networks):
        merged.extend(map(str, network.subnets(new_prefix=max(minimum_prefix, network.prefixlen))))
    return merged


class HttpsRedirect(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        fp.close()
        raise urllib.error.HTTPError(req.full_url, code, "registry redirect refused", headers, None)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def fetch(url: str):
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("registry URL must use HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": "open77-antiddos-ranges/1"})
    opener = urllib.request.build_opener(HttpsRedirect())
    deadline = time.monotonic() + DOWNLOAD_DEADLINE_SECONDS
    with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
        total = 0
        tail = b""
        while chunk := response.read1(65536):
            total += len(chunk)
            if total > MAX_DOWNLOAD_BYTES or time.monotonic() > deadline:
                raise ValueError("registry download exceeds size or time limit")
            *lines, tail = (tail + chunk).split(b"\n")
            if len(tail) > MAX_LINE_BYTES or any(len(line) > MAX_LINE_BYTES for line in lines):
                raise ValueError("registry line exceeds size limit")
            for line in lines:
                yield line.decode("ascii")
        if tail:
            yield tail.decode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--countries", nargs="+", default=DEFAULT_COUNTRIES, help="two-letter codes")
    wanted = {code.lower() for code in parser.parse_args().countries}
    if not all(_CODE.fullmatch(code) for code in wanted):
        sys.exit("countries must be two-letter codes such as ru cn")
    found = {code: {"ipv4": [], "ipv6": []} for code in wanted}
    try:
        for name, url in SOURCES.items():
            print(f"reading {name} ...")
            merge(found, parse_delegated(fetch(url), wanted))
    except (OSError, ValueError) as exc:
        print(f"registry update failed: {exc}", file=sys.stderr)
        return 1
    empty = sorted(code for code, fam in found.items() if not fam["ipv4"] and not fam["ipv6"])
    if empty:
        print(f"no ranges found for: {', '.join(empty)} (their registry is not in SOURCES), not written", file=sys.stderr)
        return 1
    write_files(found, datetime.date.today().isoformat())
    return 0


if __name__ == "__main__":
    sys.exit(main())
