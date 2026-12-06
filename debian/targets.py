"""Ban targets: a single IP address or a CIDR range, kept as strings."""

import ipaddress

_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")
_MIN_DATA_PREFIX = {4: 10, 6: 18}
_MIN_BAN_PREFIX = {4: 16, 6: 32}
_IPV6_PUBLIC = ipaddress.IPv6Network("2000::/3")
_SPECIAL = {
    4: tuple(map(ipaddress.IPv4Network, (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/3",
    ))),
    6: tuple(map(ipaddress.IPv6Network, ("2001:db8::/32", "3fff::/20"))),
}


def parse_target(target: str):
    """Return the network a target covers (an IP is a /32 or /128). Raises ValueError."""
    if not isinstance(target, str) or "%" in target:
        raise ValueError("expected an unscoped IP address or CIDR")
    network = ipaddress.ip_network(target, strict="/" in target)
    if network.version == 6 and network.subnet_of(_MAPPED):
        return ipaddress.IPv4Network((network.network_address.ipv4_mapped, network.prefixlen - 96))
    return network


def canonical_target(target: str) -> str:
    network = parse_target(target)
    return str(network.network_address if network.num_addresses == 1 else network)


def public_range(network) -> bool:
    return (network.prefixlen >= _MIN_DATA_PREFIX[network.version]
            and network.network_address.is_global and network.broadcast_address.is_global
            and (network.version == 4 or network.subnet_of(_IPV6_PUBLIC))
            and not any(network.overlaps(special) for special in _SPECIAL[network.version]))


def geo_ban_network(network, ip: str):
    """Limit the impact of a single observation within a large allocation."""
    prefix = _MIN_BAN_PREFIX[network.version]
    if network.prefixlen >= prefix:
        return network
    address = parse_target(ip).network_address
    return ipaddress.ip_network((address, prefix), strict=False)


def safe_ban_target(target: str) -> str:
    network = parse_target(target)
    if network.num_addresses > 1 and (network.prefixlen < _MIN_BAN_PREFIX[network.version]
                                      or not public_range(network)):
        raise ValueError("unsafe ban range")
    return str(network.network_address if network.num_addresses == 1 else network)


def target_version(target: str) -> int:
    return parse_target(target).version


def target_contains(target: str, ip: str) -> bool:
    """True when `ip` lies inside the target (IPv4-mapped IPv6 counts as IPv4)."""
    network = parse_target(target)
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.version == network.version and address in network
