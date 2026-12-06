"""Windows firewall backend: one block rule per protocol whose remote-IP list is rewritten.

Per-IP rules (the original design) pile up and slow rule evaluation. Here the
number of rules is constant; only the address list of two rules changes, and
only when a ban starts or ends.
"""

import ipaddress
import logging
import subprocess

from net_windows import reset_ipv4_connections

LOG = logging.getLogger("open77-ddos")
RULE_PREFIX = "open77-ddos-ban"
PLACEHOLDER = "192.0.2.255"  # TEST-NET-1: netsh refuses an empty remoteip list
COMMAND_TIMEOUT = 20
MAX_RULE_IPS = 1500  # keeps the netsh command line far below the 32k character limit


class FirewallError(RuntimeError):
    """Raised when the firewall cannot be prepared."""


def _netsh(args: list) -> tuple:
    try:
        done = subprocess.run(["netsh", "advfirewall", "firewall"] + args, capture_output=True,
                              text=True, timeout=COMMAND_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return done.returncode, (done.stdout or done.stderr).strip()


class WindowsFirewall:
    def __init__(self, config):
        self._cfg = config
        self._banned: dict[str, float] = {}
        self._dirty = False
        self._rules = [(f"{RULE_PREFIX}-{proto}", proto.upper(), ports)
                       for proto, ports in (("tcp", config.tcp_ports), ("udp", config.udp_ports)) if ports]

    def setup(self) -> None:
        for name, proto, ports in self._rules:
            _netsh(["delete", "rule", f"name={name}"])  # recreate from a clean state
            code, output = _netsh([
                "add", "rule", f"name={name}", "dir=in", "action=block", "enable=yes",
                f"protocol={proto}", f"localport={','.join(str(p) for p in ports)}",
                f"remoteip={PLACEHOLDER}"])
            if code != 0:
                raise FirewallError(f"cannot create rule {name} (run as administrator): {output}")

    def restore(self, bans: dict, now: float) -> None:
        for ip, expires in bans.items():
            if expires > now:
                self._banned[ip] = expires
        self._dirty = True

    def ban(self, ip: str, seconds: int) -> bool:
        self._banned[ip] = float("inf")
        self._dirty = True
        return True

    def unban(self, ip: str) -> None:
        if self._banned.pop(ip, None) is not None:
            self._dirty = True

    def kill_tcp(self, ip: str, ports: tuple) -> None:
        if ipaddress.ip_address(ip).version == 4:
            reset_ipv4_connections(ip, ports)

    def teardown(self) -> None:
        """Delete both block rules (clean stop)."""
        for name, _, _ in self._rules:
            _netsh(["delete", "rule", f"name={name}"])
        self._banned.clear()

    def commit(self) -> None:
        """Rewrite the address list of both rules once per scan, only when it changed."""
        if not self._dirty:
            return
        addresses = sorted(self._banned)
        if len(addresses) > MAX_RULE_IPS:
            LOG.error("%s banned IPs exceed the %s the Windows rule can hold: the extra ones are not blocked",
                      len(addresses), MAX_RULE_IPS)
            addresses = addresses[:MAX_RULE_IPS]
        remote = ",".join(addresses) or PLACEHOLDER
        for name, _, _ in self._rules:
            code, output = _netsh(["set", "rule", f"name={name}", "new", f"remoteip={remote}"])
            if code != 0:
                LOG.error("netsh set rule %s failed: %s", name, output)
                return
        self._dirty = False
