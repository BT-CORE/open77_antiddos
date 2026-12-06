"""Windows firewall backend: one block rule per protocol whose remote-IP list is rewritten.

Per-IP rules (the original design) pile up and slow rule evaluation. Here the
number of rules is constant; only the address list of two rules changes, and
only when a ban starts or ends.
"""

import logging
import subprocess

from net_windows import reset_ipv4_connections
from targets import safe_ban_target, target_version

LOG = logging.getLogger("open77-ddos")
RULE_PREFIX = "open77-ddos-ban"
PLACEHOLDER = "192.0.2.255"  # TEST-NET-1: netsh refuses an empty remoteip list
COMMAND_TIMEOUT = 20
MAX_RULE_IPS = 1500
MAX_REMOTE_CHARS = 30000  # Leave room for the rest of the 32767-unit Windows command line.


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
        self._delete_rules()
        for name, proto, ports in self._rules:
            code, output = _netsh([
                "add", "rule", f"name={name}", "dir=in", "action=block", "enable=yes",
                f"protocol={proto}", f"localport={','.join(str(p) for p in ports)}",
                f"remoteip={PLACEHOLDER}"])
            if code != 0:
                raise FirewallError(f"cannot create rule {name} (run as administrator): {output}")

    def restore(self, bans: dict, now: float) -> set:
        active = {ip: expires - now for ip, expires in bans.items() if expires > now}
        failed = set(active) - self.ban_batch(active)
        if failed:
            LOG.error("Windows firewall could not restore %s bans", len(failed))
        return failed

    def ban(self, ip: str, seconds: int) -> bool:
        return bool(self.ban_batch({ip: seconds}))

    def ban_batch(self, bans: dict) -> set:
        updated = dict(self._banned)
        accepted = set()
        remote_length = sum(map(len, updated)) + max(0, len(updated) - 1)
        for requested in bans:
            try:
                target = safe_ban_target(requested)
            except ValueError:
                continue
            if target not in updated:
                length = len(target) + bool(updated)
                if len(updated) >= MAX_RULE_IPS or remote_length + length > MAX_REMOTE_CHARS:
                    continue
                updated[target] = float("inf")
                remote_length += length
            accepted.add(requested)
        if updated != self._banned and not self._apply(updated):
            return set()
        return accepted

    def unban(self, ip: str) -> bool:
        return bool(self.unban_batch({ip}))

    def unban_batch(self, targets: set) -> set:
        updated = {ip: expiry for ip, expiry in self._banned.items() if ip not in targets}
        if updated == self._banned or self._apply(updated):
            return targets
        return targets - self._banned.keys()

    def kill_tcp(self, ip: str, ports: tuple) -> None:
        if target_version(ip) == 4:
            reset_ipv4_connections(ip, ports)

    def teardown(self) -> None:
        """Delete both block rules (clean stop)."""
        self._delete_rules()
        self._banned.clear()

    @staticmethod
    def _delete_rules() -> None:
        for protocol in ("tcp", "udp"):
            _netsh(["delete", "rule", f"name={RULE_PREFIX}-{protocol}"])

    def commit(self) -> None:
        """Repair a partially applied firewall update when a rule write failed."""
        if self._dirty:
            self._dirty = not self._write(self._banned)

    def _apply(self, updated: dict) -> bool:
        if not self._write(updated):
            self._dirty = not self._write(self._banned)
            return False
        self._banned = updated
        self._dirty = False
        return True

    def _write(self, targets: dict) -> bool:
        remote = ",".join(sorted(targets)) or PLACEHOLDER
        if len(targets) > MAX_RULE_IPS or len(remote) > MAX_REMOTE_CHARS:
            LOG.error("Windows firewall rule capacity exceeded")
            return False
        for name, _, _ in self._rules:
            code, output = _netsh(["set", "rule", f"name={name}", "new", f"remoteip={remote}"])
            if code != 0:
                LOG.error("netsh set rule %s failed: %s", name, output)
                return False
        return True
