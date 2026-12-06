"""Linux firewall backend, plain iptables/ip6tables.

All rules live in a dedicated chain (OPEN77_DDOS) jumped to from INPUT for the
monitored ports only. A ban is one DROP rule for the source IP, removed when
the ban expires, so the chain only ever holds the currently active bans (the
original tool never removed its rules).
"""

import logging
import shutil
import subprocess

from targets import canonical_target, safe_ban_target, target_version

LOG = logging.getLogger("open77-ddos")
CHAIN = "OPEN77_DDOS"
COMMAND_TIMEOUT = 10
TOOLS = {4: "iptables", 6: "ip6tables"}


class FirewallError(RuntimeError):
    """Raised when the firewall cannot be prepared."""


def _run(cmd: list) -> tuple:
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=COMMAND_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return done.returncode, (done.stderr or done.stdout).strip()


def _must(cmd: list) -> None:
    code, output = _run(cmd)
    if code != 0:
        raise FirewallError(f"{' '.join(cmd)} failed: {output}")


class LinuxFirewall:
    def __init__(self, config):
        self._cfg = config
        self._versions = []
        self._banned: set = set()

    def setup(self) -> None:
        for version, tool in TOOLS.items():
            if shutil.which(tool) is None:
                if version == 4:
                    raise FirewallError("iptables not found; install it with: apt install iptables")
                LOG.warning("%s not found: IPv6 clients will not be protected", tool)
                continue
            self._setup_chain(tool, version)
            self._versions.append(version)

    def _setup_chain(self, tool: str, version: int) -> None:
        _run([tool, "-w", "-N", CHAIN])  # fails harmlessly when it already exists
        _must([tool, "-w", "-F", CHAIN])
        _must([tool, "-w", "-A", CHAIN, "-i", "lo", "-j", "RETURN"])
        for network in self._cfg.allowlist:
            if network.version == version:
                _must([tool, "-w", "-A", CHAIN, "-s", str(network), "-j", "RETURN"])
        if self._cfg.udp_rate_enabled:
            _must(self._rate_rule(tool, version))
        self._reset_jumps(tool)

    def _rate_rule(self, tool: str, version: int) -> list:
        return [
            tool, "-w", "-A", CHAIN, "-p", "udp", "-m", "hashlimit",
            "--hashlimit-above", f"{self._cfg.udp_rate_per_second}/second",
            "--hashlimit-burst", str(self._cfg.udp_rate_burst),
            "--hashlimit-mode", "srcip",
            "--hashlimit-name", f"open77_udp_v{version}",
            "--hashlimit-htable-expire", "10000",
            "-j", "DROP",
        ]

    def _remove_jumps(self, tool: str) -> None:
        code, output = _run([tool, "-w", "-S", "INPUT"])
        if code == 0:
            for line in output.splitlines():
                if line.endswith(f"-j {CHAIN}"):
                    _run([tool, "-w", "-D", "INPUT"] + line.split()[2:])

    def _reset_jumps(self, tool: str) -> None:
        """Remove stale jumps (ports may have changed) then insert fresh ones."""
        self._remove_jumps(tool)
        for proto, ports in (("udp", self._cfg.udp_ports), ("tcp", self._cfg.tcp_ports)):
            if ports:
                _must([
                    tool, "-w", "-I", "INPUT", "1", "-p", proto,
                    "-m", "multiport", "--dports", ",".join(str(p) for p in ports),
                    "-j", CHAIN,
                ])

    def _tool_for(self, ip: str):
        version = target_version(ip)  # an IP or a CIDR range
        return TOOLS[version] if version in self._versions else None

    def restore(self, bans: dict, now: float) -> set:
        return {ip for ip, expires in bans.items() if expires > now and not self.ban(ip, 0)}

    def ban(self, ip: str, seconds: int) -> bool:
        try:
            ip = safe_ban_target(ip)
        except ValueError:
            return False
        tool = self._tool_for(ip)
        if tool is None:
            LOG.error("No firewall backend for %s", ip)
            return False
        if ip in self._banned:
            return True
        position = 2 + sum(network.version == target_version(ip) for network in self._cfg.allowlist)
        code, output = _run([tool, "-w", "-I", CHAIN, str(position), "-s", ip, "-j", "DROP"])
        if code != 0:
            LOG.error("iptables ban of %s failed: %s", ip, output)
            return False
        self._banned.add(ip)
        return True

    def unban(self, ip: str) -> bool:
        tool = self._tool_for(ip)
        if tool is not None and ip in self._banned:
            code, output = _run([tool, "-w", "-D", CHAIN, "-s", ip, "-j", "DROP"])
            if code != 0:
                status, rules = _run([tool, "-w", "-S", CHAIN])
                if status != 0 or any(self._drop_target(rule) == ip for rule in rules.splitlines()):
                    LOG.error("iptables unban of %s failed: %s", ip, output)
                    return False
            self._banned.discard(ip)
        return True

    @staticmethod
    def _drop_target(rule: str):
        fields = rule.split()
        if len(fields) == 6 and fields[2] == "-s" and fields[4:] == ["-j", "DROP"]:
            return canonical_target(fields[3])
        return None

    def kill_tcp(self, ip: str, ports: tuple) -> None:
        """Reset live TCP sockets (needs CONFIG_INET_DIAG_DESTROY); the DROP rule
        already blocks their packets, this only frees them sooner."""
        for port in ports:
            _run(["ss", "-K", "-t", "state", "established", "dst", canonical_target(ip),
                  "sport", "=", f":{port}"])

    def commit(self) -> None:
        """Nothing to flush: every ban is applied immediately."""

    def teardown(self) -> None:
        """Remove the INPUT jumps and empty the chain (clean stop)."""
        for version in self._versions:
            tool = TOOLS[version]
            self._remove_jumps(tool)
            _run([tool, "-w", "-F", CHAIN])
            _run([tool, "-w", "-X", CHAIN])
        self._banned.clear()
