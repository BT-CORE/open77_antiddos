"""Detection engine: turns observed flows into escalating temporary bans."""

import ipaddress
import json
import logging
import logging.handlers
import time
from collections import Counter

from banbook import BanBook, StateStore
from tracker import FlowTracker

LOG = logging.getLogger("open77-ddos")
AUDIT = logging.getLogger("open77-ddos.audit")
TCP_ESTABLISHED = "ESTABLISHED"
TCP_SYN_RECV = "SYN_RECV"
AUDIT_MAX_BYTES = 5 * 1024 * 1024
AUDIT_BACKUPS = 5
RETRY_DELAY_SECONDS = 30


def setup_audit_log(path: str) -> None:
    """Persistent JSON-lines trail of every ban and unban (who, why, how long)."""
    AUDIT.propagate = False
    try:
        import os
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(
            path, maxBytes=AUDIT_MAX_BYTES, backupCount=AUDIT_BACKUPS, encoding="utf-8")
    except OSError as exc:
        LOG.warning("Audit log %s unavailable (%s); bans are only logged to the console", path, exc)
        return
    handler.setFormatter(logging.Formatter("%(message)s"))
    AUDIT.addHandler(handler)
    AUDIT.setLevel(logging.INFO)


def _audit(event: str, ip: str, **fields) -> None:
    AUDIT.info(json.dumps({"ts": round(time.time(), 3), "event": event, "ip": ip, **fields}))


class Guard:
    def __init__(self, config, firewall, read_tcp, read_udp_flows, clock=time.time):
        self._cfg = config
        self._fw = firewall
        self._read_tcp = read_tcp
        self._read_udp_flows = read_udp_flows
        self._clock = clock
        self._book = BanBook(config.ban_base_seconds, config.ban_max_seconds, config.strike_reset_seconds)
        self._store = StateStore(config.state_file)
        self._tcp = FlowTracker(config.window_seconds)
        self._udp = FlowTracker(config.window_seconds)
        self._udp_ports = frozenset(config.udp_ports)
        self._tcp_ports = frozenset(config.tcp_ports)
        self._udp_enabled = bool(config.udp_ports) and config.max_udp_flows > 0
        self._udp_warned = False
        # Flows seen at the previous scan: only NEW flows count, so entries that
        # linger in the kernel table during or after a ban never cause a re-ban.
        self._tcp_seen: set = set()
        self._udp_seen: set = set()
        self._retry_after: dict = {}

    def start(self) -> None:
        self._store.load(self._book)
        now = self._clock()
        self._book.expire(now)
        if self._cfg.enable_firewall_block:
            self._fw.setup()
            keep = {ip: exp for ip, exp in self._book.active().items() if not self._is_allowlisted(ip)}
            self._fw.restore(keep, now)
            self._fw.commit()
        self._store.save(self._book)

    def scan_once(self) -> None:
        now = self._clock()
        changed = False
        for ip, reason in self._collect_offenders(now).items():
            changed |= self._handle(ip, reason, now)
        for ip in self._book.expire(now):
            self._release(ip)
            changed = True
        self._fw.commit()
        if changed:
            self._store.save(self._book)

    def stop(self) -> None:
        """Persist the bans, then lift them from the firewall: no timer runs while we are down.

        The next start restores every ban that is still valid from the state file.
        """
        self._store.save(self._book)
        if self._cfg.enable_firewall_block:
            self._fw.teardown()

    # -- detection --

    def _collect_offenders(self, now: float) -> dict:
        self._tcp.prune(now)
        self._udp.prune(now)
        syn = Counter()
        current = set()
        for row in self._read_tcp():
            if row.local_port not in self._tcp_ports:
                continue
            if row.state == TCP_SYN_RECV:
                syn[row.remote_ip] += 1
            elif row.state == TCP_ESTABLISHED:
                current.add((row.remote_ip, row.remote_port))
        self._observe_new(self._tcp, self._tcp_seen, current, now)
        self._tcp_seen = current
        self._observe_udp(now)

        offenders: dict = {}
        self._flag(offenders, self._tcp, self._cfg.max_tcp_flows, "tcp_flows")
        self._flag(offenders, self._udp, self._cfg.max_udp_flows, "udp_flows")
        limit = self._cfg.max_syn_recv
        if limit:
            for ip, count in syn.items():
                if count > limit:
                    offenders.setdefault(ip, f"syn_recv={count}")
        return offenders

    def _observe_udp(self, now: float) -> None:
        if not self._udp_enabled:
            return
        flows = self._read_udp_flows(self._udp_ports)
        if flows is None:
            if not self._udp_warned:
                LOG.warning("UDP flow counting unavailable on this host (no conntrack table); "
                            "only the kernel rate limit, if any, protects the UDP ports")
                self._udp_warned = True
            return
        current = set(flows)
        self._observe_new(self._udp, self._udp_seen, current, now)
        self._udp_seen = current

    def _observe_new(self, tracker: FlowTracker, previous: set, current: set, now: float) -> None:
        for key in current - previous:
            if not self._book.is_banned(key[0], now):
                tracker.observe(key[0], key[1], now)

    @staticmethod
    def _flag(offenders: dict, tracker: FlowTracker, limit: int, label: str) -> None:
        if not limit:
            return
        for ip in tracker.ips():
            count = tracker.count(ip)
            if count > limit:
                offenders.setdefault(ip, f"{label}={count}")

    # -- sanctions --

    def _is_allowlisted(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return True  # never act on something we cannot parse
        return any(address in network for network in self._cfg.allowlist)

    def _handle(self, ip: str, reason: str, now: float) -> bool:
        """Apply a ban if needed; return True when the ban book changed."""
        if self._is_allowlisted(ip):
            return False
        if self._book.is_banned(ip, now):
            if self._cfg.enable_firewall_block:
                self._fw.kill_tcp(ip, self._cfg.tcp_ports)
            return False
        if now < self._retry_after.get(ip, 0.0):
            return False
        decision = self._book.plan(ip, now)
        dry = not self._cfg.enable_firewall_block
        if not dry:
            if not self._fw.ban(ip, decision.duration):
                self._retry_after[ip] = now + RETRY_DELAY_SECONDS
                LOG.error("BAN %s NOT APPLIED: the firewall refused it, retrying in %ss (%s)",
                          ip, RETRY_DELAY_SECONDS, reason)
                _audit("ban_failed", ip, reason=reason)
                return False
            self._fw.kill_tcp(ip, self._cfg.tcp_ports)
        self._book.apply(decision)
        self._retry_after.pop(ip, None)
        LOG.warning("%sBAN %s for %ss (strike %s, %s)", "DRY-RUN " if dry else "",
                    ip, decision.duration, decision.strike, reason)
        _audit("ban", ip, reason=reason, strike=decision.strike, seconds=decision.duration, dry_run=dry)
        self._tcp.forget(ip)
        self._udp.forget(ip)
        return True

    def _release(self, ip: str) -> None:
        if self._cfg.enable_firewall_block:
            self._fw.unban(ip)
        LOG.info("UNBAN %s (ban elapsed)", ip)
        _audit("unban", ip)
