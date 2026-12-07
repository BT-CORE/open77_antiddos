"""Detection engine: turns observed flows into escalating temporary bans."""

import json
import logging
import logging.handlers
import time
from collections import Counter

from banbook import BanBook, StateStore
from targets import canonical_target, geo_ban_network, parse_target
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
    def __init__(self, config, firewall, read_tcp, read_udp_flows, clock=time.time, geo=None):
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
        self._geo = geo or None  # an empty filter means no country filtering
        self._udp_enabled = bool(config.udp_ports) and config.max_udp_flows > 0
        self._udp_available = None
        # Flows seen at the previous scan: only NEW flows count, so entries that
        # linger in the kernel table during or after a ban never cause a re-ban.
        self._tcp_seen: set = set()
        self._geo_tcp_seen: set = set()
        self._udp_seen: set = set()
        self._retry_after: dict = {}
        self._geo_retry: dict = {}
        self._pending_releases: set = set()
        self._restore_due: dict = {}

    def start(self) -> None:
        now = self._clock()
        if self._cfg.enable_firewall_block:
            self._store.load(self._book, now)
            self._book.expire(now)
            self._fw.setup()
            for ip in self._book.active():
                if self._is_allowlisted(ip) or (self._book.is_country_ban(ip) and not self._configured_target(ip)):
                    self._book.discard_active(ip)
            for ip in self._fw.restore(self._book.active(), now) or ():
                self._restore_due[ip] = now + RETRY_DELAY_SECONDS
            self._store.save(self._book)

    def scan_once(self) -> None:
        now = self._clock()
        expired = self._book.expire(now)
        self._pending_releases.update(expired)
        for ip in expired:
            self._restore_due.pop(ip, None)
        self._release_expired()
        if self._restore_due:
            self._retry_restores(now)
        self._retry_after = {ip: due for ip, due in self._retry_after.items() if due > now}
        changed = bool(expired)
        offenders = self._collect_offenders(now)
        if self._geo is not None:
            geo_offenders = {ip: offenders.pop(ip) for ip in tuple(offenders)
                             if offenders[ip].startswith("country=")}
            changed |= self._handle_all(geo_offenders, now)
        changed |= self._handle_all(offenders, now)
        self._fw.commit()
        if changed and self._cfg.enable_firewall_block:
            self._store.save(self._book)

    def stop(self) -> None:
        """Persist the bans, then lift them from the firewall: no timer runs while we are down.

        The next start restores every ban that is still valid from the state file.
        """
        if self._cfg.enable_firewall_block:
            self._store.save(self._book)
            self._fw.teardown()

    # -- detection --

    def _collect_offenders(self, now: float) -> dict:
        self._tcp.prune(now)
        self._udp.prune(now)
        syn = Counter()
        current = set()
        geo_current = set() if self._geo is not None else None
        for row in self._read_tcp():
            if row.local_port not in self._tcp_ports:
                continue
            if row.state == TCP_SYN_RECV:
                syn[row.remote_ip] += 1
            elif row.state == TCP_ESTABLISHED:
                current.add((row.remote_ip, row.remote_port))
                if geo_current is not None:
                    geo_current.add((row.remote_ip, row.remote_port, row.local_port))
        new_tcp = current - self._tcp_seen
        self._observe_new(self._tcp, new_tcp, now)

        offenders: dict = {}
        if geo_current is not None:
            self._geo_offenders(offenders, {key[0] for key in geo_current - self._geo_tcp_seen}, now)
            self._geo_tcp_seen = geo_current
            due = [target for target, (_, when) in self._geo_retry.items() if when <= now]
            if due:
                live = {key[0] for key in current}
                for target in due:
                    reason, _ = self._geo_retry.pop(target)
                    if reason.rsplit(" ", 1)[-1] in live:
                        offenders.setdefault(target, reason)
        self._tcp_seen = current
        self._observe_udp(now)
        self._flag(offenders, self._tcp, self._cfg.max_tcp_flows, "tcp_flows")
        self._flag(offenders, self._udp, self._cfg.max_udp_flows, "udp_flows")
        limit = self._cfg.max_syn_recv
        if limit:
            for ip, count in syn.items():
                if count > limit:
                    offenders.setdefault(ip, f"syn_recv={count}")
        return offenders

    def _observe_udp(self, now: float) -> None:
        """Track UDP for per-address flood thresholds. Conntrack does not authenticate peers."""
        if not self._udp_enabled:
            return
        flows = self._read_udp_flows(self._udp_ports)
        if flows is None:
            if self._udp_available is not False:
                LOG.warning("UDP flow counting unavailable on this host (no readable conntrack snapshot); "
                            "only the kernel rate limit, if any, protects the UDP ports")
                self._udp_available = False
            return
        if self._udp_available is not True:
            LOG.info("UDP flow counting active on ports %s", sorted(self._udp_ports))
            self._udp_available = True
        current = set(flows)
        self._observe_new(self._udp, current - self._udp_seen, now)
        self._udp_seen = current

    def _observe_new(self, tracker: FlowTracker, new: set, now: float) -> None:
        for key in new:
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

    def _geo_offenders(self, offenders: dict, ips: set, now: float) -> None:
        """Any address inside a filtered country range is an offender: its whole range is banned."""
        if self._geo is None:
            return
        checked = set()
        for ip in ips:
            match = self._geo.lookup(ip)
            if match is None:
                continue
            target = self._geo_target(ip, match.network)
            if target in checked or self._book.is_banned(target, now):
                continue  # one decision per range and scan, nothing to redo while it is banned
            checked.add(target)
            offenders.setdefault(target, f"country={match.country.upper()} via {ip}")

    def _geo_target(self, ip: str, network) -> str:
        """The range to ban, or just the address when the range holds an allowlisted one."""
        if any(network.overlaps(allowed) for allowed in self._cfg.allowlist):
            return canonical_target(ip)
        return canonical_target(str(geo_ban_network(network, ip)))

    def _configured_target(self, target: str) -> bool:
        if self._geo is None:
            return False
        ip = str(parse_target(target).network_address)
        match = self._geo.lookup(ip)
        return match is not None and self._geo_target(ip, match.network) == target

    # -- sanctions --

    def _is_allowlisted(self, target: str) -> bool:
        """True when the target (an IP or a range) touches an allowlisted network."""
        try:
            network = parse_target(target)
        except ValueError:
            return True  # never act on something we cannot parse
        return any(network.overlaps(allowed) for allowed in self._cfg.allowlist)

    def _plan(self, ip: str, reason: str, now: float):
        if self._is_allowlisted(ip):
            return None
        ip = canonical_target(ip)
        if ip in self._pending_releases:
            return None
        if self._geo is not None and "/" not in ip and not reason.startswith("country="):
            match = self._geo.lookup(ip)
            if match:
                target = self._geo_target(ip, match.network)
                if target != ip and (self._book.is_banned(target, now) or target in self._pending_releases):
                    self._tcp.forget(ip)
                    self._udp.forget(ip)
                    return None
        if self._book.is_banned(ip, now):
            if self._cfg.enable_firewall_block:
                self._kill_tcp(ip)
            return None
        if now < self._retry_after.get(ip, 0.0):
            return None
        return self._book.plan(ip, now, country=reason.startswith("country="))

    def _handle_all(self, offenders: dict, now: float) -> bool:
        """Record decisions only once the backend confirms their firewall rules."""
        dry = not self._cfg.enable_firewall_block
        batch = getattr(self._fw, "ban_batch", None)
        if not dry and batch is not None and len(offenders) > 1:
            candidates = [(self._plan(ip, reason, now), reason) for ip, reason in offenders.items()]
            candidates = [(decision, reason) for decision, reason in candidates if decision is not None]
            applied = batch({decision.ip: decision.duration for decision, _ in candidates})
            changed = False
            for decision, reason in candidates:
                changed |= self._handle(decision, reason, now, decision.ip in applied)
            return changed
        changed = False
        for ip, reason in offenders.items():
            decision = self._plan(ip, reason, now)
            if decision is not None:
                changed |= self._handle(decision, reason, now, dry or self._fw.ban(decision.ip, decision.duration))
        return changed

    def _handle(self, decision, reason: str, now: float, applied: bool) -> bool:
        ip = decision.ip
        dry = not self._cfg.enable_firewall_block
        if not applied:
            self._retry_after[ip] = now + RETRY_DELAY_SECONDS
            if reason.startswith("country="):
                self._geo_retry[ip] = (reason, now + RETRY_DELAY_SECONDS)
            LOG.error("BAN %s NOT APPLIED: the firewall refused it (%s)", ip, reason)
            _audit("ban_failed", ip, reason=reason)
            return False
        self._book.apply(decision)
        self._retry_after.pop(ip, None)
        self._geo_retry.pop(ip, None)
        LOG.warning("%sBAN %s for %ss (strike %s, %s)", "DRY-RUN " if dry else "",
                    ip, decision.duration, decision.strike, reason)
        _audit("ban", ip, reason=reason, strike=decision.strike, seconds=decision.duration, dry_run=dry,
               kind="range" if "/" in ip else "ip")
        self._tcp.forget(ip)
        self._udp.forget(ip)
        if not dry:
            self._kill_tcp(ip)
        return True

    def _kill_tcp(self, target: str) -> None:
        try:
            self._fw.kill_tcp(target, self._cfg.tcp_ports)
        except Exception:
            LOG.exception("Failed to reset TCP connections for %s", target)

    def _retry_restores(self, now: float) -> None:
        due = {ip for ip, when in self._restore_due.items() if when <= now}
        if not due:
            return
        pending = {ip: expiry for ip, expiry in self._book.active().items() if ip in due}
        failed = self._fw.restore(pending, now) or set()
        for ip in due:
            if ip in failed:
                self._restore_due[ip] = now + RETRY_DELAY_SECONDS
            else:
                del self._restore_due[ip]

    def _release_expired(self) -> None:
        if not self._pending_releases:
            return
        batch = getattr(self._fw, "unban_batch", None)
        if not self._cfg.enable_firewall_block:
            released = set(self._pending_releases)
        elif batch is not None:
            released = batch(set(self._pending_releases))
        else:
            released = {ip for ip in self._pending_releases if self._fw.unban(ip) is not False}
        for ip in released:
            LOG.info("UNBAN %s (ban elapsed)", ip)
            _audit("unban", ip)
        self._pending_releases.difference_update(released)
