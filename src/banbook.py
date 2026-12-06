"""Escalating temporary bans: duration = base * number of strikes (capped)."""

import ipaddress
import json
import logging
import os
from dataclasses import dataclass

LOG = logging.getLogger("open77-ddos")
STATE_VERSION = 1


def _valid_ip(value) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class BanDecision:
    ip: str
    strike: int
    duration: int
    expires_at: float


class BanBook:
    """Active bans plus per-IP strike counters.

    Strike n lasts base * n seconds (60s, 120s, 180s...), capped at `maximum`.
    The counter restarts at 1 after `reset_after` seconds without any ban, so a
    reassigned dynamic IP or a once-noisy NAT does not stay punished forever.
    """

    def __init__(self, base: int, maximum: int, reset_after: int):
        self._base = base
        self._maximum = maximum
        self._reset_after = reset_after
        self._bans: dict[str, float] = {}
        self._strikes: dict[str, tuple] = {}  # ip -> (count, last_ban_end)

    def is_banned(self, ip: str, now: float) -> bool:
        expires = self._bans.get(ip)
        return expires is not None and expires > now

    def plan(self, ip: str, now: float) -> BanDecision:
        """Compute the next sanction for `ip` without recording it."""
        count, last_end = self._strikes.get(ip, (0, 0.0))
        if count and now - last_end > self._reset_after:
            count = 0
        count += 1
        duration = min(self._base * count, self._maximum)
        return BanDecision(ip, count, duration, now + duration)

    def apply(self, decision: BanDecision) -> None:
        self._bans[decision.ip] = decision.expires_at
        self._strikes[decision.ip] = (decision.strike, decision.expires_at)

    def ban(self, ip: str, now: float) -> BanDecision:
        decision = self.plan(ip, now)
        self.apply(decision)
        return decision

    def expire(self, now: float) -> list:
        """Drop elapsed bans and forgotten strikes; return the released IPs."""
        released = [ip for ip, expires in self._bans.items() if expires <= now]
        for ip in released:
            del self._bans[ip]
        stale = [
            ip for ip, (_, last_end) in self._strikes.items()
            if ip not in self._bans and now - last_end > self._reset_after
        ]
        for ip in stale:
            del self._strikes[ip]
        return released

    def active(self) -> dict:
        return dict(self._bans)

    def to_dict(self) -> dict:
        return {
            "version": STATE_VERSION,
            "bans": dict(self._bans),
            "strikes": {ip: {"count": c, "last_end": e} for ip, (c, e) in self._strikes.items()},
        }

    def load_dict(self, data: dict) -> None:
        self._bans = {ip: float(exp) for ip, exp in data.get("bans", {}).items() if _valid_ip(ip)}
        self._strikes = {
            ip: (int(v["count"]), float(v["last_end"]))
            for ip, v in data.get("strikes", {}).items() if _valid_ip(ip)
        }


class StateStore:
    """Atomic JSON persistence so bans and strikes survive a restart."""

    def __init__(self, path: str):
        self._path = path

    def load(self, book: BanBook) -> None:
        try:
            with open(self._path, "r", encoding="utf-8") as handle:
                book.load_dict(json.load(handle))
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            LOG.warning("State file %s unreadable (%s); starting with empty state", self._path, exc)

    def save(self, book: BanBook) -> None:
        tmp_path = f"{self._path}.tmp"
        try:
            os.makedirs(os.path.dirname(self._path) or ".", exist_ok=True)
            with open(tmp_path, "w", encoding="utf-8") as handle:
                json.dump(book.to_dict(), handle)
            os.replace(tmp_path, self._path)
        except OSError as exc:
            LOG.error("Cannot persist state to %s: %s", self._path, exc)
