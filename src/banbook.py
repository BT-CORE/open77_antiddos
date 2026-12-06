"""Escalating temporary bans: duration = base * number of strikes (capped)."""

import json
import logging
import math
import os
import stat
import tempfile
from dataclasses import dataclass

from targets import safe_ban_target

LOG = logging.getLogger("open77-ddos")
STATE_VERSION = 1
MAX_STATE_BYTES = 16 * 1024 * 1024
MAX_STATE_ENTRIES = 100000


def _timestamp(value) -> float:
    if type(value) not in (int, float) or not 0 <= value <= 253402300799 or not math.isfinite(value):
        raise ValueError("invalid state timestamp")
    return float(value)


@dataclass(frozen=True)
class BanDecision:
    ip: str
    strike: int
    duration: int
    expires_at: float
    country: bool = False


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
        self._country_bans: set[str] = set()

    def is_banned(self, ip: str, now: float) -> bool:
        expires = self._bans.get(ip)
        return expires is not None and expires > now

    def plan(self, ip: str, now: float, country: bool = False) -> BanDecision:
        """Compute the next sanction for `ip` without recording it."""
        count, last_end = self._strikes.get(ip, (0, 0.0))
        if count and now - last_end > self._reset_after:
            count = 0
        count += 1
        duration = min(self._base * count, self._maximum)
        return BanDecision(ip, count, duration, now + duration, country)

    def apply(self, decision: BanDecision) -> None:
        self._bans[decision.ip] = decision.expires_at
        self._strikes[decision.ip] = (decision.strike, decision.expires_at)
        if decision.country:
            self._country_bans.add(decision.ip)
        else:
            self._country_bans.discard(decision.ip)

    def ban(self, ip: str, now: float) -> BanDecision:
        decision = self.plan(ip, now)
        self.apply(decision)
        return decision

    def expire(self, now: float) -> list:
        """Drop elapsed bans and forgotten strikes; return the released IPs."""
        released = [ip for ip, expires in self._bans.items() if expires <= now]
        for ip in released:
            self.discard_active(ip)
        stale = [
            ip for ip, (_, last_end) in self._strikes.items()
            if ip not in self._bans and now - last_end > self._reset_after
        ]
        for ip in stale:
            del self._strikes[ip]
        return released

    def active(self) -> dict:
        return dict(self._bans)

    def discard_active(self, target: str) -> None:
        self._bans.pop(target, None)
        self._country_bans.discard(target)

    def is_country_ban(self, target: str) -> bool:
        return target in self._country_bans or "/" in target

    def to_dict(self) -> dict:
        return {
            "version": STATE_VERSION,
            "bans": dict(self._bans),
            "country_bans": sorted(self._country_bans),
            "strikes": {ip: {"count": c, "last_end": e} for ip, (c, e) in self._strikes.items()},
        }

    def load_dict(self, data: dict, now=None) -> None:
        if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != STATE_VERSION:
            raise ValueError("unsupported state version")
        raw_bans, raw_strikes = data.get("bans"), data.get("strikes")
        if not all(isinstance(section, dict) and len(section) <= MAX_STATE_ENTRIES
                   for section in (raw_bans, raw_strikes)):
            raise ValueError("invalid or oversized state sections")
        bans, strikes = {}, {}
        max_end = now + self._maximum if now is not None else float("inf")
        for key, value in raw_bans.items():
            try:
                target, expiry = safe_ban_target(key), _timestamp(value)
                if expiry > max_end:
                    raise ValueError("expiry exceeds the maximum ban duration")
                bans[target] = max(bans.get(target, 0), expiry)
            except ValueError:
                LOG.warning("Ignoring invalid ban in saved state")
        for key, value in raw_strikes.items():
            try:
                target = safe_ban_target(key)
                count, end = value["count"], _timestamp(value["last_end"])
                if type(count) is not int or not 0 < count <= 2**31 - 1 or end > max_end:
                    raise ValueError("invalid strike")
                if target not in strikes or end >= strikes[target][1]:
                    strikes[target] = (count, end)
            except (KeyError, TypeError, ValueError):
                LOG.warning("Ignoring invalid strike in saved state")
        raw_country_bans = data.get("country_bans", [])
        if not isinstance(raw_country_bans, list) or len(raw_country_bans) > MAX_STATE_ENTRIES:
            raise ValueError("invalid country ban metadata")
        country_bans = {target for target in raw_country_bans if isinstance(target, str) and target in bans}
        self._bans, self._strikes, self._country_bans = bans, strikes, country_bans


class StateStore:
    """Atomic JSON persistence so bans and strikes survive a restart."""

    def __init__(self, path: str):
        self._path = path

    def load(self, book: BanBook, now=None) -> None:
        try:
            if not stat.S_ISREG(os.lstat(self._path).st_mode):
                raise ValueError("expected a regular state file")
            with open(self._path, "rb") as handle:
                raw = handle.read(MAX_STATE_BYTES + 1)
            if len(raw) > MAX_STATE_BYTES:
                raise ValueError("state exceeds size limit")
            book.load_dict(json.loads(raw), now)
        except FileNotFoundError:
            return
        except (OSError, ValueError, RecursionError) as exc:
            LOG.warning("State file %s unreadable (%s); starting with empty state", self._path, exc)

    def save(self, book: BanBook) -> None:
        tmp_path = None
        try:
            directory = os.path.dirname(self._path) or "."
            os.makedirs(directory, mode=0o700, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as handle:
                tmp_path = handle.name
                json.dump(book.to_dict(), handle, allow_nan=False)
            os.replace(tmp_path, self._path)
        except OSError as exc:
            LOG.error("Cannot persist state to %s: %s", self._path, exc)
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError as exc:
                    LOG.warning("Cannot remove temporary state file: %s", exc)
