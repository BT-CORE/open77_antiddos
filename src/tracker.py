"""Sliding-window tracker of distinct flows per source IP."""


class FlowTracker:
    """Counts distinct remote ports seen per IP during the last `window` seconds.

    Unlike clearing every counter on a fixed timer, a sliding window has no
    boundary where an attack can straddle two periods and stay under the limit.
    """

    def __init__(self, window_seconds: float):
        self._window = window_seconds
        self._flows: dict[str, dict[int, float]] = {}

    def observe(self, ip: str, remote_port: int, now: float) -> None:
        self._flows.setdefault(ip, {})[remote_port] = now

    def prune(self, now: float) -> None:
        cutoff = now - self._window
        for ip in list(self._flows):
            live = {port: seen for port, seen in self._flows[ip].items() if seen > cutoff}
            if live:
                self._flows[ip] = live
            else:
                del self._flows[ip]

    def count(self, ip: str) -> int:
        return len(self._flows.get(ip, ()))

    def ips(self) -> list:
        return list(self._flows)

    def forget(self, ip: str) -> None:
        self._flows.pop(ip, None)
