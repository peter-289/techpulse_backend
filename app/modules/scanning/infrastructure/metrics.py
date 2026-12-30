from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from threading import Lock


@dataclass
class ScanMetrics:
    """Dependency-free metrics sink that production can bridge to Prometheus."""

    counters: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    gauges: dict[str, float] = field(default_factory=dict)
    _lock: Lock = field(default_factory=Lock, repr=False)

    def increment(self, name: str, value: int = 1) -> None:
        with self._lock:
            self.counters[name] = self.counters.get(name, 0) + value

    def set_gauge(self, name: str, value: float) -> None:
        with self._lock:
            self.gauges[name] = value

    def snapshot(self) -> dict[str, dict[str, float | int]]:
        with self._lock:
            return {"counters": dict(self.counters), "gauges": dict(self.gauges)}


def record_scan_event(ctx: dict, name: str) -> None:
    metrics = ctx.get("scan_metrics")
    if metrics is not None:
        metrics.increment(name)
