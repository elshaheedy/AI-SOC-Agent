"""Minimal Prometheus metrics (text exposition format 0.0.4), no dependencies.

Only what SamiGPT needs: counters, gauges and fixed-bucket histograms with
labels. Gauges that reflect live state (circuit breakers, dead letters,
heartbeats) are filled by collectors at scrape time.
"""

from __future__ import annotations

import math
import threading
from typing import Callable, Dict, Iterable, List, Optional, Tuple

LabelKey = Tuple[Tuple[str, str], ...]

DEFAULT_BUCKETS = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0)


def _key(labels: Optional[Dict[str, str]]) -> LabelKey:
    return tuple(sorted((k, str(v)) for k, v in (labels or {}).items()))


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _fmt_labels(key: LabelKey, extra: Optional[Tuple[str, str]] = None) -> str:
    items = list(key) + ([extra] if extra else [])
    if not items:
        return ""
    return "{" + ",".join(f'{k}="{_escape(v)}"' for k, v in items) + "}"


def _fmt_value(value: float) -> str:
    if math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    if float(value).is_integer():
        return str(int(value))
    return repr(float(value))


class _Metric:
    kind = "untyped"

    def __init__(self, name: str, help_text: str) -> None:
        self.name = name
        self.help = help_text
        self._lock = threading.Lock()

    def header(self) -> List[str]:
        return [f"# HELP {self.name} {self.help}", f"# TYPE {self.name} {self.kind}"]


class Counter(_Metric):
    kind = "counter"

    def __init__(self, name: str, help_text: str) -> None:
        super().__init__(name, help_text)
        self._values: Dict[LabelKey, float] = {}

    def inc(self, amount: float = 1.0, **labels: str) -> None:
        key = _key(labels)
        with self._lock:
            self._values[key] = self._values.get(key, 0.0) + amount

    def value(self, **labels: str) -> float:
        return self._values.get(_key(labels), 0.0)

    def render(self) -> List[str]:
        with self._lock:
            return self.header() + [f"{self.name}{_fmt_labels(k)} {_fmt_value(v)}" for k, v in sorted(self._values.items())]

    def reset(self) -> None:
        with self._lock:
            self._values.clear()


class Gauge(Counter):
    kind = "gauge"

    def set(self, value: float, **labels: str) -> None:
        with self._lock:
            self._values[_key(labels)] = float(value)

    def replace_all(self, values: Iterable[Tuple[Dict[str, str], float]]) -> None:
        with self._lock:
            self._values = {_key(labels): float(value) for labels, value in values}


class Histogram(_Metric):
    kind = "histogram"

    def __init__(self, name: str, help_text: str, buckets: Tuple[float, ...] = DEFAULT_BUCKETS) -> None:
        super().__init__(name, help_text)
        self.buckets = tuple(sorted(buckets))
        self._series: Dict[LabelKey, List[float]] = {}  # bucket counts..., count, sum

    def observe(self, value: float, **labels: str) -> None:
        key = _key(labels)
        with self._lock:
            series = self._series.setdefault(key, [0.0] * (len(self.buckets) + 2))
            for index, bound in enumerate(self.buckets):
                if value <= bound:
                    series[index] += 1
            series[-2] += 1
            series[-1] += value

    def count(self, **labels: str) -> float:
        series = self._series.get(_key(labels))
        return series[-2] if series else 0.0

    def render(self) -> List[str]:
        lines = self.header()
        with self._lock:
            for key, series in sorted(self._series.items()):
                for index, bound in enumerate(self.buckets):
                    lines.append(f"{self.name}_bucket{_fmt_labels(key, ('le', _fmt_value(bound)))} {_fmt_value(series[index])}")
                lines.append(f"{self.name}_bucket{_fmt_labels(key, ('le', '+Inf'))} {_fmt_value(series[-2])}")
                lines.append(f"{self.name}_count{_fmt_labels(key)} {_fmt_value(series[-2])}")
                lines.append(f"{self.name}_sum{_fmt_labels(key)} {_fmt_value(series[-1])}")
        return lines

    def reset(self) -> None:
        with self._lock:
            self._series.clear()


class Registry:
    def __init__(self) -> None:
        self._metrics: Dict[str, _Metric] = {}
        self._collectors: List[Callable[[], None]] = []
        self._lock = threading.Lock()

    def register(self, metric: _Metric) -> _Metric:
        with self._lock:
            return self._metrics.setdefault(metric.name, metric)

    def counter(self, name: str, help_text: str) -> Counter:
        return self.register(Counter(name, help_text))  # type: ignore[return-value]

    def gauge(self, name: str, help_text: str) -> Gauge:
        return self.register(Gauge(name, help_text))  # type: ignore[return-value]

    def histogram(self, name: str, help_text: str, buckets: Tuple[float, ...] = DEFAULT_BUCKETS) -> Histogram:
        return self.register(Histogram(name, help_text, buckets))  # type: ignore[return-value]

    def add_collector(self, collector: Callable[[], None]) -> None:
        with self._lock:
            if collector not in self._collectors:
                self._collectors.append(collector)

    def render(self) -> str:
        for collector in list(self._collectors):
            try:
                collector()
            except Exception:  # a broken collector must not break the scrape
                pass
        lines: List[str] = []
        for name in sorted(self._metrics):
            lines += self._metrics[name].render()
        return "\n".join(lines) + "\n"

    def reset(self) -> None:
        for metric in self._metrics.values():
            metric.reset()  # type: ignore[attr-defined]


REGISTRY = Registry()

connector_requests = REGISTRY.counter(
    "samigpt_connector_requests_total", "Outbound connector HTTP attempts by host and outcome.")
connector_latency = REGISTRY.histogram(
    "samigpt_connector_request_seconds", "Outbound connector HTTP attempt latency in seconds.")
connector_retries = REGISTRY.counter(
    "samigpt_connector_retries_total", "Retries of outbound connector calls by host.")
circuit_state = REGISTRY.gauge(
    "samigpt_circuit_breaker_open", "1 when the circuit breaker for a host is open or half-open.")
tool_calls = REGISTRY.counter(
    "samigpt_mcp_tool_calls_total", "MCP tool calls by tool and outcome.")
dead_letters = REGISTRY.gauge(
    "samigpt_dead_letters", "Dead letters by status.")
heartbeat_ok = REGISTRY.gauge(
    "samigpt_connector_up", "1 when the connector's last heartbeat passed.")
heartbeat_age = REGISTRY.gauge(
    "samigpt_connector_heartbeat_age_seconds", "Seconds since the connector's last heartbeat.")
unresolved_secrets = REGISTRY.gauge(
    "samigpt_unresolved_secret_refs", "Secret references that could not be resolved.")


def _collect_live_state() -> None:
    from .resilience import breaker_snapshots
    from .secret_refs import unresolved_refs

    circuit_state.replace_all(
        ({"host": snap.get("key", "")}, 0.0 if snap.get("state") == "closed" else 1.0) for snap in breaker_snapshots()
    )
    unresolved_secrets.set(float(len(unresolved_refs())))


REGISTRY.add_collector(_collect_live_state)
