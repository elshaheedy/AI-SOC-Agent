"""Connector heartbeats: run each connector's health probe on a schedule.

The monitor probes every live SIEM client (Elastic clusters, Splunk
connectors) and every upstream MCP connector, keeps the last result per
connector, and feeds the ``samigpt_connector_up`` and heartbeat-age metrics.
It reads results only; it never changes connector state.

Interval: ``health.heartbeat_seconds`` in config.json (default 300, 0 turns it off).
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, Iterable, Optional, Tuple

from .logging import get_logger
from .resilience import deadline

logger = get_logger("sami.heartbeat")

DEFAULT_INTERVAL = 300
PROBE_BUDGET_SECONDS = 30.0

Target = Tuple[str, str, Callable[[], Dict[str, Any]]]  # (connector id, kind, probe)


def default_targets() -> Iterable[Target]:
    """Probes for the running MCP server's SIEM clients and the upstream MCP broker."""
    targets = []
    try:
        from ..mcp.supervisor import get_supervisor

        supervisor = get_supervisor()
        server = supervisor.server if supervisor.is_running else None
    except Exception:
        server = None
    for connector_id, client in (getattr(server, "_siem_clients", {}) or {}).items() if server else []:
        if hasattr(client, "probe"):
            targets.append((connector_id, "siem", lambda c=client: c.probe().to_dict()))
    try:
        from ..mcp.upstream.broker import get_broker

        broker = get_broker()
        for connector_id in broker.status():
            def probe(cid: str = connector_id) -> Dict[str, Any]:
                status = broker.refresh(cid)[cid]
                return {"ok": status["ok"], "steps": [{"name": "list tools", "ok": status["ok"],
                                                       "detail": status["error"] or f"{status['tool_count']} tools"}]}
            targets.append((connector_id, "mcp_upstream", probe))
    except Exception as exc:
        logger.debug("No upstream MCP connectors for heartbeats: %s", exc)
    return targets


class HeartbeatMonitor:
    def __init__(self, interval_seconds: int = DEFAULT_INTERVAL,
                 targets: Callable[[], Iterable[Target]] = default_targets,
                 clock: Callable[[], float] = time.time) -> None:
        self.interval = max(0, int(interval_seconds))
        self._targets = targets
        self._clock = clock
        self._results: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def run_once(self) -> Dict[str, Dict[str, Any]]:
        for connector_id, kind, probe in list(self._targets()):
            started = time.monotonic()
            try:
                with deadline(PROBE_BUDGET_SECONDS):
                    health = probe()
                ok = bool(health.get("ok"))
                failed = [s for s in health.get("steps", []) if not s.get("ok") and not s.get("skipped")]
                detail = "; ".join(f"{s['name']}: {s.get('detail', '')}" for s in failed)[:500]
            except Exception as exc:
                ok, detail = False, str(exc)[:500]
            result = {"connector": connector_id, "kind": kind, "ok": ok, "detail": detail,
                      "checked_at": self._clock(), "duration_ms": round((time.monotonic() - started) * 1000, 1)}
            with self._lock:
                previous = self._results.get(connector_id)
                result["last_ok_at"] = result["checked_at"] if ok else (previous or {}).get("last_ok_at")
                result["consecutive_failures"] = 0 if ok else int((previous or {}).get("consecutive_failures", 0)) + 1
                self._results[connector_id] = result
            if not ok:
                logger.warning("Heartbeat failed for %s: %s", connector_id, detail)
        return self.results()

    def results(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {k: dict(v) for k, v in self._results.items()}

    def collect_metrics(self) -> None:
        from .metrics import heartbeat_age, heartbeat_ok

        now = self._clock()
        results = self.results()
        heartbeat_ok.replace_all(({"connector": cid}, 1.0 if r["ok"] else 0.0) for cid, r in results.items())
        heartbeat_age.replace_all(({"connector": cid}, max(0.0, now - r["checked_at"])) for cid, r in results.items())

    def start(self) -> bool:
        if self.interval <= 0 or (self._thread and self._thread.is_alive()):
            return False
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="sami-heartbeat", daemon=True)
        self._thread.start()
        logger.info("Connector heartbeats every %ss", self.interval)
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        self._thread = None

    def _loop(self) -> None:
        # First beat shortly after start, so the MCP server has time to come up.
        if self._stop.wait(min(30, self.interval)):
            return
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception as exc:  # never kill the thread
                logger.error("Heartbeat run failed: %s", exc)
            if self._stop.wait(self.interval):
                return


_monitor: Optional[HeartbeatMonitor] = None
_monitor_lock = threading.Lock()


def get_monitor() -> HeartbeatMonitor:
    global _monitor
    with _monitor_lock:
        if _monitor is None:
            from .config_storage import get_section

            health = get_section("health", {}) or {}
            interval = health.get("heartbeat_seconds", DEFAULT_INTERVAL) if isinstance(health, dict) else DEFAULT_INTERVAL
            _monitor = HeartbeatMonitor(int(interval or 0))
            from .metrics import REGISTRY

            REGISTRY.add_collector(_collect_heartbeats)
        return _monitor


def _collect_heartbeats() -> None:
    if _monitor is not None:
        _monitor.collect_metrics()


def reset_monitor(monitor: Optional[HeartbeatMonitor] = None) -> None:
    global _monitor
    with _monitor_lock:
        if _monitor is not None:
            _monitor.stop()
        _monitor = monitor
