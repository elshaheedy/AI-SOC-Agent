"""Alert intake: pull new alerts from SIEM/XDR connectors into the case queue.

A connector takes part when its entry has ``"intake": true`` (Splunk and
Microsoft Defender today). The first pull looks back ``first_lookback_hours``
(default 24); later pulls look back ``lookback_hours`` (default 2), which
overlaps the poll interval so nothing slips between pulls. The same alert
never opens two cases (the store dedupes on connector + alert id).

Config (``cases`` section): ``intake_interval_seconds`` (default 60, 0 turns
intake off), ``lookback_hours``, ``first_lookback_hours``, ``intake_limit``.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Dict, List, Optional

from ..api.capabilities import AlertQuery, AlertSource
from ..core.logging import get_logger
from .store import get_store

logger = get_logger("sami.cases.intake")

ClientFactory = Callable[[Dict[str, Any]], Any]


def intake_settings() -> Dict[str, Any]:
    try:
        from ..core.config_storage import get_section

        cfg = get_section("cases", {}) or {}
    except Exception:
        cfg = {}
    return {
        "interval": max(0, int(cfg.get("intake_interval_seconds", 60))),
        "lookback_hours": max(1, int(cfg.get("lookback_hours", 2))),
        "first_lookback_hours": max(1, int(cfg.get("first_lookback_hours", 24))),
        "limit": max(1, min(int(cfg.get("intake_limit", 100)), 500)),
    }


def intake_connectors() -> List[Dict[str, Any]]:
    from ..core.connectors import load_connectors

    return [c for c in load_connectors()
            if c.get("kind") == "siem" and c.get("intake") is True and c.get("enabled", True) is not False
            and c.get("vendor") in ("splunk", "microsoft_defender")]


def default_client(entry: Dict[str, Any]) -> Any:
    if entry.get("vendor") == "microsoft_defender":
        from ..integrations.siem.microsoft_defender import DefenderXDRClient

        return DefenderXDRClient.from_settings(entry)
    from ..core.connectors import load_connectors
    from ..mcp.factory import build_splunk_client

    return build_splunk_client(entry, load_connectors())


class AlertIntake:
    def __init__(self, *, client_factory: Optional[ClientFactory] = None,
                 connectors: Optional[Callable[[], List[Dict[str, Any]]]] = None,
                 on_new: Optional[Callable[[], None]] = None) -> None:
        self._factory = client_factory or default_client
        self._connectors = connectors or intake_connectors
        self._on_new = on_new
        self._pulled_once: set = set()
        self.last_run: Dict[str, Dict[str, Any]] = {}
        self._task: Optional[asyncio.Task] = None

    def pull(self) -> Dict[str, Any]:
        """One pull from every intake connector. Never raises; errors are reported per connector."""
        cfg = intake_settings()
        store = get_store()
        report: Dict[str, Any] = {}
        for entry in self._connectors():
            cid = str(entry.get("id"))
            hours = cfg["lookback_hours"] if cid in self._pulled_once else cfg["first_lookback_hours"]
            try:
                client = self._factory(entry)
                if not isinstance(client, AlertSource):
                    raise ValueError(f"{cid} cannot list alerts")
                alerts = client.get_alerts(AlertQuery(hours_back=hours, limit=cfg["limit"]))
                created = 0
                for alert in alerts:
                    _, new = store.create_from_alert(alert.to_dict(include_raw=True), source=_source_name(entry),
                                                     connector_id=cid, actor="intake")
                    created += int(new)
                self._pulled_once.add(cid)
                report[cid] = {"ok": True, "seen": len(alerts), "created": created}
            except Exception as exc:
                logger.warning("Alert intake from %s failed: %s", cid, exc)
                report[cid] = {"ok": False, "error": str(exc)[:300]}
        self.last_run = report
        if any(r.get("created") for r in report.values()) and self._on_new:
            self._on_new()
        return report

    async def _loop(self) -> None:
        while True:
            interval = intake_settings()["interval"]
            if interval:
                await asyncio.to_thread(self.pull)
            await asyncio.sleep(interval or 60)

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.get_running_loop().create_task(self._loop())

    def stop_nowait(self) -> None:
        task, self._task = self._task, None
        if task and not task.done():
            task.cancel()


def _source_name(entry: Dict[str, Any]) -> str:
    return "defender" if entry.get("vendor") == "microsoft_defender" else str(entry.get("vendor") or "siem")


_intake: Optional[AlertIntake] = None


def get_intake() -> AlertIntake:
    global _intake
    if _intake is None:
        from .runner import get_investigator

        _intake = AlertIntake(on_new=lambda: get_investigator().poke())
    return _intake
