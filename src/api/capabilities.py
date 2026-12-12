"""Capability protocols for SIEM connectors.

``SIEMClient`` in ``siem.py`` covers seven generic searches; the real contract
grew on ``ElasticSIEMClient`` as 40+ Elastic-named methods that tools probe
with ``hasattr``. These small protocols are the vendor-neutral contract new
code should use instead. A connector implements the ones it can:

- :class:`AlertSource`   list and fetch alerts as :class:`NormalizedAlert`
- :class:`AlertWorkflow` change alert status and add notes
- :class:`QueryRunner`   run a query in one of the connector's dialects
- :class:`HealthCheck`   probe auth, version, data access and query execution

Tools check ``isinstance(client, AlertSource)`` (the protocols are
``runtime_checkable``) and report a clear "not supported by this connector"
otherwise.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Protocol, runtime_checkable

from ..normalize.model import NormalizedAlert
from .siem import AlertStatus, QueryResult


@dataclass
class AlertQuery:
    hours_back: int = 24
    limit: int = 50
    status: Optional[AlertStatus] = None  # None = everything not closed
    severity: Optional[str] = None
    host: Optional[str] = None
    rule_name: Optional[str] = None
    rule_id: Optional[str] = None
    include_investigated: bool = False

    def __post_init__(self) -> None:
        self.hours_back = max(1, min(int(self.hours_back), 24 * 365))
        self.limit = max(1, min(int(self.limit), 500))
        if isinstance(self.status, str):
            self.status = AlertStatus(self.status)


@dataclass
class HealthStep:
    name: str
    ok: bool
    detail: str = ""
    latency_ms: Optional[float] = None
    skipped: bool = False


@dataclass
class ConnectorHealth:
    connector: str
    vendor: str
    steps: List[HealthStep] = field(default_factory=list)
    version: Optional[str] = None
    auth_user: Optional[str] = None
    warnings: List[str] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return all(step.ok or step.skipped for step in self.steps) and bool(self.steps)

    def add(self, name: str, ok: bool, detail: str = "", latency_ms: Optional[float] = None, skipped: bool = False) -> HealthStep:
        step = HealthStep(name, ok, detail, None if latency_ms is None else round(latency_ms, 1), skipped)
        self.steps.append(step)
        return step

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        out["ok"] = self.ok
        return out


@runtime_checkable
class AlertSource(Protocol):
    def get_alerts(self, query: AlertQuery) -> List[NormalizedAlert]: ...

    def get_alert(self, alert_id: str) -> NormalizedAlert: ...


@runtime_checkable
class AlertWorkflow(Protocol):
    def set_status(self, alert_id: str, status: AlertStatus, reason: Optional[str] = None) -> Dict[str, Any]: ...

    def add_note(self, alert_id: str, note: str) -> Dict[str, Any]: ...


@runtime_checkable
class QueryRunner(Protocol):
    dialects: FrozenSet[str]

    def run_query(
        self,
        dialect: str,
        query: str,
        *,
        earliest: Optional[str] = None,
        latest: Optional[str] = None,
        limit: int = 100,
    ) -> QueryResult: ...


@runtime_checkable
class HealthCheck(Protocol):
    def probe(self) -> ConnectorHealth: ...


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #

_RELATIVE = re.compile(r"^\s*-?\s*(\d+)\s*([smhdw])\s*$", re.IGNORECASE)
_UNIT_HOURS = {"s": 1 / 3600, "m": 1 / 60, "h": 1, "d": 24, "w": 168}


def relative_to_hours(earliest: Optional[str], default: int = 24) -> int:
    """'-24h', '7d', '30m' -> whole hours (at least 1). Unknown formats -> ``default``."""
    if not earliest:
        return default
    match = _RELATIVE.match(str(earliest))
    if not match:
        return default
    hours = int(match.group(1)) * _UNIT_HOURS[match.group(2).lower()]
    return max(1, int(round(hours)) or 1)


class UnsupportedDialect(ValueError):
    def __init__(self, dialect: str, supported: FrozenSet[str]) -> None:
        super().__init__(f"Query dialect {dialect!r} is not supported here; use one of {sorted(supported)}")
