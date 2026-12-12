"""Microsoft Defender XDR connector over Microsoft Graph security API.

Capabilities (see ``src/api/capabilities.py``):

* ``AlertSource``   ``GET /v1.0/security/alerts_v2`` (Defender for Endpoint, Identity,
  Office 365, Cloud Apps, Entra ID Protection...), normalized with the
  ``microsoft_defender_alert_v2`` mapping.
* ``QueryRunner``   Advanced Hunting KQL via ``POST /v1.0/security/runHuntingQuery``.
* ``AlertWorkflow`` status, comments, and the analyst's verdict as Defender's
  classification and determination (``PATCH /v1.0/security/alerts_v2/{id}``).
* ``HealthCheck``   sign-in, alert access, hunting access, normalization coverage.

App registration permissions (application, admin consent):
``SecurityAlert.Read.All`` (read), ``SecurityAlert.ReadWrite.All`` (write-back),
``ThreatHunting.Read.All`` (hunting). Nothing here isolates devices or runs
response actions: SamiGPT gives verdicts.
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, FrozenSet, List, Optional

from ....api.capabilities import AlertQuery, ConnectorHealth, UnsupportedDialect
from ....api.siem import AlertStatus, QueryResult, SiemEvent, SourceType
from ....core.errors import IntegrationError
from ....core.logging import get_logger
from ....normalize import NormalizedAlert, normalize_alert
from ....normalize.transforms import to_datetime
from .graph_http import DEFAULT_GRAPH_URL, DEFAULT_LOGIN_URL, GraphHttpClient

logger = get_logger("sami.integrations.defender")

MAPPING_ID = "microsoft_defender_alert_v2"
ALERTS_PATH = "v1.0/security/alerts_v2"
HUNTING_PATH = "v1.0/security/runHuntingQuery"

_STATUS_TO_GRAPH = {
    AlertStatus.OPEN: "new",
    AlertStatus.IN_PROGRESS: "inProgress",
    AlertStatus.CLOSED: "resolved",
    AlertStatus.SUPPRESSED: "resolved",
}

# SamiGPT verdict -> (classification, determination) in Graph's enums.
VERDICT_TO_GRAPH = {
    "true_positive": ("truePositive", "other"),
    "false_positive": ("falsePositive", "notMalicious"),
    "benign_true_positive": ("informationalExpectedActivity", "confirmedActivity"),
}

_SEVERITIES = ("informational", "low", "medium", "high")
_SAFE_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,200}$")
_SAFE_SOURCE = re.compile(r"^[A-Za-z0-9]{1,80}$")


@dataclass
class DefenderSettings:
    tenant_id: str = ""
    client_id: str = ""
    client_secret: str = ""
    graph_url: str = DEFAULT_GRAPH_URL
    login_url: str = DEFAULT_LOGIN_URL
    verify_ssl: bool = True
    timeout_seconds: int = 30
    service_sources: List[str] = field(default_factory=list)
    write_back: bool = False
    connector_id: str = "defender"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DefenderSettings":
        data = data or {}
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        values = {k: v for k, v in data.items() if k in known}
        auth = data.get("auth") if isinstance(data.get("auth"), dict) else {}
        for key in ("tenant_id", "client_id", "client_secret"):
            if not values.get(key) and auth.get(key):
                values[key] = auth[key]
        if data.get("id") and "connector_id" not in values:
            values["connector_id"] = str(data["id"])
        if isinstance(values.get("service_sources"), str):
            values["service_sources"] = [s.strip() for s in values["service_sources"].split(",") if s.strip()]
        return cls(**values)


class DefenderXDRClient:
    vendor = "microsoft_defender"
    dialects: FrozenSet[str] = frozenset({"kql"})

    def __init__(self, settings: DefenderSettings, http: Optional[GraphHttpClient] = None) -> None:
        self.settings = settings
        self.http = http or GraphHttpClient(
            tenant_id=settings.tenant_id,
            client_id=settings.client_id,
            client_secret=settings.client_secret,
            graph_url=settings.graph_url,
            login_url=settings.login_url,
            verify_ssl=settings.verify_ssl,
            timeout_seconds=settings.timeout_seconds,
        )
        for source in settings.service_sources:
            if not _SAFE_SOURCE.match(source):
                raise IntegrationError(f"service_sources entry {source!r} is not a Graph serviceSource name")
        self.cluster_id = settings.connector_id

    @classmethod
    def from_settings(cls, data: Dict[str, Any]) -> "DefenderXDRClient":
        return cls(DefenderSettings.from_dict(data))

    # -- AlertSource -------------------------------------------------------- #

    def _alert_filter(self, query: AlertQuery) -> str:
        since = datetime.now(timezone.utc) - timedelta(hours=query.hours_back)
        clauses = [f"createdDateTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}"]
        if query.status is not None:
            clauses.append(f"status eq '{_STATUS_TO_GRAPH[query.status]}'")
        elif not query.include_investigated:
            clauses.append("(status eq 'new' or status eq 'inProgress')")
        if query.severity:
            severity = str(query.severity).lower()
            if severity == "critical":
                severity = "high"  # Graph has no critical; high is the top
            if severity in _SEVERITIES:
                clauses.append(f"severity eq '{severity}'")
        if self.settings.service_sources:
            ors = " or ".join(f"serviceSource eq '{s}'" for s in self.settings.service_sources)
            clauses.append(f"({ors})")
        return " and ".join(clauses)

    def get_alerts(self, query: AlertQuery) -> List[NormalizedAlert]:
        params = {"$filter": self._alert_filter(query), "$top": min(query.limit * 2 if query.host or query.rule_name else query.limit, 500)}
        alerts = [normalize_alert(item, MAPPING_ID) for item in self.http.iter_pages(ALERTS_PATH, params, limit=params["$top"])]
        if query.host:
            needle = query.host.lower()
            alerts = [a for a in alerts if any(needle == e.value.lower() for e in a.entities)]
        if query.rule_name:
            needle = query.rule_name.lower()
            alerts = [a for a in alerts if needle in (a.title or "").lower()]
        alerts.sort(key=lambda a: a.time or datetime.fromtimestamp(0, tz=timezone.utc), reverse=True)
        return alerts[: query.limit]

    def get_alert(self, alert_id: str) -> NormalizedAlert:
        return normalize_alert(self.http.get(f"{ALERTS_PATH}/{_alert_id(alert_id)}"), MAPPING_ID)

    # -- QueryRunner -------------------------------------------------------- #

    def run_query(self, dialect: str, query: str, *, earliest: Optional[str] = None, latest: Optional[str] = None,
                  limit: int = 100) -> QueryResult:
        dialect = (dialect or "").strip().lower()
        if dialect not in self.dialects:
            raise UnsupportedDialect(dialect, self.dialects)
        query = (query or "").strip()
        if not query:
            raise IntegrationError("The hunting query is empty")
        body: Dict[str, Any] = {"Query": query}
        timespan = _timespan(earliest or "-24h")
        if timespan:
            body["Timespan"] = timespan
        data = self.http.request("POST", HUNTING_PATH, json_body=body, idempotent=True)
        rows = [r for r in (data.get("results") or []) if isinstance(r, dict)]
        limit = max(1, min(int(limit), 1000))
        return QueryResult(query=query, events=[_row_to_event(r) for r in rows[:limit]], total_count=len(rows))

    # Legacy SIEMClient method used by existing tools.
    def search_security_events(self, query: str, limit: int = 100) -> QueryResult:
        return self.run_query("kql", query, limit=limit)

    # -- AlertWorkflow ------------------------------------------------------ #

    def set_status(self, alert_id: str, status: AlertStatus, reason: Optional[str] = None) -> Dict[str, Any]:
        status = AlertStatus(status)
        body = {"status": _STATUS_TO_GRAPH[status]}
        updated = self.http.request("PATCH", f"{ALERTS_PATH}/{_alert_id(alert_id)}", json_body=body)
        if reason:
            self.add_note(alert_id, reason)
        return {"alert_id": alert_id, "status": updated.get("status", body["status"])}

    def add_note(self, alert_id: str, note: str) -> Dict[str, Any]:
        note = (note or "").strip()
        if not note:
            raise IntegrationError("The comment is empty")
        body = {"@odata.type": "microsoft.graph.security.alertComment", "comment": note[:4000]}
        self.http.request("POST", f"{ALERTS_PATH}/{_alert_id(alert_id)}/comments", json_body=body)
        return {"alert_id": alert_id, "comment_added": True}

    def write_verdict(self, alert_id: str, verdict: str, comment: Optional[str] = None,
                      determination: Optional[str] = None) -> Dict[str, Any]:
        """Set Defender's classification/determination from a SamiGPT verdict and resolve the alert."""
        if verdict not in VERDICT_TO_GRAPH:
            raise IntegrationError(f"No Defender classification for verdict {verdict!r}")
        classification, default_determination = VERDICT_TO_GRAPH[verdict]
        body = {
            "status": "resolved",
            "classification": classification,
            "determination": determination or default_determination,
        }
        self.http.request("PATCH", f"{ALERTS_PATH}/{_alert_id(alert_id)}", json_body=body)
        if comment:
            self.add_note(alert_id, comment)
        return {"alert_id": alert_id, **body}

    # -- HealthCheck -------------------------------------------------------- #

    def probe(self) -> ConnectorHealth:
        health = ConnectorHealth(connector=self.settings.connector_id, vendor=self.vendor)
        started = time.monotonic()
        try:
            self.http.token(force=True)
            health.add("sign in to Microsoft Entra ID", True, f"tenant {self.settings.tenant_id}", _ms(started))
        except IntegrationError as exc:
            health.add("sign in to Microsoft Entra ID", False, str(exc), _ms(started))
            return health

        started = time.monotonic()
        sample: List[NormalizedAlert] = []
        try:
            sample = self.get_alerts(AlertQuery(hours_back=24 * 7, limit=5, include_investigated=True))
            health.add("read alerts (SecurityAlert.Read.All)", True, f"{len(sample)} alerts in the last 7 days", _ms(started))
        except IntegrationError as exc:
            health.add("read alerts (SecurityAlert.Read.All)", False, str(exc), _ms(started))

        started = time.monotonic()
        try:
            self.run_query("kql", "DeviceInfo | take 1", earliest="-1d")
            health.add("run Advanced Hunting (ThreatHunting.Read.All)", True, "KQL works", _ms(started))
        except IntegrationError as exc:
            if "HTTP 403" in str(exc):
                health.warnings.append("Advanced Hunting is not permitted: grant ThreatHunting.Read.All so the agent can run KQL.")
                health.add("run Advanced Hunting (ThreatHunting.Read.All)", True, "not permitted", _ms(started), skipped=True)
            else:
                health.add("run Advanced Hunting (ThreatHunting.Read.All)", False, str(exc), _ms(started))

        if sample:
            coverage = sum(a.parse_report.coverage for a in sample if a.parse_report) / len(sample)
            health.add("normalize sample alerts", coverage >= 0.75, f"{coverage:.0%} core-field coverage")
        if self.settings.write_back:
            health.warnings.append("Verdict write-back is on: needs SecurityAlert.ReadWrite.All.")
        return health


def _alert_id(alert_id: str) -> str:
    alert_id = str(alert_id or "").strip()
    if not _SAFE_ID.match(alert_id):
        raise IntegrationError("That is not a Defender alert id")
    return alert_id


def _timespan(earliest: str) -> Optional[str]:
    """``-24h`` -> ``PT24H``, ``-7d`` -> ``P7D``, ``-30m`` -> ``PT30M``; ISO durations pass through."""
    text = str(earliest or "").strip()
    if text.upper().startswith("P"):
        return text.upper()
    match = re.fullmatch(r"-?(\d{1,4})([mhdw])", text.lower())
    if not match:
        return None
    number, unit = int(match.group(1)), match.group(2)
    if unit == "w":
        return f"P{number * 7}D"
    if unit == "d":
        return f"P{number}D"
    return f"PT{number}{unit.upper()}"


def _row_to_event(row: Dict[str, Any]) -> SiemEvent:
    timestamp = to_datetime(row.get("Timestamp") or row.get("TimeGenerated")) or datetime.fromtimestamp(0, tz=timezone.utc)
    identity = row.get("ReportId") or row.get("EventId") or row.get("AlertId")
    if identity is None:
        identity = hashlib.sha1(repr(sorted((k, str(v)) for k, v in row.items())).encode("utf-8", "replace")).hexdigest()[:20]
    host = row.get("DeviceName") or row.get("Computer")
    message = row.get("ProcessCommandLine") or row.get("ActionType") or row.get("Title") or ""
    return SiemEvent(
        id=str(identity),
        timestamp=timestamp,
        source_type=SourceType.ENDPOINT if host else (SourceType.AUTH if row.get("AccountUpn") else SourceType.OTHER),
        message=str(message),
        host=host,
        username=row.get("AccountName") or row.get("AccountUpn") or row.get("InitiatingProcessAccountName"),
        ip=row.get("RemoteIP") or row.get("IPAddress") or row.get("LocalIP"),
        process_name=row.get("FileName") or row.get("InitiatingProcessFileName"),
        file_hash=row.get("SHA256") or row.get("InitiatingProcessSHA256"),
        raw=row,
    )


def _ms(started: float) -> float:
    return (time.monotonic() - started) * 1000
