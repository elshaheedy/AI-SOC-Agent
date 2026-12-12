"""Splunk SIEM connector (Splunk Enterprise, Splunk Cloud, Enterprise Security).

Implements the capability protocols in ``src/api/capabilities.py``:

- ``AlertSource``    ES notable events (or a custom alert search) as NormalizedAlert
- ``AlertWorkflow``  ES ``notable_update``: status and comments
- ``QueryRunner``    SPL, with a guard against state-changing commands
- ``HealthCheck``    TLS + auth, server version, user capabilities, index access,
                     SPL execution, and normalization coverage of sample notables

Searches run through a transport: :class:`RestTransport` (Splunk REST API)
by default, or the Splunk MCP Server transport in ``mcp_transport.py``.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, List, Optional, Protocol

from ....api.capabilities import AlertQuery, ConnectorHealth, UnsupportedDialect
from ....api.siem import AlertStatus, QueryResult, SiemEvent, SourceType
from ....core.errors import IntegrationError
from ....core.logging import get_logger
from ....normalize import NormalizedAlert, normalize_alert
from ....normalize.extract import classify_host_or_ip
from ....normalize.transforms import to_datetime
from .spl import as_search, check_spl, spl_quote
from .splunk_http import SplunkHttpClient

logger = get_logger("sami.integrations.splunk")

# Enterprise Security notable status codes.
_STATUS_CODES = {
    AlertStatus.OPEN: 1,  # New
    AlertStatus.IN_PROGRESS: 2,
    AlertStatus.CLOSED: 5,
    AlertStatus.SUPPRESSED: 5,
}
_STATUS_LABELS = {
    AlertStatus.OPEN: ("New", "Unassigned"),
    AlertStatus.IN_PROGRESS: ("In Progress", "Pending"),
    AlertStatus.CLOSED: ("Resolved", "Closed"),
    AlertStatus.SUPPRESSED: ("Closed",),
}
_CLOSED_LABELS = ("Resolved", "Closed")


class SearchTransport(Protocol):
    name: str

    def search(self, spl: str, *, earliest: Optional[str], latest: Optional[str], limit: int) -> List[Dict[str, Any]]: ...


@dataclass
class SplunkSettings:
    base_url: str = ""
    token: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    verify_ssl: bool = True
    timeout_seconds: int = 30
    indexes: List[str] = field(default_factory=list)
    alerts_search: str = "`notable`"
    alert_lookback: str = "-30d"
    allow_write_commands: bool = False
    max_wait_seconds: int = 120
    connector_id: str = "splunk"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SplunkSettings":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        values = {k: v for k, v in (data or {}).items() if k in known}
        auth = (data or {}).get("auth") or {}
        if isinstance(auth, dict):
            values.setdefault("token", auth.get("token") or auth.get("secret"))
            values.setdefault("username", auth.get("username"))
            values.setdefault("password", auth.get("password"))
        if "api_token" in (data or {}) and not values.get("token"):
            values["token"] = data["api_token"]
        if data and data.get("id") and "connector_id" not in values:
            values["connector_id"] = str(data["id"])
        if isinstance(values.get("indexes"), str):
            values["indexes"] = [i.strip() for i in values["indexes"].split(",") if i.strip()]
        return cls(**values)


class RestTransport:
    """Runs SPL through the REST API: streaming export first, a search job for long searches."""

    name = "rest"

    def __init__(self, http: SplunkHttpClient, max_wait_seconds: int = 120) -> None:
        self.http = http
        self.max_wait_seconds = max_wait_seconds

    def search(self, spl: str, *, earliest: Optional[str], latest: Optional[str], limit: int) -> List[Dict[str, Any]]:
        try:
            return self.http.export(spl, earliest=earliest, latest=latest, limit=limit)
        except IntegrationError as exc:
            if "timed out" not in str(exc):
                raise
            logger.info("Splunk export timed out; retrying as a search job")
            return self.http.run_job(spl, earliest=earliest, latest=latest, limit=limit,
                                     max_wait_s=self.max_wait_seconds)


class SplunkSIEMClient:
    dialects: FrozenSet[str] = frozenset({"spl"})
    vendor = "splunk"

    def __init__(self, settings: SplunkSettings, transport: Optional[SearchTransport] = None,
                 http: Optional[SplunkHttpClient] = None) -> None:
        self.settings = settings
        self._http = http
        if self._http is None and settings.base_url and (settings.token or settings.password):
            self._http = SplunkHttpClient(
                base_url=settings.base_url,
                token=settings.token,
                username=settings.username,
                password=settings.password,
                verify_ssl=settings.verify_ssl,
                timeout_seconds=settings.timeout_seconds,
            )
        if transport is None:
            if self._http is None:
                raise IntegrationError("Splunk needs base_url and credentials, or an MCP transport")
            transport = RestTransport(self._http, settings.max_wait_seconds)
        self.transport = transport
        self.cluster_id = settings.connector_id

    @classmethod
    def from_settings(cls, data: Dict[str, Any], transport: Optional[SearchTransport] = None) -> "SplunkSIEMClient":
        return cls(SplunkSettings.from_dict(data), transport=transport)

    # -- searching ---------------------------------------------------------- #

    def _search(self, spl: str, *, earliest: Optional[str], latest: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        check_spl(spl, allow_write_commands=self.settings.allow_write_commands)
        return self.transport.search(as_search(spl), earliest=earliest, latest=latest, limit=max(1, int(limit)))

    def _index_clause(self) -> str:
        if not self.settings.indexes:
            return "index=*"
        return "(" + " OR ".join(f"index={spl_quote(i)}" for i in self.settings.indexes) + ")"

    # -- QueryRunner -------------------------------------------------------- #

    def run_query(self, dialect: str, query: str, *, earliest: Optional[str] = None, latest: Optional[str] = None,
                  limit: int = 100) -> QueryResult:
        dialect = (dialect or "").strip().lower()
        if dialect not in self.dialects:
            raise UnsupportedDialect(dialect, self.dialects)
        rows = self._search(query, earliest=earliest or "-24h", latest=latest, limit=min(int(limit), 1000))
        return QueryResult(query=query, events=[_row_to_event(r) for r in rows], total_count=len(rows))

    # Legacy SIEMClient methods used by existing tools.
    def search_security_events(self, query: str, limit: int = 100) -> QueryResult:
        return self.run_query("spl", query, limit=limit)

    def search_user_activity(self, username: str, limit: int = 100) -> QueryResult:
        user = spl_quote(username)
        spl = f"{self._index_clause()} (user={user} OR src_user={user} OR Account_Name={user}) | head {int(limit)}"
        return self.run_query("spl", spl, earliest="-7d", limit=limit)

    def pivot_on_indicator(self, indicator: str, limit: int = 200) -> QueryResult:
        spl = f"{self._index_clause()} {spl_quote(indicator)} | head {int(limit)}"
        return self.run_query("spl", spl, earliest="-7d", limit=limit)

    # -- AlertSource -------------------------------------------------------- #

    def _alerts_spl(self, query: AlertQuery) -> str:
        parts = [self.settings.alerts_search or "`notable`"]
        filters: List[str] = []
        if query.status is None:
            labels = " OR ".join(f"status_label={spl_quote(l)}" for l in _CLOSED_LABELS)
            filters.append(f"NOT ({labels})")
        else:
            labels = " OR ".join(f"status_label={spl_quote(l)}" for l in _STATUS_LABELS[query.status])
            filters.append(f"({labels})")
        if query.severity:
            filters.append(f"(urgency={spl_quote(query.severity)} OR severity={spl_quote(query.severity)})")
        if query.host:
            host = spl_quote(query.host)
            filters.append(f"(dest={host} OR src={host} OR orig_host={host} OR dvc={host})")
        if query.rule_name:
            name = spl_quote(query.rule_name)
            filters.append(f"(rule_name={name} OR search_name={name})")
        if query.rule_id:
            filters.append(f"(rule_id={spl_quote(query.rule_id)} OR savedsearch_name={spl_quote(query.rule_id)})")
        if not query.include_investigated:
            filters.append('NOT comment="*SamiGPT verdict*"')
        if filters:
            parts.append("search " + " ".join(filters))
        parts.append("sort - _time")
        parts.append(f"head {query.limit}")
        return " | ".join(parts)

    def get_alerts(self, query: AlertQuery) -> List[NormalizedAlert]:
        rows = self._search(self._alerts_spl(query), earliest=f"-{query.hours_back}h", limit=query.limit)
        return [normalize_alert(row, _mapping_for(row)) for row in rows]

    def get_alert(self, alert_id: str) -> NormalizedAlert:
        alert_id = str(alert_id or "").strip()
        if not alert_id:
            raise IntegrationError("alert_id is required")
        spl = f"{self.settings.alerts_search or '`notable`'} | search event_id={spl_quote(alert_id)} | head 1"
        rows = self._search(spl, earliest=self.settings.alert_lookback, limit=1)
        if not rows:
            raise IntegrationError(f"Notable {alert_id} not found in the last {self.settings.alert_lookback.lstrip('-')}")
        return normalize_alert(rows[0], _mapping_for(rows[0]))

    # -- AlertWorkflow (Enterprise Security) -------------------------------- #

    def _notable_update(self, alert_id: str, **fields: Any) -> Dict[str, Any]:
        if self._http is None:
            raise IntegrationError("Updating notables needs the Splunk REST connection (not available over MCP only)")
        data = {"ruleUIDs": alert_id, **{k: v for k, v in fields.items() if v is not None}}
        result = self._http.post("services/notable_update", data=data)
        if result and result.get("success") is False:
            raise IntegrationError(f"Splunk notable_update failed: {result.get('message')}")
        return {"success": True, "alert_id": alert_id, "response": result}

    def set_status(self, alert_id: str, status: AlertStatus, reason: Optional[str] = None) -> Dict[str, Any]:
        status = AlertStatus(status)
        comment = f"SamiGPT verdict: {reason}" if reason and status == AlertStatus.CLOSED else reason
        return self._notable_update(alert_id, status=_STATUS_CODES[status], comment=comment)

    def add_note(self, alert_id: str, note: str) -> Dict[str, Any]:
        if not (note or "").strip():
            raise IntegrationError("note is empty")
        return self._notable_update(alert_id, comment=note)

    # -- Legacy workflow names used by the approval queue and tools_siem ---- #

    def close_alert(self, alert_id: str, reason: Optional[str] = None, comment: Optional[str] = None) -> Dict[str, Any]:
        text = " - ".join(p for p in (reason, comment) if p) or None
        return self.set_status(alert_id, AlertStatus.CLOSED, text)

    def add_alert_note(self, alert_id: str, note: str) -> Dict[str, Any]:
        result = self.add_note(alert_id, note)
        return {**result, "note": note}

    def update_alert_verdict(self, alert_id: str, verdict: str, comment: Optional[str] = None) -> Dict[str, Any]:
        text = f"SamiGPT verdict: {verdict}" + (f" - {comment}" if comment else "")
        return self._notable_update(alert_id, comment=text)

    def tag_alert(self, alert_id: str, tag: str) -> Dict[str, Any]:
        return {**self._notable_update(alert_id, comment=f"SamiGPT tag: {tag}"), "tag": tag}

    # -- HealthCheck -------------------------------------------------------- #

    def probe(self) -> ConnectorHealth:
        health = ConnectorHealth(connector=self.settings.connector_id, vendor=self.vendor)
        health.extra["transport"] = self.transport.name

        if self._http is not None:
            started = time.monotonic()
            try:
                info = self._http.get("services/server/info")
                content = ((info.get("entry") or [{}])[0]).get("content", {})
                health.version = content.get("version")
                product = content.get("product_type") or content.get("instance_type") or "splunk"
                health.add("reach Splunk and authenticate", True,
                           f"Splunk {health.version or '?'} ({product}, {content.get('serverName', 'unknown host')})",
                           _ms(started))
            except IntegrationError as exc:
                health.add("reach Splunk and authenticate", False, str(exc), _ms(started))
                return health

            started = time.monotonic()
            try:
                ctx = self._http.get("services/authentication/current-context")
                content = ((ctx.get("entry") or [{}])[0]).get("content", {})
                health.auth_user = content.get("username")
                capabilities = set(content.get("capabilities") or [])
                roles = ", ".join(content.get("roles") or []) or "no roles"
                health.add("identify API user", True, f"{health.auth_user} ({roles})", _ms(started))
                if capabilities and "edit_notable_events" not in capabilities:
                    health.warnings.append("This user cannot update notables (edit_notable_events); closing and notes will fail.")
            except IntegrationError as exc:
                health.add("identify API user", True, f"skipped: {exc}", _ms(started), skipped=True)

            started = time.monotonic()
            try:
                listing = self._http.get("services/data/indexes", params={"count": 0, "datatype": "all"})
                names = {e.get("name") for e in listing.get("entry") or [] if isinstance(e, dict)}
                missing = [i for i in self.settings.indexes if i not in names and "*" not in i]
                detail = f"{len(names)} indexes visible"
                if missing:
                    detail += f"; not visible: {', '.join(missing)}"
                health.add("list indexes", not missing, detail, _ms(started))
            except IntegrationError as exc:
                health.add("list indexes", False, str(exc), _ms(started))

        started = time.monotonic()
        try:
            rows = self._search("| makeresults | eval sami_check=1", earliest=None, limit=1)
            ok = bool(rows) and str(rows[0].get("sami_check")) == "1"
            health.add("run SPL", ok, f"via {self.transport.name}" if ok else "search returned no rows", _ms(started))
        except IntegrationError as exc:
            health.add("run SPL", False, str(exc), _ms(started))
            return health

        started = time.monotonic()
        try:
            sample = self.get_alerts(AlertQuery(hours_back=24 * 7, limit=5, include_investigated=True,
                                                status=None))
            if sample:
                coverage = sum(a.parse_report.coverage for a in sample) / len(sample)
                health.add("normalize sample notables", coverage >= 0.75,
                           f"{len(sample)} notables, {coverage:.0%} core-field coverage", _ms(started))
            else:
                health.add("normalize sample notables", True, "no notables in the last 7 days to check",
                           _ms(started), skipped=True)
        except IntegrationError as exc:
            text = str(exc)
            if "notable" in text.lower() or "macro" in text.lower():
                health.warnings.append("The `notable` macro is missing: Enterprise Security may not be installed. "
                                       "Set alerts_search to the search that returns your alerts.")
                health.add("normalize sample notables", True, "skipped: Enterprise Security not detected",
                           _ms(started), skipped=True)
            else:
                health.add("normalize sample notables", False, text, _ms(started))
        return health


def _mapping_for(row: Dict[str, Any]) -> Optional[str]:
    """Rows from the notable search always use the Splunk mapping, even when sparse."""
    return "splunk_notable_v1"


def _row_to_event(row: Dict[str, Any]) -> SiemEvent:
    timestamp = to_datetime(row.get("_time")) or datetime.fromtimestamp(0, tz=timezone.utc)
    identity = row.get("_cd") or row.get("event_id")
    if not identity:
        identity = hashlib.sha1(repr(sorted(row.items())).encode("utf-8", "replace")).hexdigest()[:20]
    host = _first(row.get("host")) or _first(row.get("dest"))
    ip = _first(row.get("src_ip")) or _first(row.get("src"))
    if ip and classify_host_or_ip(str(ip)).value != "ip":
        ip = None
    return SiemEvent(
        id=str(identity),
        timestamp=timestamp,
        source_type=_source_type(str(row.get("sourcetype") or "")),
        message=str(_first(row.get("_raw")) or ""),
        host=host,
        username=_first(row.get("user")),
        ip=ip,
        process_name=_first(row.get("process_name")) or _first(row.get("process")),
        file_hash=_first(row.get("file_hash")) or _first(row.get("sha256")),
        raw=row,
    )


def _first(value: Any) -> Optional[str]:
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None or value == "":
        return None
    return str(value)


def _source_type(sourcetype: str) -> SourceType:
    lowered = sourcetype.lower()
    if any(k in lowered for k in ("sysmon", "wineventlog", "xmlwineventlog", "crowdstrike", "edr", "osquery")):
        return SourceType.ENDPOINT
    if any(k in lowered for k in ("firewall", "pan:", "cisco:asa", "stream:", "zeek", "bro", "suricata", "netflow")):
        return SourceType.NETWORK
    if any(k in lowered for k in ("auth", "okta", "azure:aad", "linux_secure", "o365:management")):
        return SourceType.AUTH
    if any(k in lowered for k in ("aws:", "gcp:", "azure:", "o365")):
        return SourceType.CLOUD
    return SourceType.OTHER


def _ms(started: float) -> float:
    return (time.monotonic() - started) * 1000
