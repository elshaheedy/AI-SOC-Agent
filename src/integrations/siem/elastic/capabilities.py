"""Capability-protocol adapters for :class:`ElasticSIEMClient`.

Mixed into the client so Elastic satisfies ``AlertSource``, ``AlertWorkflow``,
``QueryRunner`` and ``HealthCheck`` on top of its existing Elastic-named
methods, which stay unchanged for the current tools.
"""

from __future__ import annotations

import time
from typing import Any, Dict, FrozenSet, List, Optional

from ....api.capabilities import (
    AlertQuery,
    ConnectorHealth,
    UnsupportedDialect,
    relative_to_hours,
)
from ....api.siem import AlertStatus, QueryResult
from ....core.errors import IntegrationError
from ....normalize import NormalizedAlert, normalize_alert

ALERT_INDICES = ["alerts-*,.siem-signals-*,logs-endpoint.alerts-*", "alerts-*", "_all"]
_VERDICT_FIELDS = ("signal.ai.verdict", "kibana.alert.ai.verdict")


class ElasticCapabilities:
    """Requires ``self._http`` (ElasticHttpClient) and the client's alert helpers."""

    dialects: FrozenSet[str] = frozenset({"kql", "lucene", "eql", "esql", "dsl"})
    vendor = "elastic"

    # -- AlertSource -------------------------------------------------------- #

    def get_alerts(self, query: AlertQuery) -> List[NormalizedAlert]:
        must: List[Dict[str, Any]] = [{"range": {"@timestamp": {"gte": f"now-{query.hours_back}h"}}}]
        must_not: List[Dict[str, Any]] = []
        if query.status is None:
            must_not.append(self._alert_status_clause("closed"))
        else:
            must.append(self._alert_status_clause(_to_elastic_status(query.status)))
        if query.severity:
            must.append({"bool": {"should": [
                {"match": {"kibana.alert.severity": query.severity}},
                {"match": {"signal.rule.severity": query.severity}},
            ], "minimum_should_match": 1}})
        if query.host:
            must.append({"bool": {"should": [
                {"match": {"host.name": query.host}},
                {"match": {"host.hostname": query.host}},
            ], "minimum_should_match": 1}})
        if query.rule_name:
            must.append(self._alert_rule_name_clause(query.rule_name))
        if query.rule_id:
            must.append(self._alert_rule_id_clause(query.rule_id))
        if not query.include_investigated:
            for field_name in _VERDICT_FIELDS:
                must_not.append({"exists": {"field": field_name}})

        body: Dict[str, Any] = {
            "query": {"bool": {"must": must, **({"must_not": must_not} if must_not else {})}},
            # Over-fetch: verdicts written only into _source are often unmapped,
            # so the exists filter misses them and we drop them below.
            "size": min(500, query.limit * (3 if not query.include_investigated else 1)),
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
        response = self._search_with_fallback(ALERT_INDICES, body)
        alerts: List[NormalizedAlert] = []
        for hit in response.get("hits", {}).get("hits", []):
            if not query.include_investigated and _has_verdict(hit.get("_source") or {}):
                continue
            alerts.append(normalize_alert(hit))
            if len(alerts) >= query.limit:
                break
        return alerts

    def get_alert(self, alert_id: str) -> NormalizedAlert:
        alert_id = str(alert_id or "").strip()
        if not alert_id:
            raise IntegrationError("alert_id is required")
        response = self._search_with_fallback(ALERT_INDICES, {"query": {"ids": {"values": [alert_id]}}, "size": 1})
        hits = response.get("hits", {}).get("hits", [])
        if not hits:
            raise IntegrationError(f"Alert {alert_id} not found")
        return normalize_alert(hits[0])

    # -- AlertWorkflow ------------------------------------------------------ #

    def set_status(self, alert_id: str, status: AlertStatus, reason: Optional[str] = None) -> Dict[str, Any]:
        status = AlertStatus(status)
        if status == AlertStatus.CLOSED:
            return self.close_alert(alert_id, reason=reason)
        if status == AlertStatus.IN_PROGRESS:
            return self.set_alert_workflow_status(alert_id, "acknowledged")
        if status == AlertStatus.OPEN:
            return self.set_alert_workflow_status(alert_id, "open")
        raise IntegrationError(f"Elastic alerts cannot be set to {status.value}")

    def add_note(self, alert_id: str, note: str) -> Dict[str, Any]:
        return self.add_alert_note(alert_id, note)

    # -- QueryRunner -------------------------------------------------------- #

    def run_query(
        self,
        dialect: str,
        query: str,
        *,
        earliest: Optional[str] = None,
        latest: Optional[str] = None,
        limit: int = 100,
    ) -> QueryResult:
        dialect = (dialect or "").strip().lower()
        hours = relative_to_hours(earliest, default=24) if earliest else None
        limit = max(1, min(int(limit), 1000))
        if dialect == "kql":
            return self.search_kql_query(query, limit=limit, hours_back=hours)
        if dialect == "lucene":
            return self.search_lucene_query(query, limit=limit, hours_back=hours)
        if dialect == "eql":
            return self.search_eql_query(query, limit=limit, hours_back=hours)
        if dialect == "dsl":
            return self.search_dsl_query(query, limit=limit, hours_back=hours)
        if dialect == "esql":
            return self.search_esql_query(query, limit=limit)
        raise UnsupportedDialect(dialect, self.dialects)

    # -- HealthCheck -------------------------------------------------------- #

    def probe(self) -> ConnectorHealth:
        health = ConnectorHealth(connector=getattr(self, "cluster_id", None) or "elastic", vendor=self.vendor)

        started = time.monotonic()
        try:
            info = self._http.get("/")
            version = (info.get("version") or {}).get("number")
            health.version = version
            health.add("reach cluster and authenticate", True, f"Elasticsearch {version or 'unknown version'}",
                       _ms(started))
        except IntegrationError as exc:
            health.add("reach cluster and authenticate", False, str(exc), _ms(started))
            return health

        started = time.monotonic()
        try:
            who = self._http.get("/_security/_authenticate")
            health.auth_user = who.get("username")
            roles = ", ".join(who.get("roles") or []) or "no roles listed"
            health.add("identify API user", True, f"{health.auth_user} ({roles})", _ms(started))
        except IntegrationError as exc:
            # Security may be disabled on lab clusters: not fatal.
            health.add("identify API user", True, f"skipped: {exc}", _ms(started), skipped=True)

        started = time.monotonic()
        try:
            count = self._search_with_fallback(ALERT_INDICES, {"size": 0, "track_total_hits": True,
                                                               "query": {"range": {"@timestamp": {"gte": "now-24h"}}}})
            total = count.get("hits", {}).get("total", {})
            total = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
            health.add("read alert indices", True, f"{total} alerts in the last 24 h", _ms(started))
            health.extra["alerts_24h"] = total
        except IntegrationError as exc:
            health.add("read alert indices", False, str(exc), _ms(started))

        started = time.monotonic()
        try:
            sample = self.get_alerts(AlertQuery(hours_back=24 * 7, limit=5, include_investigated=True))
            if sample:
                coverage = sum(a.parse_report.coverage for a in sample) / len(sample)
                health.add("normalize sample alerts", coverage >= 0.75,
                           f"{len(sample)} alerts, {coverage:.0%} core-field coverage", _ms(started))
                if coverage < 0.75:
                    health.warnings.append("Alerts are missing core fields; check the field mapping preview.")
            else:
                health.add("normalize sample alerts", True, "no alerts in the last 7 days to check", _ms(started),
                           skipped=True)
        except IntegrationError as exc:
            health.add("normalize sample alerts", False, str(exc), _ms(started))
        return health


def _ms(started: float) -> float:
    return (time.monotonic() - started) * 1000


def _to_elastic_status(status: AlertStatus) -> str:
    return {
        AlertStatus.OPEN: "open",
        AlertStatus.IN_PROGRESS: "acknowledged",
        AlertStatus.CLOSED: "closed",
        AlertStatus.SUPPRESSED: "closed",
    }[AlertStatus(status)]


def _has_verdict(source: Dict[str, Any]) -> bool:
    from ....normalize.paths import get_values

    return any(get_values(source, field_name) for field_name in _VERDICT_FIELDS)
