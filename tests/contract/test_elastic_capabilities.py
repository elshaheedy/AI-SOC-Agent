"""ElasticSIEMClient against the vendor-neutral capability protocols."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from src.api.capabilities import (
    AlertQuery,
    AlertSource,
    AlertWorkflow,
    HealthCheck,
    QueryRunner,
    UnsupportedDialect,
    relative_to_hours,
)
from src.api.siem import AlertStatus, Severity
from src.core.errors import IntegrationError
from src.integrations.siem.elastic.elastic_client import ElasticSIEMClient
from src.integrations.siem.elastic.elastic_http import ElasticHttpClient

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "alerts"


class FakeElasticHttp(ElasticHttpClient):
    """Routes requests to canned responses; records every call."""

    def __init__(self, routes: Dict[str, Any]):
        super().__init__(base_url="https://elastic.example.test:9200", api_key="k")
        self.routes = routes
        self.calls: List[tuple] = []

    def request(self, method, endpoint, json_data=None, params=None, extra_headers=None):
        self.calls.append((method, endpoint, json_data))
        for key, value in self.routes.items():
            if key in endpoint:
                if isinstance(value, Exception):
                    raise value
                return value(json_data) if callable(value) else value
        raise IntegrationError(f"Elastic API error: HTTP 404: no route for {endpoint}")


def kibana_hit(**overrides) -> Dict[str, Any]:
    hit = json.loads((FIXTURES / "kibana8_encoded_powershell.json").read_text())
    hit["_source"].update(overrides)
    return hit


def search_response(hits):
    return {"hits": {"total": {"value": len(hits)}, "hits": hits}}


def test_elastic_satisfies_every_capability_protocol():
    client = ElasticSIEMClient(FakeElasticHttp({}))
    for protocol in (AlertSource, AlertWorkflow, QueryRunner, HealthCheck):
        assert isinstance(client, protocol)


def test_get_alerts_normalizes_and_filters_triaged():
    triaged = kibana_hit(**{"signal": {"ai": {"verdict": "false_positive"}}})
    triaged["_id"] = "triaged"
    fresh = kibana_hit()
    http = FakeElasticHttp({"_search": search_response([triaged, fresh, kibana_hit()])})
    client = ElasticSIEMClient(http)

    alerts = client.get_alerts(AlertQuery(hours_back=6, limit=1, severity="high"))
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.title == "Suspicious PowerShell Encoded Command"
    assert alert.severity == Severity.HIGH

    body = http.calls[0][2]
    must_not = json.dumps(body["query"]["bool"]["must_not"])
    assert "closed" in must_not and "signal.ai.verdict" in must_not
    assert body["query"]["bool"]["must"][0] == {"range": {"@timestamp": {"gte": "now-6h"}}}
    assert body["size"] == 3  # over-fetch to make up for unmapped verdicts


def test_get_alerts_with_explicit_status_includes_it():
    http = FakeElasticHttp({"_search": search_response([])})
    ElasticSIEMClient(http).get_alerts(AlertQuery(status="in_progress", include_investigated=True))
    body = http.calls[0][2]
    assert "acknowledged" in json.dumps(body["query"]["bool"]["must"])
    assert "must_not" not in body["query"]["bool"]


def test_get_alert_not_found():
    client = ElasticSIEMClient(FakeElasticHttp({"_search": search_response([])}))
    with pytest.raises(IntegrationError):
        client.get_alert("missing")


def test_set_status_routes_to_existing_methods(monkeypatch):
    client = ElasticSIEMClient(FakeElasticHttp({}))
    seen = []
    monkeypatch.setattr(client, "close_alert", lambda alert_id, reason=None: seen.append(("close", alert_id, reason)) or {})
    monkeypatch.setattr(client, "set_alert_workflow_status", lambda alert_id, status: seen.append(("wf", alert_id, status)) or {})
    monkeypatch.setattr(client, "add_alert_note", lambda alert_id, note: seen.append(("note", alert_id, note)) or {})
    client.set_status("a1", AlertStatus.CLOSED, reason="false_positive")
    client.set_status("a1", "in_progress")
    client.set_status("a1", AlertStatus.OPEN)
    client.add_note("a1", "checked")
    assert seen == [("close", "a1", "false_positive"), ("wf", "a1", "acknowledged"), ("wf", "a1", "open"), ("note", "a1", "checked")]
    with pytest.raises(IntegrationError):
        client.set_status("a1", AlertStatus.SUPPRESSED)


@pytest.mark.parametrize("dialect,method", [("kql", "search_kql_query"), ("lucene", "search_lucene_query"),
                                            ("eql", "search_eql_query"), ("dsl", "search_dsl_query")])
def test_run_query_dispatches_by_dialect(monkeypatch, dialect, method):
    client = ElasticSIEMClient(FakeElasticHttp({}))
    captured = {}
    monkeypatch.setattr(client, method, lambda q, limit, hours_back: captured.update(q=q, limit=limit, hours=hours_back) or "ok")
    assert client.run_query(dialect, "host.name:x", earliest="-7d", limit=5) == "ok"
    assert captured == {"q": "host.name:x", "limit": 5, "hours": 168}


def test_run_query_rejects_unknown_dialect():
    with pytest.raises(UnsupportedDialect):
        ElasticSIEMClient(FakeElasticHttp({})).run_query("spl", "index=main")


def test_probe_reports_each_step():
    http = FakeElasticHttp({
        "_security/_authenticate": {"username": "sami", "roles": ["viewer"]},
        "_search": lambda body: search_response([kibana_hit()]) if body.get("size") != 0 else {"hits": {"total": {"value": 12}}},
    })
    http.routes = {"_security": http.routes["_security/_authenticate"], "_search": http.routes["_search"]}
    # GET / (cluster info) is matched last so it does not shadow other routes.
    http.routes[""] = {"version": {"number": "8.15.0"}}
    health = ElasticSIEMClient(http).probe()
    assert health.ok, health.to_dict()
    assert health.version == "8.15.0"
    assert health.auth_user == "sami"
    names = [s.name for s in health.steps]
    assert names == ["reach cluster and authenticate", "identify API user", "read alert indices", "normalize sample alerts"]
    assert health.extra["alerts_24h"] == 12


def test_probe_stops_when_cluster_unreachable():
    http = FakeElasticHttp({"": IntegrationError("Elastic API request failed: connection refused")})
    health = ElasticSIEMClient(http).probe()
    assert not health.ok
    assert len(health.steps) == 1 and "refused" in health.steps[0].detail


def test_probe_tolerates_disabled_security_api():
    http = FakeElasticHttp({})
    http.routes = {
        "_security": IntegrationError("HTTP 500: security disabled"),
        "_search": lambda body: search_response([]) if body.get("size") != 0 else {"hits": {"total": 0}},
        "": {"version": {"number": "7.17.0"}},
    }
    health = ElasticSIEMClient(http).probe()
    assert health.ok
    assert health.steps[1].skipped


@pytest.mark.parametrize("value,hours", [("-24h", 24), ("7d", 168), ("-30m", 1), ("2w", 336), (None, 24), ("yesterday", 24)])
def test_relative_to_hours(value, hours):
    assert relative_to_hours(value) == hours
