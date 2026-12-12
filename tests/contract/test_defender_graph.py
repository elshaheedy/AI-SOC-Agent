"""DefenderXDRClient against an in-process fake of Microsoft Graph (security API)."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from src.api.capabilities import AlertQuery, AlertSource, AlertWorkflow, HealthCheck, QueryRunner, UnsupportedDialect
from src.api.siem import AlertStatus
from src.core.connectors import validate_connector
from src.core.errors import IntegrationError
from src.integrations.siem.microsoft_defender import DefenderXDRClient, graph_http
from src.integrations.siem.microsoft_defender.defender_client import _timespan

from .fake_splunk import FakeResponse

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "alerts"
ALERT = json.loads((FIXTURES / "microsoft_defender_v2.json").read_text())

SETTINGS = {
    "id": "defender",
    "kind": "siem",
    "vendor": "microsoft_defender",
    "tenant_id": "tenant-1",
    "auth": {"client_id": "app-1", "client_secret": "s3cret-value"},
}


class FakeGraph:
    def __init__(self):
        self.calls = []
        self.token_calls = 0
        self.alerts = [ALERT, dict(ALERT, id="second", createdDateTime="2021-04-28T10:00:00Z", evidence=[])]
        self.fail_token = False
        self.expire_once = False
        self.hunting_status = 200

    def __call__(self, method, url, **kwargs):
        path = urlsplit(url).path
        self.calls.append((method, path, kwargs))
        if path.endswith("/oauth2/v2.0/token"):
            self.token_calls += 1
            assert kwargs["data"]["grant_type"] == "client_credentials"
            assert kwargs["data"]["scope"] == "https://graph.microsoft.com/.default"
            if self.fail_token:
                return FakeResponse(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret.\nTrace"})
            return FakeResponse(200, {"access_token": f"tok-{self.token_calls}", "expires_in": 3599})
        auth = kwargs["headers"]["Authorization"]
        if self.expire_once:
            self.expire_once = False
            return FakeResponse(401, {"error": {"code": "InvalidAuthenticationToken", "message": "expired"}})
        assert auth.startswith("Bearer tok-")
        if path == "/v1.0/security/alerts_v2" and method == "GET":
            params = kwargs.get("params") or {}
            if "page2" in url:
                return FakeResponse(200, {"value": [self.alerts[1]]})
            return FakeResponse(200, {"value": [self.alerts[0]],
                                      "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/alerts_v2?page2=1"})
        if path.startswith("/v1.0/security/alerts_v2/") and path.endswith("/comments"):
            return FakeResponse(200, {"value": [{"comment": kwargs["json"]["comment"]}]})
        if path.startswith("/v1.0/security/alerts_v2/") and method == "PATCH":
            return FakeResponse(200, dict(ALERT, **kwargs["json"]))
        if path.startswith("/v1.0/security/alerts_v2/") and method == "GET":
            return FakeResponse(200, ALERT)
        if path == "/v1.0/security/runHuntingQuery":
            if self.hunting_status != 200:
                return FakeResponse(self.hunting_status, {"error": {"code": "Forbidden", "message": "Missing role"}})
            return FakeResponse(200, {"schema": [], "results": [
                {"Timestamp": "2026-12-12T08:00:00Z", "DeviceName": "fin-ws-22", "FileName": "powershell.exe",
                 "ProcessCommandLine": "powershell -enc AAA", "AccountName": "jdoe", "SHA256": "ab" * 32, "ReportId": 7},
                {"Timestamp": "2026-12-12T08:01:00Z", "AccountUpn": "jdoe@contoso.com", "IPAddress": "185.220.101.4"},
            ]})
        return FakeResponse(404, {"error": {"code": "NotFound", "message": path}})


@pytest.fixture
def graph(monkeypatch):
    fake = FakeGraph()
    monkeypatch.setattr(graph_http.requests, "request", fake)
    return fake


def client(**overrides):
    return DefenderXDRClient.from_settings({**SETTINGS, **overrides})


def test_implements_capabilities(graph):
    c = client()
    assert isinstance(c, AlertSource) and isinstance(c, QueryRunner)
    assert isinstance(c, AlertWorkflow) and isinstance(c, HealthCheck)


def test_get_alerts_normalizes_and_pages(graph):
    alerts = client().get_alerts(AlertQuery(hours_back=24, limit=10))
    assert [a.id for a in alerts][0] == "second"  # newest first
    first = next(a for a in alerts if a.id == ALERT["id"])
    assert first.vendor == "microsoft" and first.severity.value == "high"
    assert first.mitre[0].technique_id == "T1564.001"
    values = {e.value for e in first.entities}
    assert {"tempdeviceDNS", "185.220.101.4", "temp@contoso.com"} <= values
    params = graph.calls[1][2]["params"]
    assert "createdDateTime ge " in params["$filter"]
    assert "(status eq 'new' or status eq 'inProgress')" in params["$filter"]


def test_filter_options(graph):
    c = client(service_sources=["microsoftDefenderForEndpoint"])
    f = c._alert_filter(AlertQuery(severity="critical", status=AlertStatus.CLOSED))
    assert "severity eq 'high'" in f and "status eq 'resolved'" in f
    assert "serviceSource eq 'microsoftDefenderForEndpoint'" in f


def test_bad_service_source_rejected():
    with pytest.raises(IntegrationError):
        client(service_sources=["x' or 1 eq 1"])


def test_host_filter_is_client_side(graph):
    alerts = client().get_alerts(AlertQuery(host="TEMPDEVICEDNS"))
    assert [a.id for a in alerts] == [ALERT["id"]]


def test_hunting_query(graph):
    result = client().run_query("kql", "DeviceProcessEvents | take 5", earliest="-7d", limit=1)
    body = graph.calls[-1][2]["json"]
    assert body == {"Query": "DeviceProcessEvents | take 5", "Timespan": "P7D"}
    assert result.total_count == 2 and len(result.events) == 1
    event = result.events[0]
    assert event.host == "fin-ws-22" and event.process_name == "powershell.exe" and event.id == "7"


def test_hunting_rejects_other_dialects(graph):
    with pytest.raises(UnsupportedDialect):
        client().run_query("spl", "index=main")


def test_token_cached_and_refreshed_on_401(graph):
    c = client()
    c.get_alert(ALERT["id"])
    c.get_alert(ALERT["id"])
    assert graph.token_calls == 1
    graph.expire_once = True
    c.get_alert(ALERT["id"])
    assert graph.token_calls == 2


def test_sign_in_error_is_readable(graph):
    graph.fail_token = True
    with pytest.raises(IntegrationError) as err:
        client().get_alert(ALERT["id"])
    assert "Invalid client secret" in str(err.value) and "Trace" not in str(err.value)
    assert "s3cret-value" not in str(err.value)


def test_write_verdict(graph):
    out = client().write_verdict(ALERT["id"], "false_positive", comment="SamiGPT: known admin tool")
    patch = next(c for c in graph.calls if c[0] == "PATCH")
    assert patch[2]["json"] == {"status": "resolved", "classification": "falsePositive", "determination": "notMalicious"}
    assert graph.calls[-1][1].endswith("/comments")
    assert out["classification"] == "falsePositive"


def test_set_status_and_note(graph):
    c = client()
    assert c.set_status(ALERT["id"], AlertStatus.IN_PROGRESS)["status"] == "inProgress"
    with pytest.raises(IntegrationError):
        c.add_note(ALERT["id"], "  ")


def test_alert_id_validated(graph):
    with pytest.raises(IntegrationError):
        client().get_alert("../../users")


def test_next_link_to_other_host_refused(graph, monkeypatch):
    c = client()
    with pytest.raises(IntegrationError):
        c.http.get("https://evil.example/v1.0/security/alerts_v2")


def test_probe(graph):
    health = client().probe()
    assert health.ok, health.to_dict()
    graph.hunting_status = 403
    health = client().probe()
    assert health.ok and any("ThreatHunting.Read.All" in w for w in health.warnings)


def test_probe_sign_in_failure(graph):
    graph.fail_token = True
    health = client().probe()
    assert not health.ok and len(health.steps) == 1


@pytest.mark.parametrize("raw,expected", [("-24h", "PT24H"), ("-7d", "P7D"), ("-2w", "P14D"), ("-30m", "PT30M"), ("P1D", "P1D"), ("yesterday", None)])
def test_timespan(raw, expected):
    assert _timespan(raw) == expected


def test_connector_validation():
    assert validate_connector(SETTINGS) == []
    problems = validate_connector({"id": "d", "kind": "siem", "vendor": "microsoft_defender"})
    assert len(problems) == 3


def test_requires_https():
    with pytest.raises(IntegrationError):
        client(graph_url="http://graph.example")
