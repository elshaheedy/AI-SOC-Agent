"""SplunkSIEMClient over the REST API, against an in-process fake Splunk."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.api.capabilities import AlertQuery, AlertSource, AlertWorkflow, HealthCheck, QueryRunner, UnsupportedDialect
from src.api.siem import AlertStatus, Severity
from src.core.errors import IntegrationError
from src.core.resilience import CircuitOpenError
from src.integrations.siem.splunk import SplunkSettings, SplunkSIEMClient
from src.integrations.siem.splunk import splunk_http
from src.integrations.siem.splunk.spl import SPLRejected, check_spl, commands_in, spl_quote
from src.normalize import EntityType

from .fake_splunk import FakeResponse, FakeSplunk, export_lines, standard_splunk

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "alerts"
NOTABLE = json.loads((FIXTURES / "splunk_notable_export_row.json").read_text())["result"]

SETTINGS = {
    "id": "splunk_prod",
    "base_url": "https://splunk.example.test:8089",
    "auth": {"type": "bearer", "token": "tok-123"},
    "indexes": ["main", "wineventlog"],
}


@pytest.fixture
def fake(monkeypatch):
    fake = standard_splunk([NOTABLE])
    monkeypatch.setattr(splunk_http.requests, "request", fake)
    monkeypatch.setattr(splunk_http, "_sleep", lambda s: None)
    return fake


def client(**overrides) -> SplunkSIEMClient:
    return SplunkSIEMClient.from_settings({**SETTINGS, **overrides})


# -- construction and auth --------------------------------------------------- #


def test_settings_accept_connector_shape_and_legacy_keys():
    s = SplunkSettings.from_dict({**SETTINGS, "indexes": "main, notable"})
    assert (s.token, s.connector_id, s.indexes) == ("tok-123", "splunk_prod", ["main", "notable"])
    assert SplunkSettings.from_dict({"base_url": "https://x:8089", "api_token": "t"}).token == "t"


def test_requires_credentials():
    with pytest.raises(IntegrationError):
        SplunkSIEMClient.from_settings({"base_url": "https://x:8089"})


def test_bearer_and_basic_auth_headers(fake, monkeypatch):
    client().run_query("spl", "index=main | head 1")
    assert fake.calls[-1]["headers"]["Authorization"] == "Bearer tok-123"
    basic = SplunkSIEMClient.from_settings({"base_url": "https://splunk.example.test:8089", "username": "u", "password": "p"})
    basic.run_query("spl", "index=main")
    assert fake.calls[-1]["headers"]["Authorization"] == "Basic dTpw"


def test_protocols():
    c = client()
    for protocol in (AlertSource, AlertWorkflow, QueryRunner, HealthCheck):
        assert isinstance(c, protocol)


# -- queries ------------------------------------------------------------------ #


def test_run_query_streams_export_and_skips_previews(fake):
    result = client().run_query("spl", "index=main sourcetype=XmlWinEventLog EventCode=4625", earliest="-4h", limit=10)
    call = fake.last("/jobs/export")
    assert call["data"]["search"].startswith("search index=main")
    assert call["data"]["earliest_time"] == "-4h"
    assert call["params"]["output_mode"] == "json"
    assert result.total_count == 1  # the preview row was skipped
    event = result.events[0]
    assert event.host == "DC-01"
    assert event.ip == "203.0.113.77"


def test_run_query_respects_limit(fake):
    rows = [{"_time": "2026-11-30T10:00:00Z", "n": str(i)} for i in range(50)]
    fake.on("POST", "/services/search/v2/jobs/export", FakeResponse(200, lines=export_lines(rows)))
    assert client().run_query("spl", "index=main", limit=7).total_count == 7


def test_search_error_messages_raise(fake):
    fake.on("POST", "/services/search/v2/jobs/export",
            FakeResponse(200, lines=export_lines([], messages=[{"type": "FATAL", "text": "Unknown search command 'foo'"}])))
    with pytest.raises(IntegrationError, match="Unknown search command"):
        client().run_query("spl", "index=main | foo")


def test_falls_back_to_v1_search_endpoints(fake):
    v2 = fake.routes.pop(("POST", "/services/search/v2/jobs/export"))
    fake.on("POST", "/services/search/jobs/export", v2)
    c = client()
    assert c.run_query("spl", "index=main").total_count == 1
    assert c.run_query("spl", "index=main").total_count == 1
    paths = [call["path"] for call in fake.calls]
    assert paths.count("/services/search/v2/jobs/export") == 1  # learned once, then v1 only


def test_dangerous_spl_is_refused_before_any_request(fake):
    for spl in ("index=main | delete", "| makeresults | outputlookup evil.csv", "index=x [search index=y | sendemail to=a@b.c]",
                "| script python exploit"):
        with pytest.raises(SPLRejected):
            client().run_query("spl", spl)
    assert fake.calls == []


def test_write_commands_can_be_enabled(fake):
    client(allow_write_commands=True).run_query("spl", "index=main | outputlookup x.csv")
    assert fake.calls


def test_quoting_and_command_parsing():
    assert spl_quote('a"b\\c') == '"a\\"b\\\\c"'
    assert commands_in('index=main "| delete" | stats count') == ["search", "stats"]
    assert commands_in("`notable` | search urgency=high") == ["search", "search"]
    check_spl('index=main message="please | delete everything"')  # inside a string: fine


def test_unsupported_dialect():
    with pytest.raises(UnsupportedDialect):
        client().run_query("kql", "host.name:x")


def test_auth_failure_is_clear(fake):
    fake.on("POST", "/services/search/v2/jobs/export",
            FakeResponse(401, {"messages": [{"type": "WARN", "text": "call not properly authenticated"}]}))
    with pytest.raises(IntegrationError, match="rejected the credentials"):
        client().run_query("spl", "index=main")


def test_transient_5xx_is_retried(fake):
    good = fake.routes[("POST", "/services/search/v2/jobs/export")]
    fake.on("POST", "/services/search/v2/jobs/export", [FakeResponse(503, {"messages": []}), good])
    assert client().run_query("spl", "index=main").total_count == 1


def test_breaker_opens_after_repeated_outage(fake):
    fake.on("POST", "/services/search/v2/jobs/export", FakeResponse(500, {"messages": [{"text": "down"}]}))
    c = client()
    for _ in range(2):
        with pytest.raises(IntegrationError):
            c.run_query("spl", "index=main")
    with pytest.raises(CircuitOpenError):
        c.run_query("spl", "index=main")


def test_long_search_falls_back_to_job(fake):
    calls = {"n": 0}

    def export(request):
        raise splunk_http.requests.exceptions.ReadTimeout("slow")

    fake.on("POST", "/services/search/v2/jobs/export", export)
    fake.on("POST", "/services/search/v2/jobs", FakeResponse(201, {"sid": "1700.42"}))
    fake.on("GET", "/services/search/v2/jobs/1700.42", [
        FakeResponse(200, {"entry": [{"content": {"isDone": False, "dispatchState": "RUNNING"}}]}),
        FakeResponse(200, {"entry": [{"content": {"isDone": True, "dispatchState": "DONE"}}]}),
    ])
    fake.on("GET", "/services/search/v2/jobs/1700.42/results", FakeResponse(200, {"results": [NOTABLE]}))
    result = client().run_query("spl", "index=main | stats count by host", limit=5)
    assert result.total_count == 1
    assert fake.last("/services/search/v2/jobs/1700.42/results")["params"]["count"] == 5


def test_failed_job_is_cancelled(fake):
    def export(request):
        raise splunk_http.requests.exceptions.ReadTimeout("slow")

    fake.on("POST", "/services/search/v2/jobs/export", export)
    fake.on("POST", "/services/search/v2/jobs", FakeResponse(201, {"sid": "9"}))
    fake.on("GET", "/services/search/v2/jobs/9", FakeResponse(200, {"entry": [{"content": {"isFailed": True, "messages": ["bad"]}}]}))
    fake.on("POST", "/services/search/v2/jobs/9/control", FakeResponse(200, {}))
    with pytest.raises(IntegrationError, match="search failed"):
        client().run_query("spl", "index=main")
    assert fake.last("/jobs/9/control")["data"] == {"action": "cancel"}


# -- alerts ------------------------------------------------------------------- #


def test_get_alerts_builds_notable_search_and_normalizes(fake):
    alerts = client().get_alerts(AlertQuery(hours_back=12, limit=10, severity="high", host="DC-01"))
    search = fake.last("/jobs/export")["data"]["search"]
    assert search.startswith("search `notable` | search NOT (status_label=\"Resolved\" OR status_label=\"Closed\")")
    assert '(urgency="high" OR severity="high")' in search
    assert 'dest="DC-01"' in search
    assert 'NOT comment="*SamiGPT verdict*"' in search
    assert search.endswith("| sort - _time | head 10")
    assert fake.last("/jobs/export")["data"]["earliest_time"] == "-12h"

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.vendor == "splunk" and alert.severity == Severity.HIGH
    assert "DC-01" in alert.entities_of(EntityType.HOST)


def test_get_alerts_escapes_attacker_controlled_filters(fake):
    client().get_alerts(AlertQuery(host='x" OR index=* | delete "'))
    search = fake.last("/jobs/export")["data"]["search"]
    assert 'dest="x\\" OR index=* | delete \\""' in search


def test_get_alert_by_event_id(fake):
    alert = client().get_alert(NOTABLE["event_id"])
    assert alert.id == NOTABLE["event_id"]
    assert fake.last("/jobs/export")["data"]["earliest_time"] == "-30d"


def test_get_alert_missing(fake):
    fake.on("POST", "/services/search/v2/jobs/export", FakeResponse(200, lines=export_lines([])))
    with pytest.raises(IntegrationError, match="not found"):
        client().get_alert("nope")


def test_set_status_and_note_use_notable_update(fake):
    c = client()
    c.set_status("ev-1", AlertStatus.CLOSED, reason="false_positive")
    assert fake.last("/notable_update")["data"] == {"ruleUIDs": "ev-1", "status": 5, "comment": "SamiGPT verdict: false_positive"}
    c.set_status("ev-1", AlertStatus.IN_PROGRESS)
    assert fake.last("/notable_update")["data"] == {"ruleUIDs": "ev-1", "status": 2}
    c.add_note("ev-1", "checked with owner")
    assert fake.last("/notable_update")["data"] == {"ruleUIDs": "ev-1", "comment": "checked with owner"}


def test_notable_update_failure(fake):
    fake.on("POST", "/services/notable_update", FakeResponse(200, {"success": False, "message": "no such event"}))
    with pytest.raises(IntegrationError, match="no such event"):
        client().add_note("ev-1", "x")


# -- health ------------------------------------------------------------------- #


def test_probe_happy_path(fake):
    health = client().probe()
    assert health.ok, health.to_dict()
    assert health.version == "9.3.1" and health.auth_user == "sami_svc"
    assert [s.name for s in health.steps] == [
        "reach Splunk and authenticate", "identify API user", "list indexes", "run SPL", "normalize sample notables"]
    assert health.warnings == []


def test_probe_flags_missing_index_and_capability(fake):
    fake.on("GET", "/services/authentication/current-context", FakeResponse(200, {"entry": [{"content": {
        "username": "ro", "roles": ["user"], "capabilities": ["search"]}}]}))
    health = client(indexes=["main", "edr_logs"]).probe()
    index_step = next(s for s in health.steps if s.name == "list indexes")
    assert not index_step.ok and "edr_logs" in index_step.detail
    assert any("edit_notable_events" in w for w in health.warnings)
    assert not health.ok


def test_probe_stops_on_auth_failure(fake):
    fake.on("GET", "/services/server/info", FakeResponse(401, {"messages": [{"text": "Unauthorized"}]}))
    health = client().probe()
    assert not health.ok and len(health.steps) == 1
    assert "rejected the credentials" in health.steps[0].detail


def test_probe_without_enterprise_security(fake):
    def export(request):
        if "makeresults" in request["data"]["search"]:
            return FakeResponse(200, lines=export_lines([{"sami_check": "1"}]))
        return FakeResponse(200, lines=export_lines([], messages=[{"type": "ERROR", "text": "Error in 'SearchParser': The search specifies a macro 'notable' that cannot be found."}]))

    fake.on("POST", "/services/search/v2/jobs/export", export)
    health = client().probe()
    assert health.ok
    assert any("Enterprise Security" in w for w in health.warnings)
