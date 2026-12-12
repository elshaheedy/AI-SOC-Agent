"""ServiceNow client and case write-back, against an in-process fake Table API."""

from __future__ import annotations

import base64
from urllib.parse import urlsplit

import pytest

from src.cases import integrations
from src.cases.store import get_store
from src.core.connectors import validate_connector
from src.core.errors import IntegrationError
from src.integrations.itsm.servicenow import ServiceNowClient, servicenow_client as sn_mod
from src.integrations.siem.microsoft_defender import graph_http

from .fake_splunk import FakeResponse

SN = {
    "id": "servicenow", "kind": "itsm", "vendor": "servicenow",
    "instance_url": "https://acme.service-now.com", "table": "sn_si_incident",
    "auth": {"username": "svc", "password": "pw-123"}, "assignment_group": "SOC L2",
}
SYS_ID = "a" * 32


class FakeServiceNow:
    def __init__(self):
        self.calls = []
        self.tickets = {}
        self.status = None

    def __call__(self, method, url, **kwargs):
        path = urlsplit(url).path
        self.calls.append((method, path, kwargs))
        if self.status:
            return FakeResponse(self.status, {"error": {"message": "User Not Authorized"}})
        if path == "/oauth_token.do":
            return FakeResponse(200, {"access_token": "sn-oauth", "expires_in": 1800})
        if path == "/api/now/table/sn_si_incident" and method == "GET":
            query = (kwargs.get("params") or {}).get("sysparm_query", "")
            rows = [t for t in self.tickets.values() if f"correlation_id={t['correlation_id']}^" in query]
            return FakeResponse(200, {"result": rows[:1]})
        if path == "/api/now/table/sn_si_incident" and method == "POST":
            n = len(self.tickets) + 1
            ticket = dict(kwargs["json"], sys_id=f"{n:032x}", number=f"SIR00{n:05d}")
            self.tickets[ticket["sys_id"]] = ticket
            return FakeResponse(201, {"result": ticket})
        if path.startswith("/api/now/table/sn_si_incident/") and method == "PATCH":
            sys_id = path.rsplit("/", 1)[1]
            self.tickets.setdefault(sys_id, {"sys_id": sys_id}).update(kwargs["json"])
            return FakeResponse(200, {"result": self.tickets[sys_id]})
        return FakeResponse(404, {"error": {"message": "No Record found"}})


@pytest.fixture
def sn(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn_mod.requests, "request", fake)
    return fake


def _case(verdict="true_positive"):
    store = get_store()
    case, _ = store.create_from_alert({"id": "a1", "title": "Encoded PowerShell", "severity": "high",
                                       "entities": [{"type": "host", "value": "FIN-WS-22"}]}, source="splunk")
    store.set_status(case["id"], "investigating")
    store.submit_verdict(case["id"], verdict=verdict, confidence=0.94, summary="Malicious script",
                         reasons=["Tor exit node"], recommended_actions=["Isolate FIN-WS-22"])
    return store.set_status(case["id"], "completed")


def test_create_is_idempotent(sn):
    client = ServiceNowClient.from_settings(SN)
    case = _case()
    first = client.create_for_case(case)
    second = client.create_for_case(case)
    assert first["created"] and not second["created"] and first["sys_id"] == second["sys_id"]
    body = sn.tickets[first["sys_id"]]
    assert body["correlation_id"] == case["id"] and body["assignment_group"] == "SOC L2"
    assert body["impact"] == "1"
    assert "Recommended actions (not run by SamiGPT)" in body["description"]
    assert first["url"].startswith("https://acme.service-now.com/nav_to.do?uri=sn_si_incident.do")
    auth = sn.calls[0][2]["headers"]["Authorization"]
    assert base64.b64decode(auth.split()[1]).decode() == "svc:pw-123"


def test_oauth_client_credentials(sn):
    client = ServiceNowClient.from_settings({**SN, "auth": {"client_id": "c", "client_secret": "s"}})
    client.find_by_case("CASE-0001")
    assert sn.calls[0][1] == "/oauth_token.do"
    assert sn.calls[1][2]["headers"]["Authorization"] == "Bearer sn-oauth"


def test_errors_are_readable(sn):
    sn.status = 403
    with pytest.raises(IntegrationError) as err:
        ServiceNowClient.from_settings(SN).find_by_case("CASE-0001")
    assert "User Not Authorized" in str(err.value) and "roles" in str(err.value)
    assert "pw-123" not in str(err.value)


def test_input_validation():
    with pytest.raises(IntegrationError):
        ServiceNowClient.from_settings({**SN, "instance_url": "http://acme.service-now.com"})
    with pytest.raises(IntegrationError):
        ServiceNowClient.from_settings({**SN, "table": "incident;drop"})
    client = ServiceNowClient.from_settings(SN)
    with pytest.raises(IntegrationError):
        client.add_work_note("../sys_user", "x")
    with pytest.raises(IntegrationError):
        client.find_by_case("CASE-1^ORactive=true")


def test_probe(sn):
    assert ServiceNowClient.from_settings(SN).probe().ok
    sn.status = 400
    health = ServiceNowClient.from_settings(SN).probe()
    assert not health.ok and any("set table to incident" in w for w in health.warnings)


def test_connector_validation():
    assert validate_connector(SN) == []
    assert len(validate_connector({"id": "s", "kind": "itsm", "vendor": "servicenow"})) == 2


# -- case write-back --------------------------------------------------------- #


@pytest.fixture
def with_servicenow(monkeypatch, sn):
    monkeypatch.setattr("src.core.connectors.connectors_of_kind", lambda kind, vendor=None: [SN] if kind == "itsm" else [])
    return sn


def test_agent_true_positive_opens_ticket(with_servicenow):
    case = _case()
    integrations.servicenow_on_agent_verdict(case)
    stored = get_store().get(case["id"])
    assert stored["external"]["servicenow"]["number"] == "SIR0000001"
    # A second completion does not open another ticket.
    integrations.servicenow_on_agent_verdict(stored)
    assert len(with_servicenow.tickets) == 1


def test_false_positive_opens_nothing(with_servicenow):
    integrations.servicenow_on_agent_verdict(_case("false_positive"))
    assert with_servicenow.tickets == {}


def test_analyst_verdict_adds_work_note(with_servicenow):
    case = _case()
    integrations.servicenow_on_agent_verdict(case)
    final = get_store().analyst_verdict(case["id"], verdict="false_positive", actor="alice", comment="Admin script")
    results = integrations.on_analyst_verdict(final)
    assert results["servicenow"] == "noted"
    note = list(with_servicenow.tickets.values())[0]["work_notes"]
    assert "alice overrode the verdict as False positive" in note and "Admin script" in note


def test_analyst_true_positive_opens_ticket_when_missing(with_servicenow):
    case = _case("false_positive")
    final = get_store().analyst_verdict(case["id"], verdict="tp", actor="bob")
    assert integrations.on_analyst_verdict(final)["servicenow"] == "opened"


def test_servicenow_failure_goes_on_timeline(with_servicenow):
    case = _case()
    with_servicenow.status = 500
    final = get_store().analyst_verdict(case["id"], verdict="tp", actor="bob")
    assert integrations.on_analyst_verdict(final)["servicenow"] == "failed"
    assert any("ServiceNow update failed" in t["text"] for t in get_store().get(case["id"])["timeline"])


def test_defender_write_back(monkeypatch):
    from .test_defender_graph import ALERT, SETTINGS, FakeGraph

    fake = FakeGraph()
    monkeypatch.setattr(graph_http.requests, "request", fake)
    monkeypatch.setattr("src.core.connectors.connectors_of_kind", lambda kind, vendor=None: [])
    monkeypatch.setattr("src.core.connectors.get_connector", lambda cid: {**SETTINGS, "write_back": True})
    store = get_store()
    case, _ = store.create_from_alert({"id": ALERT["id"], "title": "x"}, source="defender", connector_id="defender")
    final = store.analyst_verdict(case["id"], verdict="benign", actor="alice")
    assert integrations.on_analyst_verdict(final)["defender"] == "classified"
    patch = next(c for c in fake.calls if c[0] == "PATCH")
    assert patch[2]["json"]["classification"] == "informationalExpectedActivity"


def test_defender_write_back_off_by_default(monkeypatch):
    from .test_defender_graph import SETTINGS

    monkeypatch.setattr("src.core.connectors.connectors_of_kind", lambda kind, vendor=None: [])
    monkeypatch.setattr("src.core.connectors.get_connector", lambda cid: dict(SETTINGS))
    store = get_store()
    case, _ = store.create_from_alert({"id": "x1", "title": "x"}, source="defender", connector_id="defender")
    final = store.analyst_verdict(case["id"], verdict="tp", actor="alice")
    assert "defender" not in integrations.on_analyst_verdict(final)
