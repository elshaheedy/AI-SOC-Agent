"""Alert intake: pulls from connectors into the queue, dedupes, reports errors per connector."""

from datetime import datetime, timezone

from src.api.capabilities import AlertQuery
from src.api.siem import AlertStatus, Severity
from src.cases.intake import AlertIntake
from src.cases.store import get_store
from src.normalize import NormalizedAlert


class FakeSource:
    def __init__(self, ids):
        self.ids = ids
        self.queries = []

    def get_alerts(self, query: AlertQuery):
        self.queries.append(query)
        return [NormalizedAlert(id=i, vendor="microsoft", source="defender_xdr", time=datetime.now(timezone.utc),
                                time_quality="exact", title=f"Alert {i}", severity=Severity.HIGH, severity_id=4,
                                status=AlertStatus.OPEN) for i in self.ids]

    def get_alert(self, alert_id):
        raise NotImplementedError


def test_pull_creates_and_dedupes():
    source = FakeSource(["a1", "a2"])
    pokes = []
    intake = AlertIntake(client_factory=lambda e: source,
                         connectors=lambda: [{"id": "defender", "vendor": "microsoft_defender"}],
                         on_new=lambda: pokes.append(1))
    first = intake.pull()
    assert first["defender"] == {"ok": True, "seen": 2, "created": 2}
    second = intake.pull()
    assert second["defender"]["created"] == 0
    assert pokes == [1]
    assert source.queries[0].hours_back == 24 and source.queries[1].hours_back == 2
    cases = get_store().list()["cases"]
    assert {c["source"] for c in cases} == {"defender"}
    assert get_store().get(cases[0]["id"])["connector_id"] == "defender"


def test_one_broken_connector_does_not_stop_others():
    good = FakeSource(["b1"])

    def factory(entry):
        if entry["id"] == "broken":
            raise ConnectionError("Splunk unreachable")
        return good

    intake = AlertIntake(client_factory=factory,
                         connectors=lambda: [{"id": "broken", "vendor": "splunk"}, {"id": "defender", "vendor": "microsoft_defender"}])
    report = intake.pull()
    assert report["broken"]["ok"] is False and "unreachable" in report["broken"]["error"]
    assert report["defender"]["created"] == 1


def test_non_alert_source_reported():
    intake = AlertIntake(client_factory=lambda e: object(), connectors=lambda: [{"id": "x", "vendor": "splunk"}])
    assert "cannot list alerts" in intake.pull()["x"]["error"]
