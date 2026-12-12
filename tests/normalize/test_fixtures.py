"""Regression tests: real-world-shaped alerts from each vendor normalize as expected."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.api.siem import AlertStatus, Severity
from src.normalize import EntityType, MappingError, Normalizer, normalize_alert
from src.normalize.engine import BUILTIN_DIR, Mapping

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "alerts"


def load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def entity_set(alert, kind):
    return set(alert.entities_of(kind))


def test_kibana8_alert_with_flat_and_nested_fields():
    alert = normalize_alert(load("kibana8_encoded_powershell.json"))
    report = alert.parse_report
    assert report.mapping_id == "elastic_kibana_alert_v8"
    assert alert.id.startswith("4b2f9d0c3e8a")
    assert alert.time == datetime(2026, 11, 30, 10, 15, 2, 481000, tzinfo=timezone.utc)
    assert alert.time_quality == "exact"
    assert alert.title == "Suspicious PowerShell Encoded Command"
    assert (alert.severity, alert.severity_id, alert.risk_score) == (Severity.HIGH, 4, 73.0)
    assert alert.status == AlertStatus.OPEN
    assert alert.rule.id == "5c7d2a4e-0e1f-4b3a-9c8d-7e6f5a4b3c2d"
    assert [m.technique_id for m in alert.mitre] == ["T1059.001", "T1059"]
    assert entity_set(alert, EntityType.HOST) == {"WS-0142"}
    assert {"10.20.30.42", "fe80::1c2:3ff:fe4a:5b6c", "185.220.101.4"} <= entity_set(alert, EntityType.IP)
    assert entity_set(alert, EntityType.HASH) == {"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c"}
    assert "powershell.exe" in entity_set(alert, EntityType.PROCESS)
    # The C2 address only appears in the command line: found by text fallback.
    c2 = next(e for e in alert.entities if e.value == "185.220.101.4")
    assert c2.source == "text"
    assert report.missing == []


def test_legacy_signal():
    alert = normalize_alert(load("elastic_legacy_signal.json"))
    assert alert.parse_report.mapping_id == "elastic_signal_legacy"
    assert alert.status == AlertStatus.CLOSED
    assert alert.severity == Severity.MEDIUM
    roles = {(e.value, e.role) for e in alert.entities if e.type == EntityType.IP}
    assert roles == {("10.1.1.5", "src"), ("45.33.32.156", "dst")}
    assert [m.technique_id for m in alert.mitre] == ["T1571"]


def test_splunk_notable_export_row_with_multivalue_and_tokens():
    alert = normalize_alert(load("splunk_notable_export_row.json"))
    assert alert.parse_report.mapping_id == "splunk_notable_v1"
    assert alert.vendor == "splunk"
    assert alert.title == "Brute force then successful logon for CORP\\svc_backup"
    assert alert.severity == Severity.HIGH  # urgency wins over severity
    assert alert.status == AlertStatus.OPEN  # ES status code 1 = New
    assert [m.technique_id for m in alert.mitre] == ["T1110", "T1078"]
    # "dest" holds both a hostname and an IP: each is typed by its value.
    assert entity_set(alert, EntityType.HOST) == {"DC-01"}
    assert {"10.0.0.10", "203.0.113.77"} <= entity_set(alert, EntityType.IP)
    assert entity_set(alert, EntityType.USER) == {"CORP\\svc_backup"}


def test_splunk_risk_only_notable_derives_severity():
    alert = normalize_alert(load("splunk_notable_risk_only.json"))
    assert alert.severity == Severity.HIGH
    assert alert.parse_report.fallbacks["severity"] == "derived from risk_score"
    assert alert.status == AlertStatus.IN_PROGRESS
    assert alert.time_quality == "exact"
    assert entity_set(alert, EntityType.HASH) == {"44d88612fea8a8f36de82e1278abb02f"}


def test_ocsf_detection_finding():
    alert = normalize_alert(load("ocsf_detection_finding.json"))
    assert alert.parse_report.mapping_id == "ocsf_detection_finding"
    assert alert.severity == Severity.CRITICAL
    assert alert.time == datetime(2025, 11, 30, 10, 18, 20, 123000, tzinfo=timezone.utc)
    assert [m.technique_id for m in alert.mitre] == ["T1003.001", "T1003"]
    assert entity_set(alert, EntityType.USER) == {"alice"}
    assert entity_set(alert, EntityType.HASH) == {"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}


def test_noisy_webhook_falls_back_to_generic_and_text():
    alert = normalize_alert(load("noisy_webhook.json"))
    report = alert.parse_report
    assert report.mapping_id == "generic"
    assert report.detected_by == "fallback"
    assert alert.title == "Impossible travel"  # found under alert.name by suffix
    assert alert.severity == Severity.HIGH  # "P2"
    assert alert.time_quality == "exact"
    assert [m.technique_id for m in alert.mitre] == ["T1078.004"]  # "identity" tag dropped
    assert {"198.51.100.23", "192.0.2.200"} <= entity_set(alert, EntityType.IP)
    assert entity_set(alert, EntityType.EMAIL) == {"bob@example.org"}
    domains = entity_set(alert, EntityType.DOMAIN)
    assert "idp.example.org" in domains
    assert not any(d.endswith(".pdf") or d == "v1.2.3" for d in domains)
    assert "id" in report.missing and alert.id.startswith("sha1:")


def test_bad_timestamp_is_reported_not_invented():
    alert = normalize_alert(load("kibana8_bad_timestamp.json"))
    assert alert.time is None
    assert alert.time_quality == "missing"
    assert "time" in alert.parse_report.missing
    assert any("not-a-date" in w for w in alert.parse_report.warnings)
    assert alert.severity == Severity.CRITICAL
    assert entity_set(alert, EntityType.HOST) == {"flat-dotted-host"}


def test_synthetic_id_is_stable():
    raw = load("noisy_webhook.json")
    assert normalize_alert(raw).id == normalize_alert(json.loads(json.dumps(raw))).id


def test_explicit_mapping_and_unknown_mapping():
    raw = load("splunk_notable_risk_only.json")
    assert normalize_alert(raw, "generic").parse_report.detected_by == "explicit"
    with pytest.raises(MappingError):
        normalize_alert(raw, "nope")


def test_to_dict_is_json_serialisable_and_bridges_to_siem_alert():
    alert = normalize_alert(load("kibana8_encoded_powershell.json"))
    json.dumps(alert.to_dict())
    legacy = alert.to_siem_alert()
    assert legacy.title == alert.title and "WS-0142" in legacy.related_entities


def test_override_dir_replaces_builtin_mapping(tmp_path):
    (tmp_path / "custom.yaml").write_text(
        "id: generic\nvendor: acme\nsource: acme_webhook\npriority: 0\ndeep_search: true\n"
        "fields:\n  title: [alert.name]\n  id: [alert.name]\n",
        encoding="utf-8",
    )
    normalizer = Normalizer.from_dirs(BUILTIN_DIR, tmp_path)
    alert = normalizer.normalize(load("noisy_webhook.json"))
    assert alert.vendor == "acme" and alert.id == "Impossible travel"


def test_broken_mapping_file_is_skipped(tmp_path):
    (tmp_path / "bad.yaml").write_text("id: bad\nfields:\n  time: {paths: [x], transform: nope}\n", encoding="utf-8")
    (tmp_path / "worse.yaml").write_text(": : :", encoding="utf-8")
    normalizer = Normalizer.from_dirs(BUILTIN_DIR, tmp_path)
    assert "bad" not in normalizer.mapping_ids
    assert "generic" in normalizer.mapping_ids


def test_mapping_rejects_bad_entity_rule():
    with pytest.raises(MappingError):
        Mapping.from_dict({"id": "x", "entities": {"ip": [{"role": "src"}]}})
