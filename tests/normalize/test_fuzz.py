"""Property tests: the normalizer survives arbitrary, malformed alert payloads."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from src.api.siem import AlertStatus, Severity
from src.normalize import EntityType, normalize_alert
from src.normalize.extract import extract_from_text, is_hash
from src.normalize.transforms import severity_id, to_datetime

KNOWN_KEYS = [
    "@timestamp", "_time", "time", "timestamp", "kibana.alert.rule.name", "kibana.alert.severity",
    "kibana.alert.uuid", "signal", "rule", "event_id", "search_name", "urgency", "severity", "risk_score",
    "status", "dest", "src", "src_ip", "user", "host", "host.name", "source", "destination", "message",
    "finding_info", "class_uid", "severity_id", "_raw", "file_hash", "annotations.mitre_attack", "tags",
]

scalars = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**63), max_value=2**63),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=60),
    st.sampled_from(["high", "P1", "critical", "2026-11-30T10:00:00Z", "10.0.0.1", "not-a-date", "T1059.001",
                     "44d88612fea8a8f36de82e1278abb02f", "CORP\\bob", "1764497804", "$user$", "open", "4"]),
)
keys = st.one_of(st.sampled_from(KNOWN_KEYS), st.text(min_size=1, max_size=20))
payloads = st.recursive(
    scalars,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(keys, children, max_size=8),
    ),
    max_leaves=40,
)
alerts = st.dictionaries(keys, payloads, max_size=12)


@settings(deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(alerts)
def test_never_raises_and_upholds_invariants(raw):
    alert = normalize_alert(raw)
    # Always a usable alert.
    assert alert.id and isinstance(alert.id, str)
    assert alert.title
    assert isinstance(alert.severity, Severity) and 0 <= alert.severity_id <= 6
    assert isinstance(alert.status, AlertStatus)
    # Never an invented timestamp.
    if alert.time is None:
        assert alert.time_quality == "missing"
    else:
        assert alert.time_quality == "exact"
        assert datetime(2000, 1, 1, tzinfo=timezone.utc) <= alert.time <= datetime(2100, 1, 2, tzinfo=timezone.utc)
    # Every typed entity validates.
    for entity in alert.entities:
        if entity.type == EntityType.IP:
            ipaddress.ip_address(entity.value)
        if entity.type == EntityType.HASH:
            assert is_hash(entity.value)
    # Raw payload preserved and output serialisable.
    assert alert.raw == raw
    json.dumps(alert.to_dict(include_raw=False))


@given(st.one_of(scalars, st.lists(payloads, max_size=4)))
def test_non_dict_input_is_tolerated(raw):
    alert = normalize_alert(raw)
    assert alert.parse_report.mapping_id == "generic"


@given(st.text(max_size=400))
def test_text_extraction_only_returns_valid_entities(text):
    for entity in extract_from_text(text):
        if entity.type == EntityType.IP:
            ipaddress.ip_address(entity.value)
        if entity.type == EntityType.HASH:
            assert is_hash(entity.value)


@given(st.one_of(scalars, st.lists(scalars, max_size=3)))
def test_transforms_return_none_instead_of_raising(value):
    parsed = to_datetime(value) if not isinstance(value, list) else None
    assert parsed is None or parsed.tzinfo is not None
    sid = severity_id(value) if not isinstance(value, list) else None
    assert sid is None or 0 <= sid <= 6


def test_known_time_formats():
    expected = datetime(2026, 11, 30, 10, 15, 2, tzinfo=timezone.utc)
    for value in ("2026-11-30T10:15:02Z", "2026-11-30T10:15:02+00:00", "2026-11-30 10:15:02",
                  "11/30/2026 10:15:02", 1796033702, "1796033702", 1796033702000, "1796033702.000"):
        assert to_datetime(value) == expected, value
    assert to_datetime(12345) is None  # a PID, not a time
    assert to_datetime("not-a-date") is None
