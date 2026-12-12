import pytest
import requests

from src.core import dead_letters, metrics, resilience
from src.core.dead_letters import DeadLetterStore, register_retry_handler
from src.core.heartbeat import HeartbeatMonitor
from src.core.metrics import Counter, Gauge, Histogram, Registry


class _Resp:
    def __init__(self, status):
        self.status_code = status
        self.headers = {}


def test_prometheus_text_format():
    registry = Registry()
    c = registry.counter("demo_total", "Demo counter.")
    g = registry.gauge("demo_gauge", "Demo gauge.")
    h = registry.histogram("demo_seconds", "Demo histogram.", buckets=(0.1, 1.0))
    c.inc(host='a"b')
    c.inc(2, host='a"b')
    g.set(1.5)
    h.observe(0.05, host="x")
    h.observe(3, host="x")
    text = registry.render()
    assert "# TYPE demo_total counter" in text
    assert 'demo_total{host="a\\"b"} 3' in text
    assert "demo_gauge 1.5" in text
    assert 'demo_seconds_bucket{host="x",le="0.1"} 1' in text
    assert 'demo_seconds_bucket{host="x",le="+Inf"} 2' in text
    assert 'demo_seconds_count{host="x"} 2' in text
    assert text.endswith("\n")


def test_broken_collector_does_not_break_scrape():
    registry = Registry()
    registry.counter("x_total", "x").inc()

    def boom():
        raise RuntimeError("nope")

    registry.add_collector(boom)
    assert "x_total 1" in registry.render()


def test_call_with_retry_records_attempts_and_retries():
    url = "https://splunk.example:8089/services/search/v2/jobs/export"
    responses = iter([_Resp(503), _Resp(200)])
    resilience.call_with_retry(lambda: next(responses), url=url, method="GET")
    assert metrics.connector_requests.value(host="splunk.example:8089", outcome="5xx") == 1
    assert metrics.connector_requests.value(host="splunk.example:8089", outcome="2xx") == 1
    assert metrics.connector_retries.value(host="splunk.example:8089") == 1
    assert metrics.connector_latency.count(host="splunk.example:8089") == 2


def test_breaker_state_is_exported():
    url = "https://down.example:9200/_search"

    def refuse():
        raise requests.exceptions.ConnectionError("Connection refused")

    for _ in range(3):
        with pytest.raises((requests.exceptions.ConnectionError, resilience.CircuitOpenError)):
            resilience.call_with_retry(refuse, url=url, method="GET")
    text = metrics.REGISTRY.render()
    assert 'samigpt_circuit_breaker_open{host="https://down.example:9200"} 1' in text
    assert 'samigpt_connector_requests_total{host="down.example:9200",outcome="connect_error"}' in text


# -- dead letters ------------------------------------------------------------- #


def test_record_dedupes_open_letters_by_ref(tmp_path):
    store = DeadLetterStore(tmp_path / "dl.json")
    first = store.record("job", "test", "boom", ref="r1", payload={"a": 1})
    again = store.record("job", "test", "boom again", ref="r1")
    assert first["id"] == again["id"] and again["failures"] == 2 and again["error"] == "boom again"
    store.record("job", "test", "other", ref="r2")
    assert store.counts()["open"] == 2
    assert (tmp_path / "dl.json").stat().st_mode & 0o777 == 0o600


def test_retry_success_and_failure(tmp_path):
    store = DeadLetterStore(tmp_path / "dl.json")
    outcomes = iter([{"success": False, "error": "still down"}, {"success": True}])
    register_retry_handler("flaky", lambda letter: next(outcomes))
    letter = store.record("flaky", "test", "down", ref="x")
    failed = store.retry(letter["id"])
    assert failed["success"] is False and failed["letter"]["status"] == "open"
    assert failed["letter"]["error"] == "still down"
    ok = store.retry(letter["id"])
    assert ok["success"] is True and ok["letter"]["status"] == "retried"
    assert [h["ok"] for h in ok["letter"]["history"]] == [False, True]
    with pytest.raises(ValueError):
        store.retry(letter["id"])


def test_retry_handler_exception_and_unknown_kind(tmp_path):
    store = DeadLetterStore(tmp_path / "dl.json")

    def raises(letter):
        raise RuntimeError("handler blew up")

    register_retry_handler("raises", raises)
    letter = store.record("raises", "t", "e")
    assert store.retry(letter["id"])["success"] is False
    orphan = store.record("no-handler", "t", "e")
    with pytest.raises(ValueError, match="No retry handler"):
        store.retry(orphan["id"])
    with pytest.raises(KeyError):
        store.retry("missing")


def test_discard_and_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(dead_letters, "MAX_LETTERS", 5)
    store = DeadLetterStore(tmp_path / "dl.json")
    ids = [store.record("k", "t", "e", ref=str(i))["id"] for i in range(5)]
    store.discard(ids[0])
    store.record("k", "t", "e", ref="new")
    remaining = {d["id"] for d in store.list()}
    assert ids[0] not in remaining and len(remaining) == 5  # resolved letters are dropped first


def test_corrupt_file_is_tolerated(tmp_path):
    path = tmp_path / "dl.json"
    path.write_text("{not json")
    store = DeadLetterStore(path)
    assert store.list() == []
    store.record("k", "t", "e")
    assert len(store.list()) == 1


def test_dead_letter_gauge():
    dead_letters.get_store().record("k", "t", "e")
    assert 'samigpt_dead_letters{status="open"} 1' in metrics.REGISTRY.render()


# -- heartbeats ---------------------------------------------------------------- #


def test_heartbeat_tracks_failures_and_last_ok():
    state = {"ok": True}
    now = [1000.0]

    def probe():
        if state["ok"]:
            return {"ok": True, "steps": [{"name": "auth", "ok": True}]}
        return {"ok": False, "steps": [{"name": "auth", "ok": False, "detail": "401"}]}

    def broken():
        raise RuntimeError("cannot build client")

    monitor = HeartbeatMonitor(60, targets=lambda: [("splunk", "siem", probe), ("bad", "siem", broken)],
                               clock=lambda: now[0])
    first = monitor.run_once()
    assert first["splunk"]["ok"] is True and first["splunk"]["last_ok_at"] == 1000.0
    assert first["bad"]["ok"] is False and "cannot build" in first["bad"]["detail"]
    state["ok"] = False
    now[0] = 1060.0
    second = monitor.run_once()
    assert second["splunk"]["consecutive_failures"] == 1
    assert second["splunk"]["last_ok_at"] == 1000.0
    assert "auth: 401" in second["splunk"]["detail"]
    now[0] = 1090.0
    monitor.collect_metrics()
    assert metrics.heartbeat_ok.value(connector="splunk") == 0
    assert metrics.heartbeat_age.value(connector="splunk") == 30


def test_heartbeat_disabled_when_interval_zero():
    assert HeartbeatMonitor(0, targets=lambda: []).start() is False


def test_heartbeat_thread_starts_and_stops():
    monitor = HeartbeatMonitor(3600, targets=lambda: [])
    assert monitor.start() is True
    assert monitor.start() is False  # already running
    monitor.stop()
