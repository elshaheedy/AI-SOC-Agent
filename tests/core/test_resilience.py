"""Retry, backoff, circuit breaker and deadline behaviour of src.core.resilience."""

from __future__ import annotations

import time
from unittest.mock import Mock, patch

import pytest
import requests

from src.core import resilience
from src.core.errors import IntegrationError
from src.core.resilience import (
    CircuitBreaker,
    CircuitOpenError,
    DeadlineExceeded,
    RetryPolicy,
    call_with_retry,
    deadline,
    effective_timeout,
    is_idempotent,
)

URL = "https://siem.example.test:9200/alerts-*/_search"
WRITE_URL = "https://siem.example.test:9200/api/detection_engine/signals/status"


def _resp(status: int, headers=None):
    r = Mock()
    r.status_code = status
    r.headers = headers or {}
    return r


class Sequence:
    """send() stand-in returning or raising the given outcomes in order."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    def __call__(self):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def test_is_idempotent_classifies_reads_and_writes():
    assert is_idempotent("GET", WRITE_URL)
    assert is_idempotent("POST", URL)
    assert is_idempotent("POST", "https://h/services/search/jobs/export")
    assert is_idempotent("POST", "https://cti/api/graphql")
    assert not is_idempotent("POST", WRITE_URL)
    assert not is_idempotent("DELETE", URL)


def test_retries_5xx_then_returns_success():
    send = Sequence(_resp(502), _resp(503), _resp(200))
    sleeps = []
    result = call_with_retry(send, url=URL, method="POST", sleep=sleeps.append)
    assert result.status_code == 200
    assert send.calls == 3
    assert len(sleeps) == 2


def test_gives_up_after_max_attempts_and_returns_last_response():
    send = Sequence(*[_resp(500)] * 4)
    result = call_with_retry(send, url=URL, method="GET", policy=RetryPolicy(attempts=4), use_breaker=False)
    assert result.status_code == 500
    assert send.calls == 4


def test_4xx_is_not_retried():
    send = Sequence(_resp(401))
    assert call_with_retry(send, url=URL, method="GET").status_code == 401
    assert send.calls == 1


def test_write_is_not_retried_on_500_or_read_timeout():
    send = Sequence(_resp(500))
    assert call_with_retry(send, url=WRITE_URL, method="POST").status_code == 500
    assert send.calls == 1

    send = Sequence(requests.exceptions.ReadTimeout("slow"))
    with pytest.raises(requests.exceptions.ReadTimeout):
        call_with_retry(send, url=WRITE_URL, method="POST")
    assert send.calls == 1


def test_write_is_retried_when_it_never_reached_the_server():
    send = Sequence(requests.exceptions.ConnectTimeout("connect"), _resp(200))
    assert call_with_retry(send, url=WRITE_URL, method="POST").status_code == 200
    assert send.calls == 2

    send = Sequence(_resp(429, {"Retry-After": "0"}), _resp(200))
    assert call_with_retry(send, url=WRITE_URL, method="POST").status_code == 200
    assert send.calls == 2


def test_honours_retry_after_seconds():
    sleeps = []
    send = Sequence(_resp(429, {"Retry-After": "3"}), _resp(200))
    call_with_retry(send, url=URL, method="GET", sleep=sleeps.append)
    assert sleeps == [3.0]


def test_retry_after_is_capped():
    sleeps = []
    send = Sequence(_resp(503, {"Retry-After": "3600"}), _resp(200))
    call_with_retry(send, url=URL, method="GET", policy=RetryPolicy(max_retry_after_s=10), sleep=sleeps.append)
    assert sleeps == [10.0]


def test_backoff_grows_exponentially_and_is_capped():
    policy = RetryPolicy(base_delay_s=0.5, max_delay_s=4, jitter=0)
    assert [policy.backoff(n) for n in range(1, 6)] == [0.5, 1.0, 2.0, 4.0, 4.0]


def test_backoff_jitter_stays_within_band():
    policy = RetryPolicy(base_delay_s=1, jitter=0.2)
    assert policy.backoff(1, rng=lambda: 0.0) == pytest.approx(0.8)
    assert policy.backoff(1, rng=lambda: 1.0) == pytest.approx(1.2)


def test_breaker_opens_and_fails_fast_then_half_opens():
    now = [0.0]
    breaker = CircuitBreaker(key="siem", failure_threshold=3, window_s=60, reset_timeout_s=30, clock=lambda: now[0])
    for _ in range(3):
        breaker.record_failure()
    assert breaker.state == "open"

    send = Mock()
    with pytest.raises(CircuitOpenError) as excinfo:
        call_with_retry(send, url=URL, method="GET", breaker=breaker)
    assert isinstance(excinfo.value, IntegrationError)
    send.assert_not_called()

    now[0] = 31.0
    assert breaker.state == "half_open"
    ok = Sequence(_resp(200))
    call_with_retry(ok, url=URL, method="GET", breaker=breaker)
    assert breaker.state == "closed"


def test_failed_probe_reopens_breaker():
    now = [0.0]
    breaker = CircuitBreaker(key="siem", failure_threshold=1, reset_timeout_s=30, clock=lambda: now[0])
    breaker.record_failure()
    now[0] = 31.0
    with pytest.raises(requests.exceptions.ConnectionError):
        call_with_retry(
            Sequence(requests.exceptions.ConnectionError("reset by peer")),
            url=WRITE_URL,
            method="POST",
            breaker=breaker,
        )
    assert breaker.state == "open"


def test_only_one_probe_while_half_open():
    now = [0.0]
    breaker = CircuitBreaker(key="siem", failure_threshold=1, reset_timeout_s=30, clock=lambda: now[0])
    breaker.record_failure()
    now[0] = 31.0
    breaker.before_call()  # takes the probe slot
    with pytest.raises(CircuitOpenError):
        breaker.before_call()


def test_local_exception_does_not_trip_or_hold_the_breaker():
    now = [0.0]
    breaker = CircuitBreaker(key="siem", failure_threshold=1, reset_timeout_s=30, clock=lambda: now[0])
    breaker.record_failure()
    now[0] = 31.0
    with pytest.raises(ValueError):
        call_with_retry(Sequence(ValueError("bug")), url=URL, method="GET", breaker=breaker)
    # The probe slot was released, so the next call may probe.
    breaker.before_call()


def test_4xx_counts_as_upstream_alive():
    breaker = CircuitBreaker(key="siem", failure_threshold=2)
    breaker.record_failure()
    call_with_retry(Sequence(_resp(404)), url=URL, method="GET", breaker=breaker)
    breaker.record_failure()
    assert breaker.state == "closed"


def test_shared_breaker_per_host():
    a = resilience.get_breaker("https://elastic.example.test:9200/a/_search")
    b = resilience.get_breaker("https://elastic.example.test:9200/b/_doc/1")
    c = resilience.get_breaker("https://other.example.test/_search")
    assert a is b
    assert a is not c
    assert a.key == "https://elastic.example.test:9200"


def test_deadline_stops_retries_that_cannot_finish():
    send = Sequence(_resp(503), _resp(200))
    with deadline(0.05):
        with pytest.raises(DeadlineExceeded):
            call_with_retry(send, url=URL, method="GET", policy=RetryPolicy(base_delay_s=1, jitter=0))
    assert send.calls == 1


def test_deadline_exhausted_before_first_attempt():
    send = Mock()
    with deadline(0):
        with pytest.raises(DeadlineExceeded):
            call_with_retry(send, url=URL, method="GET")
    send.assert_not_called()


def test_effective_timeout_is_clipped_to_deadline():
    assert effective_timeout(30) == 30
    with deadline(5):
        assert effective_timeout(30) <= 5
        with deadline(60):  # nested deadline cannot extend the outer one
            assert effective_timeout(30) <= 5


@patch("src.integrations.siem.elastic.elastic_http.requests.request")
def test_elastic_client_retries_search_through_the_wrapper(mock_request):
    from src.integrations.siem.elastic.elastic_http import ElasticHttpClient

    ok = Mock(status_code=200, headers={})
    ok.json.return_value = {"hits": {"hits": []}}
    mock_request.side_effect = [Mock(status_code=503, headers={}, text="busy"), ok]

    client = ElasticHttpClient(base_url="https://elastic.example.test:9200", api_key="k")
    assert client.post("alerts-*/_search", json_data={"query": {"match_all": {}}}) == {"hits": {"hits": []}}
    assert mock_request.call_count == 2


@patch("src.integrations.siem.elastic.elastic_http.requests.request")
def test_elastic_client_does_not_replay_a_failed_write(mock_request):
    from src.integrations.siem.elastic.elastic_http import ElasticHttpClient

    failed = Mock(status_code=500, headers={}, text="boom")
    failed.json.return_value = {"error": {"type": "x", "reason": "boom"}}
    mock_request.return_value = failed

    client = ElasticHttpClient(base_url="https://elastic.example.test:9200", api_key="k")
    with pytest.raises(IntegrationError):
        client.post("api/detection_engine/signals/status", json_data={"status": "closed"})
    assert mock_request.call_count == 1


def test_interactive_caps_attempts_and_skips_breaker():
    import requests as _requests

    from src.core import resilience

    calls = []

    def send():
        calls.append(1)
        raise _requests.exceptions.ConnectionError("Connection refused")

    url = "https://interactive.example:8089/services/server/info"
    with resilience.interactive():
        for _ in range(10):
            with pytest.raises(_requests.exceptions.ConnectionError):
                resilience.call_with_retry(send, url=url)
    assert len(calls) == 20
    assert resilience.get_breaker(url).state == "closed"
