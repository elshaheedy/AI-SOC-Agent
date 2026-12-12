"""Retry, backoff, circuit breaking and time budgets for outbound calls.

Every integration HTTP client wraps its single ``requests`` call in
:func:`call_with_retry`. The wrapper:

- retries transient failures with exponential backoff and jitter, honouring
  ``Retry-After`` on 429 and 503;
- retries writes only when the request provably never reached the server
  (connect timeout) or the server refused it before processing (429, 503),
  so a slow ``close_alert`` is never applied twice;
- keeps one circuit breaker per upstream (scheme + host + port), so a dead
  SIEM fails fast for every caller instead of burning a full timeout each;
- respects an optional :func:`deadline` set by the caller (for example one
  investigation step), never starting a retry it cannot finish in time.

The wrapped callable stays the client's own ``requests`` call, which keeps
existing unit-test mocks (``patch("...requests.post")``) working.
"""

from __future__ import annotations

import contextlib
import contextvars
import email.utils
import random
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, FrozenSet, Iterator, Optional, TypeVar
from urllib.parse import urlsplit

import requests

from .errors import IntegrationError
from .logging import get_logger

logger = get_logger("sami.core.resilience")

T = TypeVar("T")

_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Statuses where the server declined the request before doing any work, so a
# retry is safe even for writes.
_REFUSED_STATUSES = frozenset({429, 503})


class CircuitOpenError(IntegrationError):
    """Raised without calling the upstream while its circuit breaker is open."""

    def __init__(self, key: str, retry_in_s: float) -> None:
        self.key = key
        self.retry_in_s = retry_in_s
        super().__init__(
            f"{key} is unavailable after repeated failures; "
            f"not calling it again for {retry_in_s:.0f}s"
        )


class DeadlineExceeded(IntegrationError):
    """Raised when the caller's time budget runs out before or between attempts."""


# --------------------------------------------------------------------------- #
# Retry policy
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class RetryPolicy:
    """How many times and how long to wait between attempts."""

    attempts: int = 4
    base_delay_s: float = 0.5
    max_delay_s: float = 8.0
    jitter: float = 0.2
    retry_on_status: FrozenSet[int] = frozenset({408, 425, 429, 500, 502, 503, 504})
    honor_retry_after: bool = True
    max_retry_after_s: float = 30.0

    def backoff(self, attempt: int, rng: Callable[[], float] = random.random) -> float:
        """Delay before attempt ``attempt + 1`` (``attempt`` counts from 1)."""
        delay = min(self.max_delay_s, self.base_delay_s * (2 ** (attempt - 1)))
        spread = delay * self.jitter
        return max(0.0, delay + (rng() * 2 - 1) * spread)


DEFAULT_POLICY = RetryPolicy()

# Looked up at call time so tests can swap in a no-op sleep.
_sleep: Callable[[float], None] = time.sleep
NO_RETRY = RetryPolicy(attempts=1)


# --------------------------------------------------------------------------- #
# Deadlines
# --------------------------------------------------------------------------- #

_deadline: contextvars.ContextVar[Optional[float]] = contextvars.ContextVar("sami_deadline", default=None)


@contextlib.contextmanager
def deadline(seconds: float) -> Iterator[None]:
    """Bound every outbound call made inside the block to ``seconds`` in total.

    Nested deadlines keep the earlier (tighter) end time.
    """
    end = time.monotonic() + max(0.0, seconds)
    current = _deadline.get()
    token = _deadline.set(end if current is None else min(current, end))
    try:
        yield
    finally:
        _deadline.reset(token)


_interactive: contextvars.ContextVar[bool] = contextvars.ContextVar("sami_interactive", default=False)


@contextlib.contextmanager
def interactive() -> Iterator[None]:
    """Fail fast for a person waiting on the result (Test Connection).

    Inside the block, calls make at most two attempts and bypass the
    circuit breakers, so a draft's test neither waits on long backoff nor
    trips or reads the breaker of a production connector.
    """
    token = _interactive.set(True)
    try:
        yield
    finally:
        _interactive.reset(token)


def remaining_budget() -> Optional[float]:
    """Seconds left in the current deadline, or ``None`` when there is none."""
    end = _deadline.get()
    if end is None:
        return None
    return max(0.0, end - time.monotonic())


def effective_timeout(default_s: float) -> float:
    """The per-request timeout to use: the client's default, clipped to the deadline."""
    left = remaining_budget()
    if left is None:
        return default_s
    if left <= 0:
        raise DeadlineExceeded("Time budget for this step is used up")
    return max(0.1, min(default_s, left))


# --------------------------------------------------------------------------- #
# Circuit breaker
# --------------------------------------------------------------------------- #


@dataclass
class CircuitBreaker:
    """Closed -> open after ``failure_threshold`` failures within ``window_s``.

    While open, calls fail immediately. After ``reset_timeout_s`` one probe is
    allowed (half-open); success closes the breaker, failure re-opens it.
    """

    key: str
    failure_threshold: int = 5
    window_s: float = 60.0
    reset_timeout_s: float = 30.0
    clock: Callable[[], float] = time.monotonic
    _failures: list = field(default_factory=list, repr=False)
    _opened_at: Optional[float] = field(default=None, repr=False)
    _probe_in_flight: bool = field(default=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def state(self) -> str:
        with self._lock:
            return self._state_locked()

    def _state_locked(self) -> str:
        if self._opened_at is None:
            return "closed"
        if self.clock() - self._opened_at >= self.reset_timeout_s:
            return "half_open"
        return "open"

    def before_call(self) -> None:
        with self._lock:
            state = self._state_locked()
            if state == "closed":
                return
            if state == "half_open" and not self._probe_in_flight:
                self._probe_in_flight = True
                return
            retry_in = self.reset_timeout_s
            if self._opened_at is not None:
                retry_in = max(0.0, self.reset_timeout_s - (self.clock() - self._opened_at))
            raise CircuitOpenError(self.key, retry_in)

    def record_success(self) -> None:
        with self._lock:
            self._failures.clear()
            self._opened_at = None
            self._probe_in_flight = False

    def record_failure(self) -> None:
        with self._lock:
            now = self.clock()
            if self._probe_in_flight or self._state_locked() == "half_open":
                self._opened_at = now
                self._probe_in_flight = False
                logger.warning("Circuit for %s re-opened after a failed probe", self.key)
                return
            self._failures = [t for t in self._failures if now - t < self.window_s]
            self._failures.append(now)
            if self._opened_at is None and len(self._failures) >= self.failure_threshold:
                self._opened_at = now
                logger.warning(
                    "Circuit for %s opened after %d failures in %.0fs",
                    self.key,
                    len(self._failures),
                    self.window_s,
                )

    def release_probe(self) -> None:
        """Free the half-open probe slot after a call that failed for a local reason."""
        with self._lock:
            self._probe_in_flight = False

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "key": self.key,
                "state": self._state_locked(),
                "recent_failures": len(self._failures),
            }


_breakers: Dict[str, CircuitBreaker] = {}
_breakers_lock = threading.Lock()


def breaker_key(url: str) -> str:
    parts = urlsplit(url)
    port = parts.port or {"https": 443, "http": 80}.get(parts.scheme, 0)
    return f"{parts.scheme}://{parts.hostname}:{port}"


def get_breaker(url_or_key: str) -> CircuitBreaker:
    """Shared breaker for an upstream, keyed by scheme, host and port."""
    key = breaker_key(url_or_key) if "://" in url_or_key else url_or_key
    with _breakers_lock:
        breaker = _breakers.get(key)
        if breaker is None:
            breaker = CircuitBreaker(key=key)
            _breakers[key] = breaker
        return breaker


def breaker_snapshots() -> list:
    with _breakers_lock:
        breakers = list(_breakers.values())
    return [b.snapshot() for b in breakers]


def reset_breakers() -> None:
    """Forget every breaker (tests, and after a connector's settings change)."""
    with _breakers_lock:
        _breakers.clear()


# --------------------------------------------------------------------------- #
# The wrapper
# --------------------------------------------------------------------------- #


def is_idempotent(method: str, url: str = "") -> bool:
    """GET-like methods, plus POSTs that only read (search and query endpoints)."""
    method = (method or "").upper()
    if method in _IDEMPOTENT_METHODS:
        return True
    if method == "POST":
        path = urlsplit(url).path.lower()
        read_markers = ("/_search", "/_msearch", "/_count", "/_eql/search", "/_query", "/graphql", "/jobs/export")
        return any(marker in path for marker in read_markers)
    return False


def _retry_after_seconds(response: requests.Response, cap: float) -> Optional[float]:
    value = (response.headers or {}).get("Retry-After") if hasattr(response, "headers") else None
    if not value:
        return None
    value = str(value).strip()
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
        if when is None:
            return None
        seconds = when.timestamp() - time.time()
    return max(0.0, min(cap, seconds))


def _status(response: Any) -> Optional[int]:
    status = getattr(response, "status_code", None)
    return status if isinstance(status, int) else None


def call_with_retry(
    send: Callable[[], T],
    *,
    url: str,
    method: str = "GET",
    idempotent: Optional[bool] = None,
    policy: RetryPolicy = DEFAULT_POLICY,
    breaker: Optional[CircuitBreaker] = None,
    use_breaker: bool = True,
    sleep: Optional[Callable[[float], None]] = None,
    label: str = "",
) -> T:
    """Run ``send()`` with retries, backoff, a circuit breaker and the current deadline.

    ``send`` performs one HTTP attempt and returns the ``requests.Response``
    (or anything with ``status_code``). The final response is returned as-is,
    even an error status: turning it into an exception stays the client's job.
    Exceptions from the last attempt are re-raised unchanged.
    """
    sleep = sleep or _sleep
    if idempotent is None:
        idempotent = is_idempotent(method, url)
    if _interactive.get():
        policy = replace(policy, attempts=min(policy.attempts, 2))
        use_breaker, breaker = False, None
    if use_breaker and breaker is None:
        breaker = get_breaker(url)
    name = label or f"{method.upper()} {urlsplit(url).netloc}"
    attempts = max(1, policy.attempts)
    host = urlsplit(url).netloc or "unknown"

    for attempt in range(1, attempts + 1):
        left = remaining_budget()
        if left is not None and left <= 0:
            raise DeadlineExceeded(f"Time budget used up before {name} (attempt {attempt})")
        if breaker is not None:
            breaker.before_call()

        if attempt > 1:
            _metrics().connector_retries.inc(host=host)
        started = time.monotonic()
        try:
            response = send()
        except (requests.exceptions.ConnectTimeout, requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
            _observe(host, "timeout" if isinstance(exc, requests.exceptions.Timeout) else "connect_error", started)
            if breaker is not None:
                breaker.record_failure()
            # A connect timeout means nothing reached the server; anything else
            # (read timeout, reset mid-response) may have been applied.
            never_sent = isinstance(exc, requests.exceptions.ConnectTimeout) or _is_connect_refused(exc)
            retryable = idempotent or never_sent
            if not retryable or attempt == attempts:
                raise
            delay = policy.backoff(attempt)
            _wait_or_give_up(delay, name, attempt, exc, sleep)
            continue
        except Exception:
            # Not an upstream failure (bad arguments, a mock, a bug): do not
            # count it against the breaker, but do not hold the probe slot.
            if breaker is not None:
                breaker.release_probe()
            raise

        status = _status(response)
        _observe(host, "unknown" if status is None else f"{status // 100}xx", started)
        if status is not None and status >= 500 and breaker is not None:
            breaker.record_failure()
        elif breaker is not None:
            breaker.record_success()

        retryable_status = status in policy.retry_on_status if status is not None else False
        if retryable_status and not idempotent:
            retryable_status = status in _REFUSED_STATUSES
        if not retryable_status or attempt == attempts:
            return response

        delay = policy.backoff(attempt)
        if policy.honor_retry_after and status in _REFUSED_STATUSES:
            hinted = _retry_after_seconds(response, policy.max_retry_after_s)
            if hinted is not None:
                delay = hinted
        _wait_or_give_up(delay, name, attempt, f"HTTP {status}", sleep)

    raise AssertionError("unreachable")  # pragma: no cover


def _metrics():
    from . import metrics

    return metrics


def _observe(host: str, outcome: str, started: float) -> None:
    try:
        m = _metrics()
        m.connector_requests.inc(host=host, outcome=outcome)
        m.connector_latency.observe(time.monotonic() - started, host=host)
    except Exception:  # metrics must never break a call
        pass


def _is_connect_refused(exc: BaseException) -> bool:
    """True for ConnectionErrors raised while connecting (refused, DNS), not mid-response."""
    if not isinstance(exc, requests.exceptions.ConnectionError):
        return False
    text = repr(exc)
    markers = ("NewConnectionError", "Failed to establish a new connection", "NameResolutionError", "Connection refused")
    return any(marker in text for marker in markers)


def _wait_or_give_up(delay: float, name: str, attempt: int, reason: Any, sleep: Callable[[float], None]) -> None:
    left = remaining_budget()
    if left is not None and delay >= left:
        raise DeadlineExceeded(
            f"{name} failed ({reason}) and the {left:.1f}s left in the time budget is too short to retry"
        )
    logger.warning("%s failed (%s); retry %d in %.2fs", name, reason, attempt, delay)
    sleep(delay)
