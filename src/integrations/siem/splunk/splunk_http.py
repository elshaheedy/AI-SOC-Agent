"""Low-level HTTP client for the Splunk REST API (management port, default 8089).

Authentication: a Splunk authentication token (``Authorization: Bearer``),
or username and password (HTTP basic). Every call goes through the shared
retry / circuit breaker wrapper in ``src.core.resilience``.
"""

from __future__ import annotations

import base64
import json
import time
import warnings
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional

import requests
from urllib3.exceptions import InsecureRequestWarning

from ....core.errors import IntegrationError
from ....core.logging import get_logger
from ....core.resilience import call_with_retry, effective_timeout, remaining_budget

logger = get_logger("sami.integrations.splunk.http")

# Swapped out in tests.
_sleep = time.sleep


@dataclass
class SplunkHttpClient:
    base_url: str
    token: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    verify_ssl: bool = True
    timeout_seconds: int = 30
    app: str = "search"
    owner: str = "nobody"
    _v2: Optional[bool] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self.base_url = (self.base_url or "").rstrip("/")
        if not self.base_url:
            raise IntegrationError("Splunk base_url is required (e.g. https://splunk.example.com:8089)")
        if not self.token and not (self.username and self.password):
            raise IntegrationError("Splunk needs a token, or a username and password")

    # -- plumbing ----------------------------------------------------------- #

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            token = self.token.strip()
            if token.lower().startswith(("bearer ", "splunk ")):
                headers["Authorization"] = token
            else:
                headers["Authorization"] = f"Bearer {token}"
        else:
            raw = f"{self.username}:{self.password}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        return headers

    def _url(self, path: str) -> str:
        return f"{self.base_url}/{path.lstrip('/')}"

    def _send(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        stream: bool = False,
        timeout: Optional[float] = None,
    ) -> requests.Response:
        url = self._url(path)
        params = {"output_mode": "json", **(params or {})}
        with warnings.catch_warnings():
            if not self.verify_ssl:
                warnings.simplefilter("ignore", InsecureRequestWarning)
            try:
                response = call_with_retry(
                    lambda: requests.request(
                        method=method,
                        url=url,
                        headers=self._headers(),
                        params=params,
                        data=data,
                        timeout=effective_timeout(timeout or self.timeout_seconds),
                        verify=self.verify_ssl,
                        stream=stream,
                    ),
                    url=url,
                    method=method,
                )
            except requests.exceptions.Timeout as exc:
                raise IntegrationError(f"Splunk request timed out: {method} {path}") from exc
            except requests.exceptions.RequestException as exc:
                raise IntegrationError(f"Splunk request failed: {method} {path}: {exc}") from exc
        if response.status_code >= 400:
            raise IntegrationError(_error_text(response, method, path))
        return response

    def request_json(self, method: str, path: str, **kwargs: Any) -> Dict[str, Any]:
        response = self._send(method, path, **kwargs)
        if response.status_code == 204 or not response.content:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise IntegrationError(f"Splunk returned non-JSON for {path}: {response.text[:200]}") from exc

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.request_json("GET", path, params=params)

    def post(self, path: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.request_json("POST", path, data=data)

    # -- search ------------------------------------------------------------- #

    def _jobs_path(self, suffix: str = "") -> str:
        version = "v2/" if self._v2 is not False else ""
        return f"services/search/{version}jobs{suffix}"

    def _with_v1_fallback(self, call):
        try:
            result = call()
            if self._v2 is None:
                self._v2 = True
            return result
        except IntegrationError as exc:
            if self._v2 is None and "HTTP 404" in str(exc):
                logger.info("Splunk search v2 endpoints not found; using v1 (Splunk older than 9.0)")
                self._v2 = False
                return call()
            raise

    def export(self, search: str, *, earliest: Optional[str], latest: Optional[str], limit: int,
               timeout: Optional[float] = None) -> List[Dict[str, Any]]:
        """Run a search with the streaming export endpoint and return up to ``limit`` result rows."""
        params = {"search": search, "count": 0}
        if earliest:
            params["earliest_time"] = earliest
        if latest:
            params["latest_time"] = latest

        def call() -> List[Dict[str, Any]]:
            response = self._send("POST", self._jobs_path("/export"), data=params, stream=True, timeout=timeout)
            try:
                return list(_iter_export_rows(response, limit))
            finally:
                response.close()

        return self._with_v1_fallback(call)

    def run_job(self, search: str, *, earliest: Optional[str], latest: Optional[str], limit: int,
                max_wait_s: float = 120.0, poll_s: float = 1.0) -> List[Dict[str, Any]]:
        """Create a search job, poll until done (or the budget ends), then fetch results."""
        data = {"search": search, "exec_mode": "normal"}
        if earliest:
            data["earliest_time"] = earliest
        if latest:
            data["latest_time"] = latest
        created = self._with_v1_fallback(lambda: self.post(self._jobs_path(), data=data))
        sid = created.get("sid")
        if not sid:
            raise IntegrationError(f"Splunk did not return a search id: {str(created)[:200]}")

        deadline = time.monotonic() + max_wait_s
        delay = poll_s
        try:
            while True:
                status = self.get(self._jobs_path(f"/{sid}"))
                content = ((status.get("entry") or [{}])[0]).get("content", {})
                if content.get("isFailed"):
                    messages = content.get("messages") or []
                    raise IntegrationError(f"Splunk search failed: {messages}")
                if content.get("isDone"):
                    break
                left = remaining_budget()
                if time.monotonic() + delay > deadline or (left is not None and left <= delay):
                    raise IntegrationError(f"Splunk search {sid} did not finish within {max_wait_s:.0f}s; cancelled")
                _sleep(delay)
                delay = min(delay * 1.5, 5.0)
            results = self.get(self._jobs_path(f"/{sid}/results"), params={"count": limit})
            return [row for row in results.get("results", []) if isinstance(row, dict)][:limit]
        except IntegrationError:
            self._cancel(sid)
            raise

    def _cancel(self, sid: str) -> None:
        try:
            self.post(self._jobs_path(f"/{sid}/control"), data={"action": "cancel"})
        except IntegrationError as exc:
            logger.debug("Could not cancel Splunk job %s: %s", sid, exc)


def _iter_export_rows(response: requests.Response, limit: int) -> Iterator[Dict[str, Any]]:
    """Parse the export stream: one JSON object per line, rows under ``result``."""
    count = 0
    for line in response.iter_lines(decode_unicode=True):
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        if item.get("preview") is True:
            continue
        messages = [m for m in item.get("messages", []) if isinstance(m, dict)]
        errors = [m.get("text") for m in messages if str(m.get("type", "")).upper() in {"ERROR", "FATAL"}]
        if errors:
            raise IntegrationError("Splunk search error: " + "; ".join(str(e) for e in errors))
        row = item.get("result")
        if isinstance(row, dict):
            yield row
            count += 1
            if count >= limit:
                return


def _error_text(response: requests.Response, method: str, path: str) -> str:
    status = response.status_code
    detail = ""
    try:
        body = response.json()
        messages = body.get("messages") or []
        detail = "; ".join(str(m.get("text")) for m in messages if isinstance(m, dict) and m.get("text"))
    except (ValueError, AttributeError):
        detail = (getattr(response, "text", "") or "")[:200]
    if status == 401:
        return f"Splunk rejected the credentials (HTTP 401) for {method} {path}. {detail}".strip()
    if status == 403:
        return f"Splunk user lacks permission (HTTP 403) for {method} {path}. {detail}".strip()
    return f"Splunk API error: HTTP {status} for {method} {path}. {detail}".strip()
