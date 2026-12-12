"""Minimal Microsoft Graph client: app-only OAuth (client credentials) and JSON calls.

Token: ``POST {login_url}/{tenant}/oauth2/v2.0/token`` with
``grant_type=client_credentials`` and ``scope=https://graph.microsoft.com/.default``.
The token is cached until a minute before it expires and refreshed once on a
401. Every call goes through the shared retry / circuit breaker wrapper;
Graph's 429 ``Retry-After`` is honoured there.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import urlsplit

import requests

from ....core.errors import IntegrationError
from ....core.logging import get_logger
from ....core.resilience import call_with_retry, effective_timeout

logger = get_logger("sami.integrations.microsoft.graph")

DEFAULT_GRAPH_URL = "https://graph.microsoft.com"
DEFAULT_LOGIN_URL = "https://login.microsoftonline.com"
MAX_PAGES = 20


@dataclass
class GraphHttpClient:
    tenant_id: str
    client_id: str
    client_secret: str
    graph_url: str = DEFAULT_GRAPH_URL
    login_url: str = DEFAULT_LOGIN_URL
    verify_ssl: bool = True
    timeout_seconds: int = 30
    _token: Optional[str] = field(default=None, repr=False)
    _token_expires: float = field(default=0.0, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self) -> None:
        missing = [n for n in ("tenant_id", "client_id", "client_secret") if not getattr(self, n)]
        if missing:
            raise IntegrationError(f"Microsoft Graph needs {', '.join(missing)}")
        self.graph_url = self.graph_url.rstrip("/")
        self.login_url = self.login_url.rstrip("/")
        for url in (self.graph_url, self.login_url):
            if urlsplit(url).scheme != "https":
                raise IntegrationError(f"Microsoft endpoints must use https: {url}")

    # -- auth --------------------------------------------------------------- #

    def token(self, *, force: bool = False) -> str:
        with self._lock:
            if not force and self._token and time.time() < self._token_expires:
                return self._token
            url = f"{self.login_url}/{self.tenant_id}/oauth2/v2.0/token"
            data = {
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": f"{self.graph_url}/.default",
            }
            try:
                response = call_with_retry(
                    lambda: requests.request("POST", url, data=data, timeout=effective_timeout(self.timeout_seconds),
                                             verify=self.verify_ssl),
                    url=url, method="POST", idempotent=True, label="graph-token",
                )
            except requests.exceptions.RequestException as exc:
                raise IntegrationError(f"Could not reach Microsoft sign-in: {exc}") from exc
            body = _json(response)
            if response.status_code >= 400 or not body.get("access_token"):
                detail = body.get("error_description") or body.get("error") or f"HTTP {response.status_code}"
                raise IntegrationError(f"Microsoft sign-in failed: {str(detail).splitlines()[0][:300]}")
            self._token = body["access_token"]
            self._token_expires = time.time() + max(60, int(body.get("expires_in") or 3600) - 60)
            return self._token

    # -- calls -------------------------------------------------------------- #

    def request(self, method: str, path: str, *, params: Optional[Dict[str, Any]] = None,
                json_body: Optional[Dict[str, Any]] = None, idempotent: Optional[bool] = None) -> Dict[str, Any]:
        url = path if path.startswith("https://") else f"{self.graph_url}/{path.lstrip('/')}"
        if not url.startswith(self.graph_url + "/"):
            raise IntegrationError("Refusing to follow a Graph link to another host")
        for attempt in (1, 2):
            headers = {"Authorization": f"Bearer {self.token(force=attempt == 2)}", "Accept": "application/json"}
            try:
                response = call_with_retry(
                    lambda: requests.request(method, url, headers=headers, params=params, json=json_body,
                                             timeout=effective_timeout(self.timeout_seconds), verify=self.verify_ssl),
                    url=url, method=method, idempotent=idempotent, label="graph",
                )
            except requests.exceptions.Timeout as exc:
                raise IntegrationError(f"Microsoft Graph timed out: {method} {_short(path)}") from exc
            except requests.exceptions.RequestException as exc:
                raise IntegrationError(f"Microsoft Graph request failed: {method} {_short(path)}: {exc}") from exc
            if response.status_code == 401 and attempt == 1:
                continue
            if response.status_code >= 400:
                raise IntegrationError(_error_text(response, method, path))
            return _json(response) if response.content else {}
        raise IntegrationError("Microsoft Graph rejected the token")  # pragma: no cover

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.request("GET", path, params=params)

    def iter_pages(self, path: str, params: Optional[Dict[str, Any]] = None, limit: int = 100) -> Iterator[Dict[str, Any]]:
        """Follow ``@odata.nextLink`` until ``limit`` items (or ``MAX_PAGES`` pages)."""
        seen = 0
        page = self.get(path, params)
        for _ in range(MAX_PAGES):
            for item in page.get("value") or []:
                if isinstance(item, dict):
                    yield item
                    seen += 1
                    if seen >= limit:
                        return
            next_link = page.get("@odata.nextLink")
            if not next_link:
                return
            page = self.get(next_link)


def _json(response: Any) -> Dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {"value": body}


def _short(path: str) -> str:
    return urlsplit(path).path or path


def _error_text(response: Any, method: str, path: str) -> str:
    body = _json(response)
    error = body.get("error") if isinstance(body.get("error"), dict) else {}
    message = error.get("message") or (str(getattr(response, "text", ""))[:300])
    code = error.get("code") or ""
    hint = ""
    if response.status_code == 403:
        hint = " (check the app registration's API permissions and admin consent)"
    return f"Microsoft Graph HTTP {response.status_code} on {method} {_short(path)}: {code} {message}".strip() + hint


__all__: List[str] = ["GraphHttpClient", "DEFAULT_GRAPH_URL", "DEFAULT_LOGIN_URL"]
