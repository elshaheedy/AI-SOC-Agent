"""ServiceNow Table API client for SamiGPT cases.

Opens a ticket for a case (``POST /api/now/table/{table}``), adds work notes
(``PATCH /api/now/table/{table}/{sys_id}``), and finds an existing ticket by
``correlation_id`` (the SamiGPT case id) so a retry never opens a duplicate.

``table`` is ``sn_si_incident`` (Security Incident Response) by default; use
``incident`` on instances without SIR. Authentication: basic (integration
user), a bearer token, or OAuth client credentials (``/oauth_token.do``).
The integration user needs create/write on the table (``sn_si.basic`` for SIR,
``itil`` for incident).
"""

from __future__ import annotations

import base64
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

import requests

from ....api.capabilities import ConnectorHealth
from ....core.errors import IntegrationError
from ....core.logging import get_logger
from ....core.resilience import call_with_retry, effective_timeout

logger = get_logger("sami.integrations.servicenow")

_TABLE = re.compile(r"^[a-z0-9_]{1,80}$")
_SYS_ID = re.compile(r"^[0-9a-f]{32}$")
CORRELATION_DISPLAY = "SamiGPT"

# SamiGPT severity -> ServiceNow impact/urgency (1 high, 2 medium, 3 low).
_SEVERITY_LEVEL = {"critical": "1", "fatal": "1", "high": "1", "medium": "2", "low": "3", "informational": "3"}


@dataclass
class ServiceNowSettings:
    instance_url: str = ""
    table: str = "sn_si_incident"
    username: Optional[str] = None
    password: Optional[str] = None
    token: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    verify_ssl: bool = True
    timeout_seconds: int = 30
    assignment_group: Optional[str] = None
    category: Optional[str] = None
    create_on: str = "agent_true_positive"  # or analyst_true_positive, or never
    resolve_on_false_positive: bool = False
    connector_id: str = "servicenow"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ServiceNowSettings":
        data = data or {}
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        values = {k: v for k, v in data.items() if k in known}
        auth = data.get("auth") if isinstance(data.get("auth"), dict) else {}
        for key in ("username", "password", "token", "client_id", "client_secret"):
            if not values.get(key) and auth.get(key):
                values[key] = auth[key]
        if data.get("id") and "connector_id" not in values:
            values["connector_id"] = str(data["id"])
        return cls(**values)


class ServiceNowClient:
    vendor = "servicenow"

    def __init__(self, settings: ServiceNowSettings) -> None:
        self.settings = settings
        url = (settings.instance_url or "").rstrip("/")
        if urlsplit(url).scheme != "https" or not urlsplit(url).netloc:
            raise IntegrationError("ServiceNow instance_url must be https://<instance>.service-now.com")
        if not _TABLE.match(settings.table or ""):
            raise IntegrationError("ServiceNow table must be a table name such as sn_si_incident or incident")
        if not (settings.token or (settings.username and settings.password) or (settings.client_id and settings.client_secret)):
            raise IntegrationError("ServiceNow needs a username and password, a token, or an OAuth client")
        self.base = url
        self._oauth_token: Optional[str] = None
        self._oauth_expires = 0.0
        self._lock = threading.Lock()

    @classmethod
    def from_settings(cls, data: Dict[str, Any]) -> "ServiceNowClient":
        return cls(ServiceNowSettings.from_dict(data))

    # -- plumbing ------------------------------------------------------------ #

    def _auth_header(self, force: bool = False) -> str:
        s = self.settings
        if s.token:
            return f"Bearer {s.token}"
        if s.client_id and s.client_secret and not (s.username and s.password):
            return f"Bearer {self._oauth(force)}"
        raw = f"{s.username}:{s.password}".encode()
        return "Basic " + base64.b64encode(raw).decode()

    def _oauth(self, force: bool) -> str:
        with self._lock:
            if not force and self._oauth_token and time.time() < self._oauth_expires:
                return self._oauth_token
            url = f"{self.base}/oauth_token.do"
            data = {"grant_type": "client_credentials", "client_id": self.settings.client_id,
                    "client_secret": self.settings.client_secret}
            try:
                response = call_with_retry(
                    lambda: requests.request("POST", url, data=data, timeout=effective_timeout(self.settings.timeout_seconds),
                                             verify=self.settings.verify_ssl),
                    url=url, method="POST", idempotent=True, label="servicenow-oauth",
                )
            except requests.exceptions.RequestException as exc:
                raise IntegrationError(f"Could not reach ServiceNow: {exc}") from exc
            body = _json(response)
            if response.status_code >= 400 or not body.get("access_token"):
                raise IntegrationError(f"ServiceNow OAuth failed: {body.get('error_description') or body.get('error') or response.status_code}")
            self._oauth_token = body["access_token"]
            self._oauth_expires = time.time() + max(60, int(body.get("expires_in") or 1800) - 60)
            return self._oauth_token

    def _request(self, method: str, path: str, *, params: Optional[Dict[str, Any]] = None,
                 json_body: Optional[Dict[str, Any]] = None, idempotent: Optional[bool] = None) -> Dict[str, Any]:
        url = f"{self.base}/{path.lstrip('/')}"
        for attempt in (1, 2):
            headers = {"Authorization": self._auth_header(force=attempt == 2), "Accept": "application/json",
                       "Content-Type": "application/json"}
            try:
                response = call_with_retry(
                    lambda: requests.request(method, url, headers=headers, params=params, json=json_body,
                                             timeout=effective_timeout(self.settings.timeout_seconds),
                                             verify=self.settings.verify_ssl),
                    url=url, method=method, idempotent=idempotent, label="servicenow",
                )
            except requests.exceptions.Timeout as exc:
                raise IntegrationError(f"ServiceNow timed out: {method} {path}") from exc
            except requests.exceptions.RequestException as exc:
                raise IntegrationError(f"ServiceNow request failed: {method} {path}: {exc}") from exc
            if response.status_code == 401 and attempt == 1 and self._oauth_token:
                continue
            if response.status_code >= 400:
                body = _json(response)
                error = body.get("error") if isinstance(body.get("error"), dict) else {}
                detail = error.get("message") or error.get("detail") or str(getattr(response, "text", ""))[:300]
                hint = " (check the integration user's roles)" if response.status_code == 403 else ""
                raise IntegrationError(f"ServiceNow HTTP {response.status_code} on {method} {path}: {detail}{hint}")
            return _json(response)
        raise IntegrationError("ServiceNow rejected the credentials")  # pragma: no cover

    def _table_path(self, sys_id: Optional[str] = None) -> str:
        path = f"api/now/table/{self.settings.table}"
        if sys_id:
            if not _SYS_ID.match(sys_id):
                raise IntegrationError("That is not a ServiceNow sys_id")
            path += f"/{sys_id}"
        return path

    def ticket_url(self, sys_id: str) -> str:
        return f"{self.base}/nav_to.do?uri={quote(self.settings.table)}.do%3Fsys_id%3D{quote(sys_id)}"

    # -- tickets ------------------------------------------------------------- #

    def find_by_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        if not re.match(r"^CASE-\d{4,}$", case_id or ""):
            raise IntegrationError("Not a SamiGPT case id")
        data = self._request("GET", self._table_path(), params={
            "sysparm_query": f"correlation_id={case_id}^correlation_display={CORRELATION_DISPLAY}",
            "sysparm_fields": "sys_id,number,state",
            "sysparm_limit": 1,
        })
        rows = data.get("result") or []
        return self._ref(rows[0]) if rows else None

    def create_for_case(self, case: Dict[str, Any]) -> Dict[str, Any]:
        """Open a ticket for a case, or return the one already opened for it."""
        existing = self.find_by_case(case["id"])
        if existing:
            return dict(existing, created=False)
        verdict = case.get("analyst_verdict") or case.get("verdict") or {}
        level = _SEVERITY_LEVEL.get(str(case.get("severity") or "").lower(), "2")
        fields: Dict[str, Any] = {
            "short_description": f"[SamiGPT {case['id']}] {case.get('title') or 'Security alert'}"[:160],
            "description": render_description(case),
            "impact": level,
            "urgency": level,
            "correlation_id": case["id"],
            "correlation_display": CORRELATION_DISPLAY,
            "work_notes": f"Opened by SamiGPT: {verdict.get('display') or 'verdict pending'}",
        }
        if self.settings.assignment_group:
            fields["assignment_group"] = self.settings.assignment_group
        if self.settings.category:
            fields["category"] = self.settings.category
        data = self._request("POST", self._table_path(), json_body=fields)
        result = data.get("result") or {}
        if not result.get("sys_id"):
            raise IntegrationError("ServiceNow did not return the new ticket")
        return dict(self._ref(result), created=True)

    def add_work_note(self, sys_id: str, note: str, *, state: Optional[str] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"work_notes": (note or "")[:8000]}
        if state:
            body["state"] = state
        data = self._request("PATCH", self._table_path(sys_id), json_body=body)
        return self._ref(data.get("result") or {"sys_id": sys_id})

    def _ref(self, row: Dict[str, Any]) -> Dict[str, Any]:
        sys_id = str(row.get("sys_id") or "")
        return {"sys_id": sys_id, "number": row.get("number"), "table": self.settings.table,
                "url": self.ticket_url(sys_id) if sys_id else None}

    # -- health -------------------------------------------------------------- #

    def probe(self) -> ConnectorHealth:
        health = ConnectorHealth(connector=self.settings.connector_id, vendor=self.vendor)
        started = time.monotonic()
        try:
            self._request("GET", self._table_path(), params={"sysparm_limit": 1, "sysparm_fields": "sys_id"})
            health.add(f"read the {self.settings.table} table", True, self.base, (time.monotonic() - started) * 1000)
        except IntegrationError as exc:
            text = str(exc)
            if self.settings.table == "sn_si_incident" and ("HTTP 400" in text or "HTTP 404" in text):
                health.warnings.append("Security Incident Response is not installed: set table to incident.")
            health.add(f"read the {self.settings.table} table", False, text, (time.monotonic() - started) * 1000)
        if self.settings.create_on not in ("agent_true_positive", "analyst_true_positive", "never"):
            health.warnings.append("create_on should be agent_true_positive, analyst_true_positive or never")
        return health


def render_description(case: Dict[str, Any]) -> str:
    """Plain-text ticket body: verdict, why, entities, recommended actions, link back to SamiGPT."""
    verdict = case.get("analyst_verdict") or case.get("verdict") or {}
    agent = case.get("verdict") or {}
    lines: List[str] = [
        f"SamiGPT case: {case['id']}",
        f"Alert: {case.get('title')} ({case.get('source')} {case.get('alert_id')})",
        f"Severity: {case.get('severity')}",
        f"Verdict: {verdict.get('display') or 'pending'}"
        + (f" ({int(agent['confidence'] * 100)}% agent confidence)" if agent.get("confidence") is not None else ""),
    ]
    if agent.get("summary"):
        lines += ["", "Summary:", agent["summary"]]
    if agent.get("reasons"):
        lines += ["", "Why:"] + [f"- {r}" for r in agent["reasons"]]
    entities = [f"{e.get('type')}: {e.get('value')}" for e in (case.get("entities") or [])[:15]]
    if entities:
        lines += ["", "Entities:"] + [f"- {e}" for e in entities]
    if agent.get("recommended_actions"):
        lines += ["", "Recommended actions (not run by SamiGPT):"] + [f"- {a}" for a in agent["recommended_actions"]]
    return "\n".join(str(l) for l in lines)[:30000]


def _json(response: Any) -> Dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}
