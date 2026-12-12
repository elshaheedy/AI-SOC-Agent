"""A small in-process fake of the Splunk REST API for contract tests."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit


class FakeResponse:
    def __init__(self, status: int = 200, body: Any = None, lines: Optional[List[str]] = None, headers=None):
        self.status_code = status
        self._body = body
        self._lines = lines
        self.headers = headers or {}
        if lines is not None:
            self.content = "\n".join(lines).encode()
        elif body is not None:
            self.content = json.dumps(body).encode()
        else:
            self.content = b""
        self.text = self.content.decode()

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body

    def iter_lines(self, decode_unicode=False):
        for line in self._lines or []:
            yield line

    def close(self):
        pass


def export_lines(rows: List[Dict[str, Any]], messages: Optional[List[Dict[str, str]]] = None) -> List[str]:
    lines = [json.dumps({"preview": True, "offset": 0, "result": {"partial": "x"}})]
    if messages:
        lines.append(json.dumps({"messages": messages}))
    for index, row in enumerate(rows):
        lines.append(json.dumps({"preview": False, "offset": index, "result": row, "lastrow": index == len(rows) - 1}))
    return lines


class FakeSplunk:
    """Route table: (METHOD, path suffix) -> response or callable(request) -> response."""

    def __init__(self) -> None:
        self.routes: Dict[tuple, Any] = {}
        self.calls: List[Dict[str, Any]] = []

    def on(self, method: str, path: str, response: Any) -> "FakeSplunk":
        self.routes[(method.upper(), path)] = response
        return self

    def __call__(self, method, url, headers=None, params=None, data=None, timeout=None, verify=None, stream=False, **_):
        path = urlsplit(url).path
        request = {"method": method.upper(), "path": path, "params": params or {}, "data": data or {}, "headers": headers or {}}
        self.calls.append(request)
        for (route_method, suffix), response in self.routes.items():
            if route_method == method.upper() and path.endswith(suffix):
                if isinstance(response, list):
                    response = response.pop(0) if len(response) > 1 else response[0]
                return response(request) if callable(response) else response
        return FakeResponse(404, {"messages": [{"type": "ERROR", "text": f"Unknown endpoint {path}"}]})

    def last(self, suffix: str) -> Dict[str, Any]:
        return [c for c in self.calls if c["path"].endswith(suffix)][-1]


def standard_splunk(notables: Optional[List[Dict[str, Any]]] = None) -> FakeSplunk:
    fake = FakeSplunk()
    fake.on("GET", "/services/server/info", FakeResponse(200, {"entry": [{"content": {
        "version": "9.3.1", "serverName": "splunk-sh01", "product_type": "enterprise"}}]}))
    fake.on("GET", "/services/authentication/current-context", FakeResponse(200, {"entry": [{"content": {
        "username": "sami_svc", "roles": ["ess_analyst"], "capabilities": ["search", "edit_notable_events"]}}]}))
    fake.on("GET", "/services/data/indexes", FakeResponse(200, {"entry": [{"name": "main"}, {"name": "notable"}, {"name": "wineventlog"}]}))

    def export(request):
        search = request["data"].get("search", "")
        if "makeresults" in search:
            return FakeResponse(200, lines=export_lines([{"sami_check": "1"}]))
        return FakeResponse(200, lines=export_lines(notables or []))

    fake.on("POST", "/services/search/v2/jobs/export", export)
    fake.on("POST", "/services/notable_update", FakeResponse(200, {"success": True, "message": "1 event updated", "details": {}}))
    return fake
