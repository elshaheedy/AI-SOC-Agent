"""In-process fakes of an MCP server for upstream client tests."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional


class FakeHttpResponse:
    def __init__(self, status: int = 200, body: Any = None, sse: Optional[List[Dict[str, Any]]] = None,
                 headers: Optional[Dict[str, str]] = None) -> None:
        self.status_code = status
        self.headers = dict(headers or {})
        self._body = body
        self._sse = sse
        if sse is not None:
            self.headers.setdefault("Content-Type", "text/event-stream")
            lines: List[str] = []
            for message in sse:
                lines += ["event: message", f"data: {json.dumps(message)}", ""]
            self._lines = lines
            self.content = "\n".join(lines).encode()
        elif body is not None:
            self.headers.setdefault("Content-Type", "application/json")
            self._lines = []
            self.content = json.dumps(body).encode()
        else:
            self._lines = []
            self.content = b""
        self.text = self.content.decode()

    def json(self) -> Any:
        return self._body

    def iter_lines(self, decode_unicode: bool = False):
        yield from self._lines

    def close(self) -> None:
        pass


DEFAULT_TOOLS = [
    {
        "name": "splunk_run_query",
        "description": "Run an SPL search",
        "inputSchema": {"type": "object", "properties": {
            "query": {"type": "string"}, "earliest_time": {"type": "string"},
            "latest_time": {"type": "string"}, "row_limit": {"type": "integer"}}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "splunk_get_indexes",
        "description": "List indexes",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "splunk_update_notable",
        "description": "Change a notable event",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
    },
]


class FakeMCPServer:
    """Speaks the Streamable HTTP transport; plug in as ``requests.post``."""

    def __init__(self, tools: Optional[List[Dict[str, Any]]] = None, *, use_sse: bool = False,
                 token: Optional[str] = "secret-mcp-token", page_size: int = 0) -> None:
        self.tools = list(DEFAULT_TOOLS if tools is None else tools)
        self.use_sse = use_sse
        self.token = token
        self.page_size = page_size
        self.sessions: set = set()
        self.requests: List[Dict[str, Any]] = []
        self.calls: List[Dict[str, Any]] = []
        self.deleted: List[str] = []
        self.results: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {}
        self._next_session = 1

    def expire_sessions(self) -> None:
        self.sessions.clear()

    def delete(self, url, headers=None, **_):
        self.deleted.append((headers or {}).get("Mcp-Session-Id"))
        return FakeHttpResponse(204)

    def __call__(self, url, data=None, headers=None, **_):
        headers = headers or {}
        message = json.loads(data)
        self.requests.append({"message": message, "headers": dict(headers)})
        if self.token and headers.get("Authorization") != f"Bearer {self.token}":
            return FakeHttpResponse(401, {"error": "unauthorized"})
        method = message.get("method")
        if method == "initialize":
            session = f"s{self._next_session}"
            self._next_session += 1
            self.sessions.add(session)
            return self._reply(message, {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "fake-splunk-mcp", "version": "1.0"},
                "capabilities": {"tools": {}},
            }, {"Mcp-Session-Id": session})
        session = headers.get("Mcp-Session-Id")
        if session not in self.sessions:
            return FakeHttpResponse(404, {"error": "unknown session"})
        if "id" not in message:  # notification
            return FakeHttpResponse(202)
        if method == "tools/list":
            if not self.page_size:
                return self._reply(message, {"tools": self.tools})
            start = int(message["params"].get("cursor") or 0)
            page = self.tools[start:start + self.page_size]
            result: Dict[str, Any] = {"tools": page}
            if start + self.page_size < len(self.tools):
                result["nextCursor"] = str(start + self.page_size)
            return self._reply(message, result)
        if method == "tools/call":
            params = message["params"]
            self.calls.append(params)
            handler = self.results.get(params["name"])
            if handler is None:
                return self._reply(message, {"content": [{"type": "text", "text": json.dumps({"ok": True})}]})
            return self._reply(message, handler(params.get("arguments") or {}))
        return FakeHttpResponse(200, {"jsonrpc": "2.0", "id": message["id"],
                                      "error": {"code": -32601, "message": f"no method {method}"}})

    def _reply(self, message, result, headers=None):
        envelope = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        if self.use_sse:
            progress = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}
            return FakeHttpResponse(200, sse=[progress, envelope], headers=headers)
        return FakeHttpResponse(200, envelope, headers=headers)
