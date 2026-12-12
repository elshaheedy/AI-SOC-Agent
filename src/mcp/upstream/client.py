"""Minimal synchronous MCP client for upstream servers (Splunk MCP Server and others).

Transports:

- **Streamable HTTP** (current MCP spec): JSON-RPC over POST; the server
  answers with JSON or a short SSE stream; ``Mcp-Session-Id`` is kept and
  sent back. Splunk's official MCP Server uses this.
- **stdio**: a local process speaking newline-delimited JSON-RPC.

The legacy HTTP+SSE transport (pre-2025 spec) is not implemented; servers
that only speak it can usually be run behind an stdio bridge.

Kept dependency-free on purpose: the official SDK's client API is still
changing between major versions, and SamiGPT only needs initialize,
tools/list and tools/call.
"""

from __future__ import annotations

import itertools
import json
import os
import queue
import subprocess
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import requests

from ...core.errors import IntegrationError
from ...core.logging import get_logger
from ...core.resilience import call_with_retry, effective_timeout

logger = get_logger("sami.mcp.upstream")

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "samigpt", "version": "0.4"}


class UpstreamMCPError(IntegrationError):
    pass


class ToolCallError(UpstreamMCPError):
    """The upstream tool ran and reported an error (``isError: true``)."""


# --------------------------------------------------------------------------- #
# Transports
# --------------------------------------------------------------------------- #


class StreamableHttpTransport:
    name = "streamable_http"

    def __init__(self, url: str, headers: Optional[Dict[str, str]] = None, verify: Any = True,
                 timeout_seconds: float = 60.0) -> None:
        if not url:
            raise UpstreamMCPError("An MCP URL is required")
        self.url = url
        self.headers = dict(headers or {})
        self.verify = verify
        self.timeout_seconds = timeout_seconds
        self.session_id: Optional[str] = None
        self.protocol_version: Optional[str] = None

    def _headers(self) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self.headers,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self.protocol_version:
            headers["MCP-Protocol-Version"] = self.protocol_version
        return headers

    def _post(self, payload: Dict[str, Any], idempotent: bool) -> requests.Response:
        try:
            return call_with_retry(
                lambda: requests.post(
                    self.url,
                    data=json.dumps(payload),
                    headers=self._headers(),
                    timeout=effective_timeout(self.timeout_seconds),
                    verify=self.verify,
                    stream=True,
                ),
                url=self.url,
                method="POST",
                idempotent=idempotent,
            )
        except requests.exceptions.Timeout as exc:
            raise UpstreamMCPError(f"MCP server at {self.url} timed out") from exc
        except requests.exceptions.RequestException as exc:
            raise UpstreamMCPError(f"MCP server at {self.url} unreachable: {exc}") from exc

    def request(self, payload: Dict[str, Any], *, idempotent: bool = False) -> Dict[str, Any]:
        response = self._post(payload, idempotent)
        try:
            if response.status_code == 404 and self.session_id:
                raise SessionExpired()
            if response.status_code in (401, 403):
                raise UpstreamMCPError(
                    f"MCP server rejected the credentials (HTTP {response.status_code}). "
                    "For Splunk, use the encrypted MCP token, not a REST API token."
                )
            if response.status_code >= 400:
                raise UpstreamMCPError(f"MCP server returned HTTP {response.status_code}: {response.text[:300]}")
            session = response.headers.get("Mcp-Session-Id") or response.headers.get("mcp-session-id")
            if session:
                self.session_id = session
            ctype = (response.headers.get("Content-Type") or "").lower()
            if "text/event-stream" in ctype:
                return _first_response_from_sse(response, payload.get("id"))
            if not response.content:
                raise UpstreamMCPError("MCP server sent an empty response to a request")
            body = response.json()
            if isinstance(body, list):  # batched reply
                body = next((m for m in body if m.get("id") == payload.get("id")), body[0] if body else {})
            return body
        finally:
            response.close()

    def notify(self, payload: Dict[str, Any]) -> None:
        response = self._post(payload, idempotent=True)
        try:
            if response.status_code >= 400 and response.status_code != 405:
                logger.debug("MCP notification %s got HTTP %s", payload.get("method"), response.status_code)
        finally:
            response.close()

    def close(self) -> None:
        if not self.session_id:
            return
        try:
            requests.delete(self.url, headers=self._headers(), timeout=5, verify=self.verify)
        except requests.exceptions.RequestException:
            pass
        self.session_id = None


class SessionExpired(UpstreamMCPError):
    def __init__(self) -> None:
        super().__init__("MCP session expired")


def _first_response_from_sse(response: requests.Response, request_id: Any) -> Dict[str, Any]:
    data_lines: List[str] = []
    for raw in response.iter_lines(decode_unicode=True):
        line = raw if isinstance(raw, str) else (raw or b"").decode("utf-8", "replace")
        if line == "":
            if data_lines:
                message = _parse_json("\n".join(data_lines))
                data_lines = []
                if isinstance(message, dict) and ("result" in message or "error" in message):
                    if request_id is None or message.get("id") == request_id:
                        return message
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
    if data_lines:
        message = _parse_json("\n".join(data_lines))
        if isinstance(message, dict) and ("result" in message or "error" in message):
            return message
    raise UpstreamMCPError("MCP server closed the event stream without answering")


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


class StdioTransport:
    name = "stdio"

    def __init__(self, command: str, args: Optional[List[str]] = None, env: Optional[Dict[str, str]] = None,
                 cwd: Optional[str] = None, timeout_seconds: float = 60.0) -> None:
        if not command:
            raise UpstreamMCPError("A command is required for an stdio MCP server")
        self.command = command
        self.args = list(args or [])
        self.env = env or {}
        self.cwd = cwd
        self.timeout_seconds = timeout_seconds
        self._proc: Optional[subprocess.Popen] = None
        self._lines: "queue.Queue[Optional[str]]" = queue.Queue()
        self._lock = threading.Lock()
        self.session_id = None
        self.protocol_version: Optional[str] = None

    def _ensure(self) -> subprocess.Popen:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        env = {**os.environ, **self.env}
        try:
            self._proc = subprocess.Popen(
                [self.command, *self.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=self.cwd,
                env=env,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            raise UpstreamMCPError(f"Cannot start MCP server {self.command!r}: {exc}") from exc
        self._lines = queue.Queue()
        threading.Thread(target=self._reader, args=(self._proc,), daemon=True).start()
        return self._proc

    def _reader(self, proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _write(self, payload: Dict[str, Any]) -> None:
        proc = self._ensure()
        assert proc.stdin is not None
        try:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise UpstreamMCPError(f"MCP server {self.command!r} exited") from exc

    def request(self, payload: Dict[str, Any], *, idempotent: bool = False) -> Dict[str, Any]:
        with self._lock:
            self._write(payload)
            timeout = effective_timeout(self.timeout_seconds)
            while True:
                try:
                    line = self._lines.get(timeout=timeout)
                except queue.Empty:
                    raise UpstreamMCPError(f"MCP server {self.command!r} did not answer within {timeout:.0f}s")
                if line is None:
                    raise UpstreamMCPError(f"MCP server {self.command!r} exited")
                message = _parse_json(line.strip())
                if isinstance(message, dict) and message.get("id") == payload.get("id") and (
                    "result" in message or "error" in message
                ):
                    return message

    def notify(self, payload: Dict[str, Any]) -> None:
        with self._lock:
            self._write(payload)

    def close(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #


@dataclass
class ToolResult:
    content: List[Dict[str, Any]] = field(default_factory=list)
    structured: Optional[Any] = None
    is_error: bool = False

    @property
    def text(self) -> str:
        return "\n".join(str(c.get("text", "")) for c in self.content if c.get("type") == "text")

    def data(self) -> Any:
        """Structured content if present, else the text parsed as JSON, else the text."""
        if self.structured is not None:
            return self.structured
        text = self.text
        parsed = _parse_json(text) if text else None
        return parsed if parsed is not None else text

    def to_dict(self) -> Dict[str, Any]:
        return {"content": self.content, "structuredContent": self.structured, "isError": self.is_error}


class UpstreamMCPClient:
    def __init__(self, transport: Any, name: str = "upstream") -> None:
        self.transport = transport
        self.name = name
        self._ids = itertools.count(1)
        self._lock = threading.RLock()
        self._initialized = False
        self.server_info: Dict[str, Any] = {}
        self.capabilities: Dict[str, Any] = {}

    def _rpc(self, method: str, params: Optional[Dict[str, Any]] = None, *, idempotent: bool = False) -> Any:
        payload = {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params or {}}
        response = self.transport.request(payload, idempotent=idempotent)
        if "error" in response and response["error"]:
            error = response["error"]
            raise UpstreamMCPError(f"{self.name}: {method} failed: {error.get('message', error)}")
        return response.get("result", {})

    def initialize(self) -> Dict[str, Any]:
        with self._lock:
            result = self._rpc("initialize", {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": CLIENT_INFO,
            }, idempotent=True)
            self.server_info = result.get("serverInfo") or {}
            self.capabilities = result.get("capabilities") or {}
            self.transport.protocol_version = result.get("protocolVersion") or PROTOCOL_VERSION
            self.transport.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
            self._initialized = True
            return result

    def _call(self, method: str, params: Dict[str, Any], *, idempotent: bool) -> Any:
        with self._lock:
            if not self._initialized:
                self.initialize()
            try:
                return self._rpc(method, params, idempotent=idempotent)
            except SessionExpired:
                logger.info("%s: MCP session expired; re-initializing", self.name)
                self.transport.session_id = None
                self.initialize()
                return self._rpc(method, params, idempotent=idempotent)

    def list_tools(self) -> List[Dict[str, Any]]:
        tools: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        for _ in range(50):  # pagination guard
            params = {"cursor": cursor} if cursor else {}
            result = self._call("tools/list", params, idempotent=True)
            tools.extend(t for t in result.get("tools", []) if isinstance(t, dict) and t.get("name"))
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None, *, idempotent: bool = False) -> ToolResult:
        result = self._call("tools/call", {"name": name, "arguments": arguments or {}}, idempotent=idempotent)
        tool_result = ToolResult(
            content=[c for c in result.get("content", []) if isinstance(c, dict)],
            structured=result.get("structuredContent"),
            is_error=bool(result.get("isError")),
        )
        if tool_result.is_error:
            raise ToolCallError(f"{self.name}: tool {name} reported an error: {tool_result.text[:500]}")
        return tool_result

    def close(self) -> None:
        with self._lock:
            self.transport.close()
            self._initialized = False


def build_client(config: Dict[str, Any]) -> UpstreamMCPClient:
    """Create a client from a connector entry (``kind: mcp_upstream``)."""
    name = str(config.get("id") or config.get("name") or "upstream")
    transport_name = str(config.get("transport") or "streamable_http").lower()
    timeout = float(config.get("timeout_seconds") or 60)
    if transport_name in {"streamable_http", "http", "streamable-http"}:
        headers = dict(config.get("headers") or {})
        auth = config.get("auth") or {}
        token = auth.get("token") or auth.get("secret") or config.get("api_token") or config.get("token")
        if token and "Authorization" not in headers:
            headers["Authorization"] = token if str(token).lower().startswith("bearer ") else f"Bearer {token}"
        verify: Any = config.get("verify_ssl", True)
        if config.get("ca_bundle"):
            verify = config["ca_bundle"]
        transport = StreamableHttpTransport(str(config.get("url") or ""), headers=headers, verify=verify,
                                            timeout_seconds=timeout)
    elif transport_name == "stdio":
        env = dict(config.get("env") or {})
        transport = StdioTransport(str(config.get("command") or ""), list(config.get("args") or []), env=env,
                                   cwd=config.get("cwd"), timeout_seconds=timeout)
    elif transport_name == "sse":
        raise UpstreamMCPError(
            f"{name}: the legacy HTTP+SSE transport is not supported; use streamable_http or an stdio bridge"
        )
    else:
        raise UpstreamMCPError(f"{name}: unknown MCP transport {transport_name!r}")
    return UpstreamMCPClient(transport, name=name)
