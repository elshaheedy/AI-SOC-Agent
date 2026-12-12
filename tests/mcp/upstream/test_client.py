import sys
from pathlib import Path

import pytest

from src.mcp.upstream import client as client_mod
from src.mcp.upstream.client import (
    StdioTransport,
    StreamableHttpTransport,
    ToolCallError,
    UpstreamMCPClient,
    UpstreamMCPError,
    build_client,
)

from .fake_mcp import FakeMCPServer

URL = "https://splunk.example:8089/services/mcp"


@pytest.fixture
def server(monkeypatch):
    fake = FakeMCPServer()
    monkeypatch.setattr(client_mod.requests, "post", fake)
    monkeypatch.setattr(client_mod.requests, "delete", fake.delete)
    return fake


def _client(token="secret-mcp-token"):
    return build_client({"id": "splunk_mcp", "url": URL, "auth": {"token": token}})


@pytest.mark.parametrize("use_sse", [False, True])
def test_initialize_and_list_tools(server, use_sse):
    server.use_sse = use_sse
    client = _client()
    tools = client.list_tools()
    assert [t["name"] for t in tools] == ["splunk_run_query", "splunk_get_indexes", "splunk_update_notable"]
    assert client.server_info["name"] == "fake-splunk-mcp"
    first, notification, listing = server.requests[:3]
    assert first["message"]["method"] == "initialize"
    assert "text/event-stream" in first["headers"]["Accept"]
    assert notification["message"]["method"] == "notifications/initialized"
    assert listing["headers"]["Mcp-Session-Id"] == "s1"
    assert listing["headers"]["MCP-Protocol-Version"] == "2025-06-18"


def test_bearer_prefix_not_doubled(server):
    client = build_client({"id": "x", "url": URL, "auth": {"token": "Bearer secret-mcp-token"}})
    client.list_tools()
    assert server.requests[0]["headers"]["Authorization"] == "Bearer secret-mcp-token"


def test_pagination(server):
    server.page_size = 1
    assert len(_client().list_tools()) == 3


def test_call_tool_parses_json_text(server):
    server.results["splunk_run_query"] = lambda args: {
        "content": [{"type": "text", "text": '{"results": [{"host": "web01"}]}'}]}
    result = _client().call_tool("splunk_run_query", {"query": "search index=main"})
    assert result.data() == {"results": [{"host": "web01"}]}
    assert server.calls[-1] == {"name": "splunk_run_query", "arguments": {"query": "search index=main"}}


def test_structured_content_wins(server):
    server.results["splunk_get_indexes"] = lambda args: {
        "content": [{"type": "text", "text": "main, notable"}], "structuredContent": {"indexes": ["main", "notable"]}}
    assert _client().call_tool("splunk_get_indexes").data() == {"indexes": ["main", "notable"]}


def test_tool_error_raises(server):
    server.results["splunk_run_query"] = lambda args: {"content": [{"type": "text", "text": "bad SPL"}], "isError": True}
    with pytest.raises(ToolCallError, match="bad SPL"):
        _client().call_tool("splunk_run_query", {"query": "|"})


def test_session_expiry_reinitializes(server):
    client = _client()
    client.list_tools()
    server.expire_sessions()
    assert len(client.list_tools()) == 3
    assert client.transport.session_id == "s2"


def test_bad_token_explains_splunk_token(server):
    with pytest.raises(UpstreamMCPError, match="encrypted MCP token"):
        _client(token="wrong").list_tools()


def test_jsonrpc_error_surfaces(server):
    client = _client()
    client.initialize()
    with pytest.raises(UpstreamMCPError, match="no method"):
        client._rpc("resources/list")


def test_close_deletes_session(server):
    client = _client()
    client.list_tools()
    client.close()
    assert server.deleted == ["s1"]


def test_unreachable_server(monkeypatch):
    import requests

    def boom(*a, **k):
        raise requests.exceptions.ConnectionError("refused")

    monkeypatch.setattr(client_mod.requests, "post", boom)
    with pytest.raises(UpstreamMCPError, match="unreachable"):
        _client().list_tools()


def test_build_client_rejects_bad_config():
    with pytest.raises(UpstreamMCPError, match="legacy"):
        build_client({"id": "x", "transport": "sse", "url": URL})
    with pytest.raises(UpstreamMCPError, match="unknown"):
        build_client({"id": "x", "transport": "carrier-pigeon"})
    with pytest.raises(UpstreamMCPError, match="URL"):
        build_client({"id": "x"})
    assert isinstance(build_client({"id": "x", "transport": "stdio", "command": "x"}).transport, StdioTransport)
    assert isinstance(_client().transport, StreamableHttpTransport)


ECHO = str(Path(__file__).with_name("stdio_echo_server.py"))


def test_stdio_round_trip():
    client = UpstreamMCPClient(StdioTransport(sys.executable, ["-I", ECHO], timeout_seconds=10), name="echo")
    try:
        assert [t["name"] for t in client.list_tools()] == ["echo"]
        assert client.call_tool("echo", {"text": "hi"}).text == "hi"
        with pytest.raises(ToolCallError, match="boom"):
            client.call_tool("echo", {"fail": True})
    finally:
        client.close()


def test_stdio_missing_command():
    client = UpstreamMCPClient(StdioTransport("/nonexistent/mcp-server"), name="missing")
    with pytest.raises(UpstreamMCPError, match="Cannot start"):
        client.list_tools()
