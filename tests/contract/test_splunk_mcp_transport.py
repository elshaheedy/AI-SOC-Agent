import pytest

from src.core.errors import IntegrationError
from src.integrations.siem.splunk.mcp_transport import SplunkMCPTransport, rows_from_result
from src.integrations.siem.splunk.splunk_client import SplunkSIEMClient
from src.mcp.upstream import client as client_mod
from src.mcp.upstream.client import build_client
from tests.mcp.upstream.fake_mcp import DEFAULT_TOOLS, FakeMCPServer

URL = "https://splunk.example:8089/services/mcp"


@pytest.fixture
def server(monkeypatch):
    fake = FakeMCPServer()
    monkeypatch.setattr(client_mod.requests, "post", fake)
    monkeypatch.setattr(client_mod.requests, "delete", fake.delete)
    return fake


def _transport(**kw):
    return SplunkMCPTransport(build_client({"id": "splunk_mcp", "url": URL, "auth": {"token": "secret-mcp-token"}}), **kw)


def test_discovers_query_tool_and_maps_params(server):
    server.results["splunk_run_query"] = lambda a: {"content": [{"type": "text", "text": '{"results": [{"a": 1}, {"a": 2}, {"a": 3}]}'}]}
    rows = _transport().search("search index=main", earliest="-24h", latest="now", limit=2)
    assert rows == [{"a": 1}, {"a": 2}]
    assert server.calls[-1]["arguments"] == {"query": "search index=main", "earliest_time": "-24h",
                                             "latest_time": "now", "row_limit": 2}


def test_alternative_parameter_names(server):
    server.tools = [{"name": "saia_search", "inputSchema": {"type": "object", "properties": {
        "spl": {}, "earliest": {}, "max_results": {}}}}]
    _transport().search("search x", earliest="-1h", latest=None, limit=5)
    assert server.calls[-1] == {"name": "saia_search", "arguments": {"spl": "search x", "earliest": "-1h", "max_results": 5}}


def test_configured_tool_must_exist(server):
    with pytest.raises(IntegrationError, match="no tool"):
        _transport(query_tool="nope").search("search x", earliest=None, latest=None, limit=1)


def test_no_search_tool(server):
    server.tools = [t for t in DEFAULT_TOOLS if t["name"] == "splunk_get_indexes"]
    with pytest.raises(IntegrationError, match="No search tool"):
        _transport().search("search x", earliest=None, latest=None, limit=1)


@pytest.mark.parametrize("data,expected", [
    ([{"a": 1}, "junk"], [{"a": 1}]),
    ({"rows": [{"a": 1}]}, [{"a": 1}]),
    ({"result": {"events": [{"a": 1}]}}, [{"a": 1}]),
    ('{"result": {"a": 1}}\n{"a": 2}', [{"a": 1}, {"a": 2}]),
    ("host,count\nweb01,3", [{"host": "web01", "count": "3"}]),
    ("plain text", [{"_raw": "plain text"}]),
    ("", []),
    (None, []),
])
def test_rows_from_result_shapes(data, expected):
    assert rows_from_result(data) == expected


def test_splunk_client_runs_over_mcp(server):
    server.results["splunk_run_query"] = lambda a: {"structuredContent": {"results": [
        {"_time": "2026-12-01T10:00:00Z", "rule_name": "Brute force", "urgency": "high", "src": "10.0.0.5",
         "event_id": "n1", "status_label": "New"}]}, "content": []}
    client = SplunkSIEMClient.from_settings({"id": "splunk_mcp_mode"}, transport=_transport())
    rows = client.run_query("spl", "index=notable", limit=10)
    payload = rows.events
    assert payload
    assert server.calls[-1]["arguments"]["query"].startswith("search ")
