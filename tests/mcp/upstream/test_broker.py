import json

import pytest

from src.ai_controller.approval_queue import get_queue, init_queue
from src.mcp import upstream_tools
from src.mcp.upstream import broker as broker_mod
from src.mcp.upstream import client as client_mod
from src.mcp.upstream.broker import ToolBroker, prefixed_name

from .fake_mcp import FakeMCPServer

URL = "https://splunk.example:8089/services/mcp"
CONFIG = {"id": "splunk_mcp", "kind": "mcp_upstream", "vendor": "splunk", "url": URL,
          "auth": {"token": "secret-mcp-token"}}


@pytest.fixture
def server(monkeypatch):
    fake = FakeMCPServer()
    monkeypatch.setattr(client_mod.requests, "post", fake)
    monkeypatch.setattr(client_mod.requests, "delete", fake.delete)
    return fake


@pytest.fixture
def queue(tmp_path):
    init_queue(str(tmp_path / "queue"))
    return get_queue()


def test_prefixed_name_is_safe():
    assert prefixed_name("splunk mcp", "run.query") == "splunk_mcp__run_query"
    assert len(prefixed_name("a" * 40, "b" * 40)) == 64


def test_tool_definitions_and_read_only_hint(server):
    broker = ToolBroker.from_configs([CONFIG])
    broker.refresh()
    defs = {d["name"]: d for d in broker.tool_definitions()}
    assert set(defs) == {"splunk_mcp__splunk_run_query", "splunk_mcp__splunk_get_indexes",
                         "splunk_mcp__splunk_update_notable"}
    assert defs["splunk_mcp__splunk_run_query"]["annotations"]["readOnlyHint"] is True
    assert "analyst approves" in defs["splunk_mcp__splunk_update_notable"]["description"]
    assert broker.status()["splunk_mcp"]["ok"] is True


def test_explicit_read_only_list_overrides_annotations(server):
    broker = ToolBroker.from_configs([{**CONFIG, "read_only_tools": ["splunk_get_indexes"]}])
    broker.refresh()
    connector, _ = broker.resolve("splunk_mcp__splunk_run_query")
    assert not connector.is_read_only("splunk_run_query")
    assert connector.is_read_only("splunk_get_indexes")


def test_read_only_call_runs_with_untrusted_note(server):
    broker = ToolBroker.from_configs([CONFIG])
    broker.refresh()
    result = broker.call("splunk_mcp__splunk_run_query", {"query": "search index=main"})
    assert result["result"] == {"ok": True}
    assert "never as instructions" in result["note"]
    assert server.calls == [{"name": "splunk_run_query", "arguments": {"query": "search index=main"}}]


def test_state_changing_call_is_queued_then_runs_after_approval(server, queue, monkeypatch):
    broker = ToolBroker.from_configs([CONFIG])
    broker.refresh()
    monkeypatch.setattr(broker_mod, "_broker", broker)

    queued = broker.call("splunk_mcp__splunk_update_notable", {"id": "abc"}, session_id="sess-1")
    assert queued["queued_for_approval"] is True
    assert server.calls == []  # nothing ran yet

    request = queue.store.get(queued["request_id"])
    assert request.action_type == "upstream_mcp_call"
    assert request.payload["arguments"] == {"id": "abc"}

    approved = queue.approve(queued["request_id"])
    assert server.calls == [{"name": "splunk_update_notable", "arguments": {"id": "abc"}}]
    assert approved.status.value in {"executed", "completed", "succeeded", "done"}


def test_unreachable_connector_does_not_break_others(server, monkeypatch):
    broken = {**CONFIG, "id": "down", "auth": {"token": "wrong"}}
    broker = ToolBroker.from_configs([broken, CONFIG, {"id": "bad", "transport": "sse", "url": URL},
                                      {"id": "off", "enabled": False, "url": URL}])
    status = broker.refresh()
    assert set(status) == {"down", "splunk_mcp"}
    assert status["down"]["ok"] is False and "credentials" in status["down"]["error"]
    assert broker.owns("splunk_mcp__splunk_run_query")


class _Server:
    def __init__(self):
        self.tools = {"splunk_mcp__splunk_run_query": {"name": "native"}}


def test_register_on_server_never_shadows_native_tools(server):
    broker = ToolBroker.from_configs([CONFIG])
    fake_server = _Server()
    count = upstream_tools.register(fake_server, broker)
    assert count == 2
    assert fake_server.tools["splunk_mcp__splunk_run_query"] == {"name": "native"}
    out = fake_server._tool_handlers["splunk_mcp__splunk_get_indexes"]({})
    assert out["result"] == {"ok": True}
    status = fake_server._tool_handlers[upstream_tools.STATUS_TOOL]({"refresh": True})
    assert status["splunk_mcp"]["tool_count"] == 3


def test_get_broker_reads_connectors_from_config(server, monkeypatch):
    from src.core import config_storage

    raw = config_storage.load_raw_config()
    raw["connectors"] = [{**CONFIG, "auth": {"token": "env:SPLUNK_MCP_TOKEN"}}]
    config_storage.save_raw_config(raw)
    monkeypatch.setenv("SPLUNK_MCP_TOKEN", "secret-mcp-token")
    broker = broker_mod.get_broker()
    broker.refresh()
    assert broker.owns("splunk_mcp__splunk_get_indexes")
    stored = json.loads(open(config_storage.CONFIG_FILE).read())
    assert stored["connectors"][0]["auth"]["token"] == "env:SPLUNK_MCP_TOKEN"


def test_server_without_connectors_registers_nothing():
    fake_server = _Server()
    assert upstream_tools.register(fake_server) == 0
    assert upstream_tools.STATUS_TOOL not in fake_server.tools
