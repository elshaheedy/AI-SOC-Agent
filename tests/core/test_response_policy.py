"""Verdict-only mode: response actions are hidden, refused when called, and refused at approval."""

import pytest

from src.ai_controller.approval_queue.service import ApprovalQueue
from src.core import response_policy as rp


def test_default_is_verdict_only():
    assert rp.current_mode() == rp.VERDICT_ONLY
    assert rp.describe()["verdict_only"] is True


def test_env_override(monkeypatch):
    monkeypatch.setenv("SAMIGPT_RESPONSE_MODE", "approval")
    assert rp.current_mode() == rp.APPROVAL
    monkeypatch.setenv("SAMIGPT_RESPONSE_MODE", "nonsense")
    assert rp.current_mode() == rp.VERDICT_ONLY


def test_config_section(monkeypatch):
    monkeypatch.setattr("src.core.config_storage.get_section", lambda name, default=None: {"mode": "approval"})
    assert rp.current_mode() == rp.APPROVAL


def test_broken_config_stays_verdict_only(monkeypatch):
    def boom(*_a, **_k):
        raise OSError("unreadable")

    monkeypatch.setattr("src.core.config_storage.get_section", boom)
    assert rp.verdict_only()


def test_tool_defs_filtered_without_mutating():
    tools = {
        "isolate_endpoint": {"name": "isolate_endpoint"},
        "search": {"name": "search"},
        "create_approval_request": {
            "name": "create_approval_request",
            "inputSchema": {"type": "object", "properties": {"action_type": {"type": "string", "enum": ["close_alert", "isolate_endpoint", "disable_user"]}}},
        },
    }
    visible = rp.apply_to_tool_defs(tools)
    assert "isolate_endpoint" not in visible
    assert visible["create_approval_request"]["inputSchema"]["properties"]["action_type"]["enum"] == ["close_alert"]
    assert tools["create_approval_request"]["inputSchema"]["properties"]["action_type"]["enum"][1] == "isolate_endpoint"


def test_queue_refuses_response_action(tmp_path):
    queue = ApprovalQueue(str(tmp_path))
    with pytest.raises(rp.ResponseActionBlocked):
        queue.create("isolate_endpoint", "Isolate", "x", payload={"endpoint_id": "h1"})
    # Non-response actions still work.
    req = queue.create("add_alert_note", "Note", "x", payload={"alert_id": "a1", "note": "n"})
    assert req.id


def test_approve_refuses_request_filed_before_mode_change(tmp_path, monkeypatch):
    monkeypatch.setenv("SAMIGPT_RESPONSE_MODE", "approval")
    queue = ApprovalQueue(str(tmp_path))
    req = queue.create("isolate_endpoint", "Isolate", "x", payload={"endpoint_id": "h1"})
    monkeypatch.setenv("SAMIGPT_RESPONSE_MODE", "verdict_only")
    with pytest.raises(rp.ResponseActionBlocked):
        queue.approve(req.id)


@pytest.mark.asyncio
async def test_mcp_call_refused_in_verdict_only():
    from src.mcp.mcp_server import SamiGPTMCPServer

    server = SamiGPTMCPServer()
    server.tools.setdefault("isolate_endpoint", {"name": "isolate_endpoint", "inputSchema": {"type": "object"}})
    response = await server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "isolate_endpoint", "arguments": {"endpoint_id": "h"}}})
    assert "verdict-only" in response["error"]["message"]
