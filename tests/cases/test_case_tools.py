"""MCP case tools: evidence, questions and verdicts land on the case; analyst verdicts are final."""

import asyncio
import json

import pytest

from src.cases.store import get_store
from src.mcp.mcp_server import SamiGPTMCPServer


@pytest.fixture(scope="module")
def server():
    return SamiGPTMCPServer()


def call(server, name, args, session=None):
    params = {"name": name, "arguments": args}
    if session:
        params["_meta"] = {"session_id": session}  # what the investigator's MCP client sends
    return asyncio.run(server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}))


def text(response):
    return json.loads(response["result"]["content"][0]["text"])


def _case():
    case, _ = get_store().create_from_alert({"id": "a1", "title": "t", "raw": {"x": 1}}, source="splunk")
    get_store().set_status(case["id"], "investigating")
    get_store().start_session(case["id"])
    return case["id"]


def test_tools_are_listed(server):
    listed = asyncio.run(server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
    names = {t["name"] for t in listed["result"]["tools"]}
    assert {"case_get", "case_add_evidence", "case_ask_analyst", "case_submit_verdict"} <= names


def test_evidence_and_verdict(server):
    cid = _case()
    added = call(server, "case_add_evidence", {"case_id": cid, "kind": "ip", "title": "1.2.3.4", "relevance": "supports"})
    assert text(added)["evidence_id"] == "E-1"
    verdict = call(server, "case_submit_verdict", {"case_id": cid, "verdict": "true_positive", "confidence": 0.9, "summary": "Bad"})
    assert text(verdict)["verdict"] == "true_positive"
    case = get_store().get(cid)
    assert case["evidence"][0]["session_id"] == "S-1"
    assert case["verdict"]["session_id"] == "S-1"


def test_case_id_defaults_to_session(server):
    cid = _case()
    got = call(server, "case_get", {}, session=cid)
    body = text(got)
    assert body["id"] == cid and "raw" not in body["alert"]


def test_missing_case_id_is_an_error(server):
    response = call(server, "case_get", {})
    assert "case_id is required" in json.dumps(response)


def test_agent_cannot_overwrite_analyst(server):
    cid = _case()
    get_store().analyst_verdict(cid, verdict="fp", actor="alice")
    response = call(server, "case_submit_verdict", {"case_id": cid, "verdict": "tp", "confidence": 1, "summary": "x"})
    assert "cannot be changed by the agent" in json.dumps(response)
    assert get_store().get(cid)["verdict"] is None


def test_ask(server):
    cid = _case()
    asked = call(server, "case_ask_analyst", {"case_id": cid, "question": "Approved change?", "options": ["Yes", "No"]})
    assert text(asked)["ok"]
    assert get_store().open_questions()[0]["options"] == ["Yes", "No"]
