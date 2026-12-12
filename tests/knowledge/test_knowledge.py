"""Knowledge: proposals need approval, relevant facts reach the prompt, usage is counted."""

import asyncio
import json
import os
import stat

import pytest

from src.cases.runner import build_prompt, default_memory
from src.cases.store import get_store
from src.knowledge import get_knowledge
from src.knowledge.store import KnowledgeStore, clean_fact
from src.mcp.mcp_server import SamiGPTMCPServer


@pytest.fixture
def kb():
    return get_knowledge()


def test_agent_fact_needs_approval(kb):
    fact = kb.add(about="splunk", fact="VPN sign-ins are in index vpn_logs", actor="agent", by_agent=True, case_id="CASE-0001")
    assert fact["status"] == "proposed"
    assert kb.recall("vpn") == []
    kb.update(fact["id"], actor="alice", status="approved")
    assert kb.recall("vpn index")[0]["fact"] == "VPN sign-ins are in index vpn_logs"


def test_analyst_fact_is_approved_and_deduped(kb):
    a = kb.add(about="network", fact="10.20.0.0/16 is the guest Wi-Fi", actor="alice")
    b = kb.add(about="network", fact="10.20.0.0/16 is the guest wi-fi", actor="bob")
    assert a["status"] == "approved" and b["duplicate"] and b["id"] == a["id"]


def test_validation(kb):
    with pytest.raises(ValueError):
        kb.add(about="mars", fact="x", actor="a")
    with pytest.raises(ValueError):
        clean_fact("x" * 501)
    assert clean_fact("a\x00b\n\n c") == "a b c"


def test_relevant_facts_reach_the_prompt(kb):
    kb.add(about="assets", fact="FIN-WS-* hosts are finance laptops owned by the finance team", actor="alice")
    kb.add(about="splunk", fact="Sysmon data is in index wineventlog", actor="alice")
    kb.add(about="defender", fact="Defender device groups follow site codes", actor="alice")
    kb.add(about="identity", fact="Unrelated fact about printers", actor="alice")
    rejected = kb.add(about="splunk", fact="Bad fact", actor="agent", by_agent=True)
    kb.update(rejected["id"], actor="alice", status="rejected")

    case, _ = get_store().create_from_alert({"id": "a1", "title": "Encoded PowerShell",
                                             "entities": [{"type": "host", "value": "FIN-WS-22"}]}, source="splunk")
    memory = default_memory(get_store().get(case["id"]))
    assert "finance laptops" in memory and "wineventlog" in memory
    assert "Defender device groups" not in memory and "printers" not in memory and "Bad fact" not in memory
    prompt = build_prompt(get_store().get(case["id"]), memory)
    assert "analyst-approved facts" in prompt
    used = {f["fact"]: f["uses"] for f in kb.list()["facts"]}
    assert used["Sysmon data is in index wineventlog"] == 1


def test_prompt_block_is_bounded(kb):
    for i in range(60):
        kb.add(about="general", fact=f"General fact number {i} " + "x" * 200, actor="alice")
    block = kb.prompt_block({"source": "splunk", "entities": [], "title": ""}, record_use=False)
    assert len(block) <= 3000 + 300 and block.count("\n") < 25


def test_file_permissions_and_corruption(tmp_path):
    path = tmp_path / "k.json"
    store = KnowledgeStore(path)
    store.add(about="general", fact="x y z", actor="a")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    path.write_text("{bad")
    assert KnowledgeStore(path).list()["facts"] == []


def test_mcp_tools():
    server = SamiGPTMCPServer()

    def call(name, args):
        r = asyncio.run(server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                               "params": {"name": name, "arguments": args}}))
        return json.loads(r["result"]["content"][0]["text"])

    proposed = call("memory_propose", {"about": "splunk", "fact": "Proxy logs are in index proxy", "case_id": "CASE-0007"})
    assert proposed["status"] == "waiting for analyst review"
    assert call("memory_recall", {"query": "proxy"})["facts"] == []
    get_knowledge().update(proposed["fact_id"], actor="alice", status="approved")
    assert call("memory_recall", {"query": "proxy"})["facts"][0]["id"] == proposed["fact_id"]
    assert get_knowledge().list()["facts"][0]["cases"] == ["CASE-0007"]


def test_api(tmp_path):
    from tests.web.test_requests import _client

    client = _client(tmp_path)
    added = client.post("/api/knowledge", json={"about": "identity", "fact": "svc_backup runs PowerShell at 02:00"})
    assert added.status_code == 200
    fid = added.json()["fact"]["id"]
    assert client.get("/api/knowledge?status=approved").json()["facts"][0]["id"] == fid
    assert client.patch(f"/api/knowledge/{fid}", json={"status": "retired"}).json()["fact"]["status"] == "retired"
    assert client.patch(f"/api/knowledge/{fid}", json={"status": "bogus"}).status_code == 400
    assert client.post("/api/knowledge", json={"about": "mars", "fact": "x"}).status_code == 400
    assert client.delete(f"/api/knowledge/{fid}").status_code == 200
    assert client.delete(f"/api/knowledge/{fid}").status_code == 404
