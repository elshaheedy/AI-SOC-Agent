"""Hunter: persistent dated conversations, case context, one reply at a time, owner-only access."""

import asyncio
import os
import stat

import pytest

from src.cases.store import get_store
from src.hunter import HunterService, get_hunter, reset_hunter
from src.hunter.service import ReplyInProgress, build_prompt
from src.hunter.store import ConversationNotFound, ConversationStore
from src.knowledge import get_knowledge


def fake_execute(replies):
    prompts = []

    async def execute(prompt, session_id, on_progress):
        prompts.append((prompt, session_id))
        await on_progress([{"kind": "tool", "name": "siem_run_query", "arguments": {"dialect": "spl"}, "phase": "running"}])
        reply = replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    execute.prompts = prompts
    return execute


def test_conversation_persists_with_timestamps(tmp_path):
    store = ConversationStore(tmp_path)
    service = HunterService(store, execute=fake_execute([{"success": True, "text": "Found 3 hosts.", "usage": {"total_tokens": 500}}]))
    conv = store.create(owner="alice")
    asyncio.run(service.send(conv["id"], "Which hosts ran encoded PowerShell today?", author="alice", wait=True))
    again = ConversationStore(tmp_path).get(conv["id"])  # survives a restart
    analyst, hunter = again["messages"]
    assert analyst["role"] == "analyst" and analyst["at"].endswith("+00:00")
    assert hunter["text"] == "Found 3 hosts." and hunter["status"] == "ok" and hunter["tokens"] == 500
    assert hunter["trace"][0]["name"] == "siem_run_query"
    assert again["title"].startswith("Which hosts ran encoded PowerShell")
    assert stat.S_IMODE(os.stat(tmp_path / f"{conv['id']}.json").st_mode) == 0o600


def test_history_and_case_context_in_prompt(tmp_path):
    case, _ = get_store().create_from_alert({"id": "a1", "title": "Impossible travel", "raw": {"secret": "zzz"},
                                             "entities": [{"type": "user", "value": "jdoe"}]}, source="splunk")
    q_case, _ = get_store().create_from_alert({"id": "a2", "title": "Other"}, source="splunk")
    get_store().set_status(q_case["id"], "investigating")
    get_store().ask_analyst(q_case["id"], question="Is jdoe travelling?")
    get_knowledge().add(about="identity", fact="jdoe is the CFO and travels weekly", actor="alice")
    execute = fake_execute([{"success": True, "text": "First."}, {"success": True, "text": "Second."}])
    service = HunterService(ConversationStore(tmp_path), execute=execute)
    conv = service.store.create(owner="alice", case_id=case["id"])
    asyncio.run(service.send(conv["id"], "Summarize the case", author="alice", wait=True))
    asyncio.run(service.send(conv["id"], "And the user?", author="alice", wait=True))
    prompt, session = execute.prompts[1]
    assert session == case["id"]  # case tools default to the linked case
    assert "Summarize the case" in prompt and "Hunter (" in prompt and "First." in prompt
    assert "Impossible travel" in prompt and "zzz" not in prompt
    assert "Is jdoe travelling?" in prompt
    assert "travels weekly" in prompt


def test_one_reply_at_a_time(tmp_path):
    gate = asyncio.Event()

    async def slow(prompt, session_id, on_progress):
        await gate.wait()
        return {"success": True, "text": "done"}

    async def scenario():
        service = HunterService(ConversationStore(tmp_path), execute=slow)
        conv = service.store.create(owner="a")
        await service.send(conv["id"], "one", author="a")
        with pytest.raises(ReplyInProgress):
            await service.send(conv["id"], "two", author="a")
        gate.set()
        for _ in range(50):
            await asyncio.sleep(0.01)
            if not service.is_busy(conv["id"]):
                break
        return service.store.get(conv["id"])

    conv = asyncio.run(scenario())
    assert [m["status"] for m in conv["messages"]] == ["ok", "ok"]


def test_failures_are_shown(tmp_path):
    service = HunterService(ConversationStore(tmp_path), execute=fake_execute([{"success": False, "error": "LLM down"}, RuntimeError("boom")]))
    conv = service.store.create(owner="a")
    asyncio.run(service.send(conv["id"], "q1", author="a", wait=True))
    asyncio.run(service.send(conv["id"], "q2", author="a", wait=True))
    msgs = service.store.get(conv["id"])["messages"]
    assert msgs[1]["status"] == "error" and "LLM down" in msgs[1]["text"]
    assert msgs[3]["status"] == "error" and "RuntimeError" in msgs[3]["text"]
    # Failed replies are not fed back as history.
    assert "LLM down" not in build_prompt(service.store.get(conv["id"]), "next")


def test_recover_pending(tmp_path):
    store = ConversationStore(tmp_path)
    conv = store.create(owner="a")
    store.append(conv["id"], role="hunter", text="", author="Hunter", status="pending")
    assert store.recover_pending() == 1
    assert store.get(conv["id"])["messages"][0]["status"] == "error"


def test_ids_are_validated(tmp_path):
    with pytest.raises(ConversationNotFound):
        ConversationStore(tmp_path).get("../../etc/passwd")


def test_list_grouping_fields(tmp_path):
    store = ConversationStore(tmp_path)
    a = store.create(owner="alice", title="Hunt for Cobalt Strike")
    store.create(owner="bob")
    store.update(a["id"], archived=True)
    assert store.list(owner="alice") == []
    rows = store.list(owner="alice", include_archived=True)
    assert rows[0]["title"] == "Hunt for Cobalt Strike" and rows[0]["created_at"]


def test_api(tmp_path):
    from tests.web.test_requests import _client

    reset_hunter(HunterService(ConversationStore(tmp_path / "h"), execute=fake_execute([{"success": True, "text": "Hi"}])))
    client = _client(tmp_path)
    case, _ = get_store().create_from_alert({"id": "a1", "title": "t"}, source="splunk")
    created = client.post("/api/hunter/conversations", json={"case_id": case["id"].lower()})
    assert created.status_code == 200
    cid = created.json()["conversation"]["id"]
    assert client.post("/api/hunter/conversations", json={"case_id": "CASE-9999"}).status_code == 404
    assert client.post("/api/hunter/conversations", json={"case_id": "x;y"}).status_code == 400
    sent = client.post(f"/api/hunter/conversations/{cid}/messages", json={"text": "hello"})
    assert sent.status_code == 200
    got = client.get(f"/api/hunter/conversations/{cid}").json()
    assert got["conversation"]["case_id"] == case["id"]
    listed = client.get(f"/api/hunter/conversations?case_id={case['id']}").json()["conversations"]
    assert listed[0]["id"] == cid
    assert client.patch(f"/api/hunter/conversations/{cid}", json={"title": "Renamed"}).json()["conversation"]["title"] == "Renamed"
    assert client.get("/api/hunter/conversations/H-000000000000").status_code == 404
    # Another user's conversation is invisible.
    other = get_hunter().store.create(owner="someone-else")
    assert client.get(f"/api/hunter/conversations/{other['id']}").status_code == 404
