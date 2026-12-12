"""Case store: lifecycle, sessions, evidence, verdicts, questions, persistence."""

import json
import os
import stat
import threading

import pytest
from hypothesis import given, strategies as st

from src.cases.model import InvalidTransition, can_transition, parse_confidence, parse_verdict, STATUSES
from src.cases.store import CaseNotFound, CaseStore

ALERT = {
    "id": "a-1",
    "title": "Encoded PowerShell on FIN-WS-22",
    "severity": "high",
    "severity_id": 4,
    "time": "2026-12-12T08:00:00+00:00",
    "entities": [{"type": "host", "value": "FIN-WS-22"}, {"type": "user", "value": "jdoe"}],
}


@pytest.fixture
def store(tmp_path):
    return CaseStore(tmp_path)


def test_create_is_queued_and_deduped(store):
    case, created = store.create_from_alert(ALERT, source="splunk")
    assert created and case["id"] == "CASE-0001"
    assert case["status"] == "queued"
    again, created_again = store.create_from_alert(ALERT, source="splunk")
    assert not created_again and again["id"] == case["id"]
    other, created_other = store.create_from_alert(ALERT, source="defender")
    assert created_other and other["id"] == "CASE-0002"


def test_alert_without_id_rejected(store):
    with pytest.raises(ValueError):
        store.create_from_alert({"title": "x"}, source="splunk")


def test_full_lifecycle(store):
    case, _ = store.create_from_alert(ALERT, source="splunk")
    cid = case["id"]
    store.set_status(cid, "investigating", detail="Starting")
    session = store.start_session(cid)
    store.update_trace(cid, session["id"], [
        {"kind": "think", "text": "Look at the host"},
        {"kind": "tool", "name": "siem_run_query", "args": {"q": "x"}},
    ])
    assert store.get(cid)["status_detail"] == "Running siem_run_query"
    store.add_evidence(cid, kind="process", title="powershell -enc ...", value={"pid": 1}, session_id=session["id"])
    store.submit_verdict(cid, verdict="TP", confidence="94%", summary="Malicious", recommended_actions=["Isolate FIN-WS-22"], session_id=session["id"])
    store.finish_session(cid, session["id"], status="completed", usage={"total_tokens": 1200, "cost_usd": 0.02})
    done = store.set_status(cid, "completed")
    assert done["verdict"]["label"] == "true_positive"
    assert done["verdict"]["confidence"] == 0.94
    assert done["verdict"]["recommended_actions"] == ["Isolate FIN-WS-22"]
    s = done["sessions"][0]
    assert s["status"] == "completed" and s["tool_calls"] == 1 and s["tokens"] == {"total_tokens": 1200}
    kinds = [t["kind"] for t in done["timeline"]]
    assert kinds[0] == "created" and "verdict" in kinds and "evidence" in kinds


def test_invalid_transition(store):
    case, _ = store.create_from_alert(ALERT, source="splunk")
    with pytest.raises(InvalidTransition):
        store.set_status(case["id"], "waiting_on_analyst")
    with pytest.raises(InvalidTransition):
        store.set_status(case["id"], "bogus")


def test_error_and_retry(store):
    case, _ = store.create_from_alert(ALERT, source="splunk")
    cid = case["id"]
    store.set_status(cid, "investigating")
    errored = store.set_status(cid, "error", error="Splunk timed out")
    assert errored["error"] == "Splunk timed out"
    retried = store.retry(cid)
    assert retried["status"] == "queued" and retried["error"] is None
    with pytest.raises(ValueError):
        store.retry(cid)  # already queued


def test_question_round_trip_requeues(store):
    case, _ = store.create_from_alert(ALERT, source="splunk")
    cid = case["id"]
    store.set_status(cid, "investigating")
    q = store.ask_analyst(cid, question="Is jdoe allowed to run admin scripts?", options=["Yes", "No"])
    store.set_status(cid, "waiting_on_analyst")
    assert store.open_questions()[0]["case_id"] == cid
    answered = store.answer_question(cid, q["id"], answer="No", actor="alice")
    assert answered["status"] == "queued"
    assert answered["questions"][0]["answer"] == "No"
    with pytest.raises(ValueError):
        store.answer_question(cid, q["id"], answer="Yes", actor="alice")
    assert store.open_questions() == []


def test_analyst_confirm_and_override(store):
    case, _ = store.create_from_alert(ALERT, source="splunk")
    cid = case["id"]
    store.set_status(cid, "investigating")
    store.submit_verdict(cid, verdict="false_positive", confidence=0.7)
    store.set_status(cid, "completed")
    overridden = store.analyst_verdict(cid, verdict="true_positive", actor="alice", comment="Seen on two hosts")
    assert overridden["analyst_verdict"]["action"] == "overrode"
    stats = store.stats()
    assert stats["analyst_agreement"] == 0.0 and stats["verdicts"]["true_positive"] == 1
    with pytest.raises(ValueError):
        store.analyst_verdict(cid, verdict="needs_review", actor="alice")


def test_analyst_verdict_closes_waiting_case(store):
    case, _ = store.create_from_alert(ALERT, source="splunk")
    cid = case["id"]
    store.set_status(cid, "investigating")
    store.ask_analyst(cid, question="?")
    store.set_status(cid, "waiting_on_analyst")
    closed = store.analyst_verdict(cid, verdict="fp", actor="bob")
    assert closed["status"] == "completed"
    assert closed["questions"][0]["status"] == "closed"


def test_persistence_and_permissions(tmp_path):
    store = CaseStore(tmp_path)
    case, _ = store.create_from_alert(ALERT, source="splunk")
    store.add_note(case["id"], "Checked with the owner", author="alice")
    path = tmp_path / f"{case['id']}.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    reloaded = CaseStore(tmp_path)
    assert reloaded.get(case["id"])["notes"][0]["text"] == "Checked with the owner"
    new, _ = reloaded.create_from_alert(dict(ALERT, id="a-2"), source="splunk")
    assert new["id"] == "CASE-0002"
    # Same alert after reload is still deduped.
    _, created = reloaded.create_from_alert(ALERT, source="splunk")
    assert not created


def test_corrupt_file_skipped(tmp_path):
    (tmp_path / "CASE-0009.json").write_text("{not json")
    store = CaseStore(tmp_path)
    assert store.list()["total"] == 0


def test_recover_interrupted(tmp_path):
    store = CaseStore(tmp_path)
    case, _ = store.create_from_alert(ALERT, source="splunk")
    store.set_status(case["id"], "investigating")
    store.start_session(case["id"])
    moved = CaseStore(tmp_path).recover_interrupted()
    assert moved == [case["id"]]
    fresh = CaseStore(tmp_path).get(case["id"])
    assert fresh["status"] == "queued" and fresh["sessions"][0]["status"] == "stopped"


def test_list_filters_and_order(store):
    for i in range(5):
        store.create_from_alert(dict(ALERT, id=f"a-{i}", severity_id=i), source="splunk")
    store.set_status("CASE-0002", "investigating")
    listed = store.list(status="investigating")
    assert [c["id"] for c in listed["cases"]] == ["CASE-0002"]
    assert listed["counts"]["queued"] == 4
    assert store.list(q="fin-ws-22")["total"] == 5
    assert store.queued_ids()[0] == "CASE-0005"  # highest severity first


def test_evidence_dedup_and_listener(store):
    events = []
    unsubscribe = store.subscribe(lambda event, row: events.append(event))
    case, _ = store.create_from_alert(ALERT, source="splunk")
    a = store.add_evidence(case["id"], kind="ip", title="185.220.101.4", value="Tor exit")
    b = store.add_evidence(case["id"], kind="ip", title="185.220.101.4", value="Tor exit")
    assert a["id"] == b["id"]
    unsubscribe()
    store.add_note(case["id"], "x", author="a")
    assert events == ["created", "evidence"]


def test_trace_is_clipped(store):
    case, _ = store.create_from_alert(ALERT, source="splunk")
    s = store.start_session(case["id"])
    store.update_trace(case["id"], s["id"], [{"kind": "tool", "result": "x" * 50_000, "args": {"a": 1}}])
    step = store.get(case["id"])["sessions"][0]["trace"][0]
    assert len(step["result"]) <= 4000 and step["args"] == '{"a": 1}'


def test_unknown_case(store):
    with pytest.raises(CaseNotFound):
        store.get("CASE-9999")


def test_concurrent_creates_get_unique_ids(store):
    def worker(n):
        for i in range(20):
            store.create_from_alert(dict(ALERT, id=f"{n}-{i}"), source="splunk")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ids = [c["id"] for c in store.list(limit=500)["cases"]]
    assert len(ids) == len(set(ids)) == 100


@pytest.mark.parametrize("raw,expected", [
    ("TP", "true_positive"), ("false-positive", "false_positive"), ("Benign", "benign_true_positive"),
    ("informationalExpectedActivity", "benign_true_positive"), ("needs_review", "needs_review"),
])
def test_parse_verdict(raw, expected):
    assert parse_verdict(raw) == expected


def test_parse_verdict_rejects():
    with pytest.raises(ValueError):
        parse_verdict("maybe")


@pytest.mark.parametrize("raw,expected", [(0.5, 0.5), ("94%", 0.94), (80, 0.8), (None, None), ("1", 1.0)])
def test_parse_confidence(raw, expected):
    assert parse_confidence(raw) == expected


@pytest.mark.parametrize("raw", [-1, 101, "abc", float("nan")])
def test_parse_confidence_rejects(raw):
    with pytest.raises(ValueError):
        parse_confidence(raw)


@given(st.sampled_from(STATUSES), st.sampled_from(STATUSES))
def test_transition_table_is_consistent(a, b):
    # Every status can reach completed eventually, and staying put is always fine.
    assert can_transition(a, a)
    if a != "completed" and a != "waiting_on_analyst":
        assert can_transition(a, "completed") or can_transition(a, "investigating")
