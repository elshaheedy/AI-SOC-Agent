"""Cases API: queue, case page data, analyst verdicts and answers, ingest."""

import json
from pathlib import Path

import pytest

from src.cases.store import get_store

from .test_requests import _client

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "alerts"


@pytest.fixture
def client(tmp_path):
    return _client(tmp_path)


def _open_case():
    case, _ = get_store().create_from_alert({"id": "a1", "title": "Encoded PowerShell", "severity": "high",
                                             "entities": [{"type": "host", "value": "FIN-WS-22"}]}, source="splunk")
    return case["id"]


def test_requires_login(tmp_path):
    from fastapi.testclient import TestClient
    from src.ai_controller.web.server import app

    _client(tmp_path)
    anon = TestClient(app, base_url="https://testserver")
    assert anon.get("/api/cases").status_code == 401


def test_queue_and_case(client):
    cid = _open_case()
    listed = client.get("/api/cases?status=queued").json()
    assert listed["cases"][0]["id"] == cid and listed["counts"]["queued"] == 1
    case = client.get(f"/api/cases/{cid}").json()["case"]
    assert case["title"] == "Encoded PowerShell"
    assert client.get("/api/cases/CASE-9999").status_code == 404


def test_ingest_defender_alert(client):
    alert = json.loads((FIXTURES / "microsoft_defender_v2.json").read_text())
    first = client.post("/api/cases/ingest", json={"source": "Defender", "alert": alert}).json()
    assert first["created"] and first["case"]["source"] == "defender"
    assert first["case"]["severity"] == "high"
    again = client.post("/api/cases/ingest", json={"source": "defender", "alert": alert}).json()
    assert again["created"] is False and again["case"]["id"] == first["case"]["id"]


def test_ingest_too_large(client):
    big = {"id": "x", "blob": "a" * (600 * 1024)}
    assert client.post("/api/cases/ingest", json={"source": "splunk", "alert": big}).status_code == 413


def test_analyst_verdict_and_audit(client):
    cid = _open_case()
    store = get_store()
    store.set_status(cid, "investigating")
    store.submit_verdict(cid, verdict="tp", confidence=0.9)
    store.set_status(cid, "completed")
    response = client.post(f"/api/cases/{cid}/verdict", json={"verdict": "true_positive", "comment": "Confirmed"})
    assert response.status_code == 200
    case = response.json()["case"]
    assert case["analyst_verdict"]["action"] == "confirmed" and case["analyst_verdict"]["by"] == "admin"
    bad = client.post(f"/api/cases/{cid}/verdict", json={"verdict": "maybe"})
    assert bad.status_code == 400
    stats = client.get("/api/cases/stats").json()
    assert stats["analyst_agreement"] == 1.0 and stats["response_mode"] == "verdict_only"


def test_answer_question_requeues(client):
    cid = _open_case()
    store = get_store()
    store.set_status(cid, "investigating")
    q = store.ask_analyst(cid, question="Approved change?")
    store.set_status(cid, "waiting_on_analyst")
    assert client.get("/api/cases/questions").json()["questions"][0]["id"] == q["id"]
    response = client.post(f"/api/cases/{cid}/questions/{q['id']}", json={"answer": "No"})
    assert response.status_code == 200 and response.json()["case"]["status"] == "queued"
    assert client.post(f"/api/cases/{cid}/questions/nope", json={"answer": "x"}).status_code == 404


def test_notes_and_reinvestigate(client):
    cid = _open_case()
    assert client.post(f"/api/cases/{cid}/notes", json={"text": "Owner says it is a test"}).status_code == 200
    assert client.post(f"/api/cases/{cid}/notes", json={"text": ""}).status_code == 422
    assert client.post(f"/api/cases/{cid}/investigate").status_code == 400  # already queued
    store = get_store()
    store.set_status(cid, "investigating")
    store.set_status(cid, "error", error="timeout")
    assert client.post(f"/api/cases/{cid}/investigate").json()["case"]["status"] == "queued"


def test_response_mode_endpoint(client):
    body = client.get("/api/response-mode").json()
    assert body["verdict_only"] is True and "isolate_endpoint" in body["blocked_actions"]


def test_intake_status(client):
    body = client.get("/api/cases/intake").json()
    assert body["settings"]["interval"] == 60 and body["connectors"] == []
