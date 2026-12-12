"""Probe endpoints, metrics auth, health overview and the dead-letter API."""

import json

import pytest
from fastapi.testclient import TestClient

from src.ai_controller.approval_queue import get_queue, init_queue
from src.ai_controller.approval_queue import actions as actions_mod
from src.ai_controller.web import auth as auth_mod
from src.ai_controller.web.auth import SessionManagerAuth, WebAuthConfig, _login_failures, _sessions, hash_password
from src.ai_controller.web.server import app, initialize
from src.core import dead_letters

TEST_PASSWORD = "test-password"
SECRET = "health-session-secret-value-minimum-32-chars"


@pytest.fixture
def web(tmp_path, monkeypatch):
    config_path = tmp_path / "health-config.json"
    config_path.write_text(json.dumps({
        "web": {"username": "admin", "password": hash_password(TEST_PASSWORD), "session_secret": SECRET}}))
    monkeypatch.setattr("src.core.config_storage.CONFIG_FILE", str(config_path))
    monkeypatch.setenv("SAMIGPT_DATA_DIR", str(tmp_path / "data"))
    _sessions.clear()
    _login_failures.clear()
    initialize(config_storage_dir=str(tmp_path / "sessions"), debug_ui=False, mcp_auto_start=False, cookie_secure=True)
    auth_mod._auth = SessionManagerAuth(WebAuthConfig(username="admin", password=hash_password(TEST_PASSWORD),
                                                      session_secret=SECRET, session_ttl_seconds=43200, cookie_secure=True))
    anonymous = TestClient(app, base_url="https://testserver")
    client = TestClient(app, base_url="https://testserver")
    client.post("/api/auth/login", json={"username": "admin", "password": TEST_PASSWORD})
    return client, anonymous


def test_healthz_and_readyz_are_public(web):
    _, anonymous = web
    assert anonymous.get("/healthz").json() == {"status": "ok"}
    ready = anonymous.get("/readyz")
    assert ready.status_code == 200, ready.text
    assert ready.json()["checks"] == {"setup_complete": True, "config_readable": True, "data_writable": True}


def test_readyz_fails_when_data_dir_is_not_writable(web, tmp_path, monkeypatch):
    _, anonymous = web
    blocker = tmp_path / "file-not-dir"
    blocker.write_text("x")
    monkeypatch.setenv("SAMIGPT_DATA_DIR", str(blocker / "sub"))
    response = anonymous.get("/readyz")
    assert response.status_code == 503
    assert response.json()["checks"]["data_writable"] is False


def test_other_api_still_requires_login(web):
    _, anonymous = web
    assert anonymous.get("/api/health").status_code == 401
    assert anonymous.get("/api/dead-letters").status_code == 401


def test_metrics_needs_token_or_session(web, monkeypatch):
    client, anonymous = web
    assert anonymous.get("/metrics").status_code == 401
    monkeypatch.setenv("SAMIGPT_METRICS_TOKEN", "scrape-token")
    assert anonymous.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    scraped = anonymous.get("/metrics", headers={"Authorization": "Bearer scrape-token"})
    assert scraped.status_code == 200
    assert scraped.headers["content-type"].startswith("text/plain; version=0.0.4")
    assert "# TYPE samigpt_connector_requests_total counter" in scraped.text
    assert client.get("/metrics").status_code == 200


def test_health_overview(web):
    client, _ = web
    body = client.get("/api/health").json()
    assert body["success"] is True
    assert set(body) >= {"heartbeats", "circuit_breakers", "unresolved_secret_refs", "upstream_mcp", "dead_letters"}
    assert client.post("/api/health/heartbeat").json()["success"] is True


def test_failed_approval_lands_in_dlq_and_retry_reexecutes(web, tmp_path, monkeypatch):
    client, _ = web
    init_queue(str(tmp_path / "queue"))
    queue = get_queue()

    calls = {"n": 0}

    class Flaky:
        def execute(self, request, clients):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("Splunk unreachable")
            return {"success": True}

    monkeypatch.setitem(actions_mod.HANDLERS, "upstream_mcp_call", Flaky())
    request = queue.enqueue("upstream_mcp_call", title="Run tool", summary="s",
                            payload={"connector_id": "splunk-mcp", "tool": "splunk_update_notable"}).request
    failed = queue.approve(request.id)
    assert failed.status.value == "failed"

    listing = client.get("/api/dead-letters").json()
    assert listing["counts"]["open"] == 1
    letter = listing["letters"][0]
    assert letter["ref"] == request.id and "Splunk unreachable" in letter["error"]

    retried = client.post(f"/api/dead-letters/{letter['id']}/retry").json()
    assert retried["success"] is True
    assert retried["letter"]["status"] == "retried"
    assert retried["letter"]["history"][0]["actor"] == "admin"
    assert queue.store.get(request.id).status.value == "executed"
    assert client.post(f"/api/dead-letters/{letter['id']}/retry").status_code == 400


def test_discard_and_missing(web):
    client, _ = web
    letter = dead_letters.get_store().record("k", "t", "e")
    assert client.post(f"/api/dead-letters/{letter['id']}/discard").json()["letter"]["status"] == "discarded"
    assert client.get("/api/dead-letters?status=all").json()["counts"]["discarded"] == 1
    assert client.post("/api/dead-letters/nope/discard").status_code == 404
    assert client.post("/api/dead-letters/nope/retry").status_code == 404


def test_health_page_is_wired_into_the_shell():
    from pathlib import Path

    web_dir = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
    html = (web_dir / "templates" / "index.html").read_text(encoding="utf-8")
    app_js = (web_dir / "static" / "app.js").read_text(encoding="utf-8")
    health_js = (web_dir / "static" / "health.js").read_text(encoding="utf-8")
    for element in ('id="nav-health"', 'id="health-content"', 'id="health-dlq"', "/static/health.js"):
        assert element in html
    assert "new HealthManager(this)" in app_js and "'health'" in app_js
    assert "innerHTML" not in health_js
