"""Connector Hub API: list, test, save, delete, and the paste-sample preview."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.ai_controller.web import auth as auth_mod
from src.ai_controller.web.auth import SessionManagerAuth, WebAuthConfig, _login_failures, _sessions, hash_password
from src.ai_controller.web.server import app, initialize
from src.integrations.siem.splunk import splunk_http
from src.mcp.upstream import client as mcp_client_mod
from tests.contract.fake_splunk import standard_splunk
from tests.mcp.upstream.fake_mcp import FakeMCPServer

TEST_PASSWORD = "test-password"
SECRET = "web-session-secret-value-minimum-32-chars-long"
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "alerts"
SPLUNK = {"id": "splunk-prod", "kind": "siem", "vendor": "splunk", "mode": "rest",
          "base_url": "https://splunk.example:8089", "auth": {"token": "plain-splunk-token-1234"}}


@pytest.fixture
def web(tmp_path, monkeypatch):
    config_path = tmp_path / "web-config.json"
    config_path.write_text(json.dumps({
        "elastic": {"clusters": [{"id": "lab", "name": "Lab", "base_url": "https://es:9200", "api_key": "env:ES_KEY"}]},
        "connectors": [SPLUNK],
        "web": {"username": "admin", "password": hash_password(TEST_PASSWORD), "session_secret": SECRET},
    }))
    monkeypatch.setattr("src.core.config_storage.CONFIG_FILE", str(config_path))
    _sessions.clear()
    _login_failures.clear()
    initialize(config_storage_dir=str(tmp_path / "sessions"), debug_ui=False, mcp_auto_start=False, cookie_secure=True)
    auth_mod._auth = SessionManagerAuth(WebAuthConfig(username="admin", password=hash_password(TEST_PASSWORD),
                                                      session_secret=SECRET, session_ttl_seconds=43200, cookie_secure=True))
    client = TestClient(app, base_url="https://testserver")
    client.post("/api/auth/login", json={"username": "admin", "password": TEST_PASSWORD})
    return client, config_path


@pytest.fixture
def fake_splunk(monkeypatch):
    fake = standard_splunk([json.loads((FIXTURES / "splunk_notable_export_row.json").read_text())])
    monkeypatch.setattr(splunk_http.requests, "request", fake)
    monkeypatch.setattr(splunk_http, "_sleep", lambda s: None)
    return fake


@pytest.fixture
def fake_mcp(monkeypatch):
    fake = FakeMCPServer(token="mcp-token-value")
    monkeypatch.setattr(mcp_client_mod.requests, "post", fake)
    monkeypatch.setattr(mcp_client_mod.requests, "delete", fake.delete)
    return fake


def test_requires_login(tmp_path, monkeypatch, web):
    anonymous = TestClient(app, base_url="https://testserver")
    assert anonymous.get("/api/connectors").status_code == 401
    assert anonymous.post("/api/normalize/preview", json={"sample": "{}"}).status_code == 401


def test_list_masks_secrets_and_shows_references(web):
    client, _ = web
    response = client.get("/api/connectors")
    assert response.status_code == 200
    assert "plain-splunk-token-1234" not in response.text
    by_id = {c["id"]: c for c in response.json()["connectors"]}
    assert by_id["lab"]["api_key"] == "env:ES_KEY" and by_id["lab"]["legacy"] is True
    assert by_id["splunk-prod"]["problems"] == []


def test_templates(web):
    client, _ = web
    names = [t["template"] for t in client.get("/api/connectors/templates").json()["templates"]]
    assert {"splunk_rest", "splunk_mcp_server", "splunk_via_mcp"} <= set(names)


def test_test_saved_splunk_runs_probe_and_schema_check(web, fake_splunk):
    client, _ = web
    body = client.post("/api/connectors/test", json={"id": "splunk-prod"}).json()
    assert body["ok"] is True, body
    names = [s["name"] for s in body["steps"]]
    assert "run SPL" in names
    assert body["version"] == "9.3.1"
    assert fake_splunk.calls[0]["headers"]["Authorization"] == "Bearer plain-splunk-token-1234"


def test_test_draft_with_masked_token_uses_stored_secret(web, fake_splunk):
    client, _ = web
    listed = {c["id"]: c for c in client.get("/api/connectors").json()["connectors"]}["splunk-prod"]
    body = client.post("/api/connectors/test", json={"connector": {**listed, "timeout_seconds": 10}}).json()
    assert body["ok"] is True, body


def test_test_reports_invalid_settings_without_connecting(web, fake_splunk):
    client, _ = web
    body = client.post("/api/connectors/test", json={"connector": {**SPLUNK, "id": "new", "base_url": ""}}).json()
    assert body["ok"] is False
    assert "base_url" in body["steps"][0]["detail"]
    assert fake_splunk.calls == []


def test_test_reports_missing_env_secret(web, monkeypatch):
    client, _ = web
    monkeypatch.delenv("NOPE_TOKEN", raising=False)
    body = client.post("/api/connectors/test",
                       json={"connector": {**SPLUNK, "id": "x", "auth": {"token": "env:NOPE_TOKEN"}}}).json()
    assert body["ok"] is False
    assert body["steps"][0]["name"] in {"read secrets", "connect"}


def test_test_unreachable_host_is_a_failed_step_not_a_500(web, monkeypatch):
    import requests

    def refuse(*a, **k):
        raise requests.exceptions.ConnectionError("refused")

    monkeypatch.setattr(splunk_http.requests, "request", refuse)
    client, _ = web
    response = client.post("/api/connectors/test", json={"id": "splunk-prod"})
    assert response.status_code == 200
    assert response.json()["ok"] is False


def test_test_mcp_upstream_lists_tools_and_gating(web, fake_mcp):
    client, _ = web
    fake_mcp.results["splunk_run_query"] = lambda a: {"structuredContent": {"results": [{"sami_check": "1"}]}, "content": []}
    entry = {"id": "splunk-mcp", "kind": "mcp_upstream", "vendor": "splunk",
             "url": "https://splunk.example:8089/services/mcp", "auth": {"token": "mcp-token-value"},
             "read_only_tools": ["splunk_run_query", "splunk_get_indexes", "ghost_tool"]}
    body = client.post("/api/connectors/test", json={"connector": entry}).json()
    assert body["ok"] is True, body
    tools = {t["name"]: t["read_only"] for t in body["schema"]["tools"]}
    assert tools == {"splunk_run_query": True, "splunk_get_indexes": True, "splunk_update_notable": False}
    assert any("approval" in w for w in body["warnings"])
    assert any("ghost_tool" in w for w in body["warnings"])
    assert "run SPL through MCP" in [s["name"] for s in body["steps"]]


def test_save_keeps_masked_secret_and_validates(web):
    client, config_path = web
    listed = {c["id"]: c for c in client.get("/api/connectors").json()["connectors"]}["splunk-prod"]
    response = client.put("/api/connectors/splunk-prod", json={**listed, "indexes": "main,security"})
    assert response.status_code == 200, response.text
    stored = json.loads(config_path.read_text())["connectors"][0]
    assert stored["auth"]["token"] == "plain-splunk-token-1234"
    assert stored["indexes"] == "main,security"
    assert "problems" not in stored and "legacy" not in stored

    bad = client.put("/api/connectors/broken", json={"kind": "siem", "vendor": "splunk"})
    assert bad.status_code == 400
    no_secret = client.put("/api/connectors/new", json={**SPLUNK, "auth": {"token": ""}})
    assert no_secret.status_code == 400


def test_save_new_with_reference_then_delete(web):
    client, config_path = web
    entry = {"kind": "mcp_upstream", "vendor": "splunk", "url": "https://s:8089/services/mcp",
             "auth": {"token": "vault:secret/data/soc#mcp"}}
    assert client.put("/api/connectors/splunk-mcp", json=entry).status_code == 200
    stored = {c["id"]: c for c in json.loads(config_path.read_text())["connectors"]}
    assert stored["splunk-mcp"]["auth"]["token"] == "vault:secret/data/soc#mcp"
    assert client.delete("/api/connectors/splunk-mcp").status_code == 200
    assert client.delete("/api/connectors/lab").status_code == 404  # legacy section, not deleted here


@pytest.mark.parametrize("fixture", sorted(p.name for p in FIXTURES.glob("*.json")))
def test_preview_every_fixture(web, fixture):
    client, _ = web
    body = client.post("/api/normalize/preview", json={"sample": (FIXTURES / fixture).read_text()}).json()
    assert body["format"] == "json"
    result = body["results"][0]
    assert result["ok"] is True
    assert result["alert"]["parse_report"]["mapping_id"] in body["mappings"]


def test_preview_ndjson_and_search_envelope(web):
    client, _ = web
    ndjson = "\n".join(json.dumps({"title": f"t{i}", "severity": "high", "host": f"h{i}"}) for i in range(3))
    assert client.post("/api/normalize/preview", json={"sample": ndjson}).json()["count"] == 3
    envelope = {"hits": {"hits": [{"_id": "a", "_source": {"title": "x"}}, {"_id": "b", "_source": {"title": "y"}}]}}
    body = client.post("/api/normalize/preview", json={"sample": json.dumps(envelope)}).json()
    assert body["count"] == 2


def test_preview_text_and_errors(web):
    client, _ = web
    body = client.post("/api/normalize/preview", json={"sample": "Failed login for bob from 10.1.2.3 on web01.corp.example"}).json()
    assert body["format"] == "text"
    assert {"type": "ip", "value": "10.1.2.3"}.items() <= {**body["text_entities"][0]}.items() or any(
        e["value"] == "10.1.2.3" for e in body["text_entities"])
    unknown = client.post("/api/normalize/preview", json={"sample": "{\"a\": 1}", "mapping": "nope"}).json()
    assert unknown["results"][0]["ok"] is False
    too_big = client.post("/api/normalize/preview", json={"sample": "x" * (600 * 1024)})
    assert too_big.status_code == 413


def test_connector_hub_is_wired_into_the_shell():
    web_dir = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
    html = (web_dir / "templates" / "index.html").read_text(encoding="utf-8")
    app_js = (web_dir / "static" / "app.js").read_text(encoding="utf-8")
    hub_js = (web_dir / "static" / "connectors.js").read_text(encoding="utf-8")
    for element in ('id="nav-connectors"', 'id="connectors-content"', 'id="hub-editor"', 'id="hub-test-btn"',
                    'id="hub-sample"', 'id="hub-preview-btn"', "/static/connectors.js", "/static/css/connectors.css"):
        assert element in html
    assert "new ConnectorsManager(this)" in app_js and "'connectors'" in app_js
    # Upstream data (tool descriptions, alert fields) is rendered as text only.
    assert "innerHTML" not in hub_js
    assert "/api/connectors/test" in hub_js and "/api/normalize/preview" in hub_js
