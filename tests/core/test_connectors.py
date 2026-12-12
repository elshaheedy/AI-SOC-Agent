import json
import logging

import pytest

from src.core import config_storage, connectors
from src.core.connectors import effective_connectors, migrate_legacy, validate_all, validate_connector
from src.integrations.siem.splunk import SplunkSIEMClient
from src.mcp import factory
from src.mcp.upstream import client as client_mod
from tests.mcp.upstream.fake_mcp import FakeMCPServer

SPLUNK_REST = {"id": "splunk-prod", "kind": "siem", "vendor": "splunk", "mode": "rest",
               "base_url": "https://splunk.example:8089", "auth": {"token": "env:SPLUNK_TOKEN"}}
SPLUNK_MCP_SERVER = {"id": "splunk-mcp", "kind": "mcp_upstream", "vendor": "splunk",
                     "url": "https://splunk.example:8089/services/mcp", "auth": {"token": "env:SPLUNK_MCP_TOKEN"}}
SPLUNK_MCP_MODE = {"id": "splunk-cloud", "kind": "siem", "vendor": "splunk", "mode": "mcp",
                   "mcp_connector": "splunk-mcp"}

LEGACY = {
    "elastic": {"default_cluster_id": "lab", "clusters": [
        {"id": "lab", "name": "Lab", "base_url": "https://es:9200", "api_key": "env:ES_KEY", "password": None}]},
    "thehive": {"base_url": "https://thehive:9000", "api_key": "file:/run/secrets/th"},
    "iris": {"base_url": "", "api_key": "x"},
}


def _write(raw):
    current = config_storage.load_raw_config()
    current.update(raw)
    config_storage.save_raw_config(current)


def test_validate_good_entries():
    assert validate_all([SPLUNK_REST, SPLUNK_MCP_SERVER, SPLUNK_MCP_MODE]) == {}


@pytest.mark.parametrize("entry,fragment", [
    ({**SPLUNK_REST, "id": "bad id!"}, "id must be"),
    ({**SPLUNK_REST, "kind": "toaster"}, "kind must be"),
    ({**SPLUNK_REST, "vendor": "qradar"}, "vendor for siem"),
    ({**SPLUNK_REST, "base_url": ""}, "base_url is required"),
    ({**SPLUNK_REST, "auth": {}}, "auth.token"),
    ({**SPLUNK_REST, "mode": "carrier"}, "mode must be"),
    ({**SPLUNK_MCP_MODE, "mcp_connector": None}, "mode mcp needs"),
    ({**SPLUNK_MCP_SERVER, "url": ""}, "url is required"),
    ({**SPLUNK_MCP_SERVER, "transport": "sse"}, "legacy SSE"),
    ({**SPLUNK_MCP_SERVER, "transport": "stdio"}, "command is required"),
    ({**SPLUNK_MCP_SERVER, "read_only_tools": "all"}, "read_only_tools"),
])
def test_validate_reports_problems(entry, fragment):
    assert any(fragment in p for p in validate_connector(entry, {"splunk-mcp"}))


def test_validate_unknown_reference_and_duplicates():
    report = validate_all([SPLUNK_MCP_MODE, SPLUNK_REST, SPLUNK_REST])
    assert any("does not match" in p for p in report["splunk-cloud"])
    assert any("more than one" in p for p in report["splunk-prod"])


def test_legacy_sections_show_as_connectors():
    _write(LEGACY)
    found = {c["id"]: c for c in effective_connectors(resolve=False)}
    assert found["lab"]["kind"] == "siem" and found["lab"]["vendor"] == "elastic"
    assert found["lab"]["api_key"] == "env:ES_KEY"
    assert "password" not in found["lab"]
    assert found["thehive"]["kind"] == "case"
    assert "iris" not in found  # no base_url, not configured


def test_explicit_connector_wins_over_legacy_id():
    _write({**LEGACY, "connectors": [{"id": "thehive", "kind": "case", "vendor": "thehive", "base_url": "https://new"}]})
    found = {c["id"]: c for c in effective_connectors(resolve=False)}
    assert found["thehive"]["base_url"] == "https://new"


def test_flat_legacy_elastic():
    raw = {"elastic": {"base_url": "https://es:9200", "api_key": "k"}}
    (entry,) = connectors.legacy_connectors(raw)
    assert entry["id"] == "elastic" and entry["api_key"] == "k"


def test_migrate_is_idempotent_and_keeps_refs_and_legacy_sections():
    once = migrate_legacy(LEGACY)
    assert [c["id"] for c in once["connectors"]] == ["lab", "thehive"]
    assert once["connectors"][1]["api_key"] == "file:/run/secrets/th"
    assert once["connectors"][0]["migrated_from"] == "elastic.clusters"
    assert once["elastic"] == LEGACY["elastic"] and once["thehive"] == LEGACY["thehive"]
    twice = migrate_legacy(once)
    assert len(twice["connectors"]) == 2
    assert twice["_migrations"]["connectors_v1"]["added"] == []


def test_migrate_cli_writes_once(capsys):
    _write(LEGACY)
    assert connectors._main(["migrate", "--dry-run"]) == 0
    assert "lab, thehive" in capsys.readouterr().out
    assert connectors._main(["migrate"]) == 0
    stored = json.loads(open(config_storage.CONFIG_FILE).read())
    assert [c["id"] for c in stored["connectors"]] == ["lab", "thehive"]
    assert stored["connectors"][0]["api_key"] == "env:ES_KEY"
    assert connectors._main(["migrate"]) == 0
    assert "Nothing to migrate" in capsys.readouterr().out


def test_validate_cli(capsys):
    _write({"connectors": [SPLUNK_REST, {**SPLUNK_MCP_MODE, "mcp_connector": "missing"}]})
    assert connectors._main(["validate"]) == 1
    assert "does not match" in capsys.readouterr().out


def test_list_cli_masks_secrets(capsys, monkeypatch):
    _write({"connectors": [{**SPLUNK_REST, "auth": {"token": "plaintext-secret-value"}}]})
    assert connectors._main(["list"]) == 0
    assert "plaintext-secret-value" not in capsys.readouterr().out


def test_factory_builds_splunk_rest_and_mcp_clients(monkeypatch):
    fake = FakeMCPServer(token="mcp-tok")
    monkeypatch.setattr(client_mod.requests, "post", fake)
    monkeypatch.setattr(client_mod.requests, "delete", fake.delete)
    monkeypatch.setenv("SPLUNK_TOKEN", "rest-tok")
    monkeypatch.setenv("SPLUNK_MCP_TOKEN", "mcp-tok")
    _write({"connectors": [SPLUNK_REST, SPLUNK_MCP_SERVER, SPLUNK_MCP_MODE,
                           {"id": "q", "kind": "siem", "vendor": "qradar"}]})
    clients = factory._init_connector_siem_clients(logging.getLogger("test"))
    assert set(clients) == {"splunk-prod", "splunk-cloud"}
    assert isinstance(clients["splunk-prod"], SplunkSIEMClient)
    assert clients["splunk-prod"].transport.name == "rest"
    assert clients["splunk-prod"].settings.token == "rest-tok"
    assert clients["splunk-cloud"].transport.name == "mcp"
    fake.results["splunk_run_query"] = lambda a: {"structuredContent": {"results": [{"host": "h1"}]}, "content": []}
    result = clients["splunk-cloud"].run_query("spl", "index=main", limit=5)
    assert result.total_count == 1


def test_factory_skips_broken_splunk_entry():
    _write({"connectors": [{**SPLUNK_MCP_MODE, "mcp_connector": "missing"}]})
    assert factory._init_connector_siem_clients(logging.getLogger("test")) == {}


def test_splunk_legacy_workflow_names():
    calls = []

    class Http:
        def post(self, path, data=None):
            calls.append((path, data))
            return {"success": True}

    client = SplunkSIEMClient.from_settings({"id": "s", "base_url": "https://x:8089", "auth": {"token": "t"}})
    client._http = Http()
    client.close_alert("n1", reason="benign", comment="admin task")
    client.add_alert_note("n1", "looked at it")
    client.update_alert_verdict("n1", "false_positive")
    client.tag_alert("n1", "FP")
    assert calls[0][1]["status"] == 5 and "benign - admin task" in calls[0][1]["comment"]
    assert calls[1][1] == {"ruleUIDs": "n1", "comment": "looked at it"}
    assert "false_positive" in calls[2][1]["comment"]
    assert "FP" in calls[3][1]["comment"]
