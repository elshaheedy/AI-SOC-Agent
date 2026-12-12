"""The vendor-neutral SIEM MCP tools route through capability protocols."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.core.skill_vector import SIEM_SKILLS
from src.mcp.capability_tools import TOOL_NAMES, UNTRUSTED_NOTE
from src.mcp.mcp_server import SamiGPTMCPServer
from tests.contract.test_elastic_capabilities import FakeElasticHttp, kibana_hit, search_response
from src.integrations.siem.elastic.elastic_client import ElasticSIEMClient


def _server():
    http = FakeElasticHttp({"_search": search_response([kibana_hit()])})
    return SamiGPTMCPServer(siem_client=ElasticSIEMClient(http))


def test_tools_registered_only_with_a_siem():
    assert not set(TOOL_NAMES) & set(SamiGPTMCPServer().tools)
    assert set(TOOL_NAMES) <= set(_server().tools)
    assert set(TOOL_NAMES) <= set(SIEM_SKILLS)


def test_siem_get_alerts_returns_normalized_alerts():
    result = _server()._execute_tool_sync("siem_get_alerts", {"hours_back": 4, "limit": 5})
    assert result["count"] == 1
    alert = result["alerts"][0]
    assert alert["severity"] == "high"
    assert "raw" not in alert
    assert {"type": "host", "value": "WS-0142", "role": None, "source": "host.name"} in alert["entities"]
    assert result["note"] == UNTRUSTED_NOTE
    json.dumps(result)


def test_siem_get_alert_can_include_raw():
    result = _server()._execute_tool_sync("siem_get_alert", {"alert_id": "x", "include_raw": True})
    assert result["alert"]["raw"]["_id"] == "9f1c2e7a5b"


def test_siem_run_query_rejects_dialect_the_connector_lacks():
    with pytest.raises(ValueError, match="not supported"):
        _server()._execute_tool_sync("siem_run_query", {"dialect": "spl", "query": "index=main"})


def test_tool_reports_unsupported_connector():
    class LegacyOnly:
        def search_security_events(self, query, limit=100):
            return None

    server = SamiGPTMCPServer(siem_client=LegacyOnly())
    with pytest.raises(ValueError, match="not supported by the LegacyOnly connector"):
        server._execute_tool_sync("siem_get_alerts", {})
