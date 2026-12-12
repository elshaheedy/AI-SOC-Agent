"""Connector Hub API: list, test, save connectors and preview alert normalization.

- ``GET  /api/connectors``            connectors (secrets masked, references shown) and problems
- ``GET  /api/connectors/templates``  starting points for the Add form
- ``POST /api/connectors/test``       Test Connection and Schema Check for a draft or saved entry
- ``PUT  /api/connectors/{id}``       save an entry (masked secrets keep the stored value)
- ``DELETE /api/connectors/{id}``     remove an entry
- ``POST /api/normalize/preview``     paste a sample alert, see the normalized result

A test never saves anything. Upstream data shown here is display-only.
"""

from __future__ import annotations

import asyncio
import copy
import json
import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ...core.config_storage import load_raw_config, save_raw_config
from ...core.connectors import effective_connectors, raw_connectors, validate_all, validate_connector
from ...core.logging import get_logger
from ...core.resilience import deadline, interactive
from ...core.secret_refs import is_ref, resolve_refs
from ...core.secrets import is_masked_secret, mask_secret, merge_secrets
from ...core.secrets import _SECRET_KEYS  # noqa: PLC2701 - shared list of secret field names

logger = get_logger("sami.web.connectors")

router = APIRouter(tags=["connectors"])

TEST_BUDGET_SECONDS = 25.0
MAX_SAMPLE_BYTES = 512 * 1024

TEMPLATES: List[Dict[str, Any]] = [
    {
        "template": "splunk_rest",
        "label": "Splunk (REST API)",
        "help": "Management port 8089. Use a Splunk authentication token with search access; "
                "ES notable updates also need the edit_notable_events capability.",
        "entry": {"id": "splunk", "kind": "siem", "vendor": "splunk", "mode": "rest",
                  "base_url": "https://splunk.example.com:8089", "auth": {"token": "env:SPLUNK_TOKEN"},
                  "verify_ssl": True, "indexes": "main", "alerts_search": "`notable`", "timeout_seconds": 30},
    },
    {
        "template": "splunk_mcp_server",
        "label": "Splunk MCP Server",
        "help": "The Splunk MCP Server app serves /services/mcp on port 8089. Use the encrypted MCP token "
                "from the app (not a REST token); the role needs mcp_tool_execute. List read-only tools to "
                "let them run without approval.",
        "entry": {"id": "splunk-mcp", "kind": "mcp_upstream", "vendor": "splunk", "transport": "streamable_http",
                  "url": "https://splunk.example.com:8089/services/mcp", "auth": {"token": "env:SPLUNK_MCP_TOKEN"},
                  "verify_ssl": True, "read_only_tools": []},
    },
    {
        "template": "splunk_via_mcp",
        "label": "Splunk alerts through the MCP Server",
        "help": "Search notables and run SPL through an existing Splunk MCP Server connector, when REST is "
                "not reachable. Updating notables still needs REST.",
        "entry": {"id": "splunk-cloud", "kind": "siem", "vendor": "splunk", "mode": "mcp",
                  "mcp_connector": "splunk-mcp", "alerts_search": "`notable`"},
    },
    {
        "template": "mcp_stdio",
        "label": "Any MCP server (local command)",
        "help": "Starts the server as a local process speaking MCP over stdio.",
        "entry": {"id": "my-mcp", "kind": "mcp_upstream", "vendor": "mcp", "transport": "stdio",
                  "command": "npx", "args": ["-y", "some-mcp-server"], "env": {}, "read_only_tools": []},
    },
    {
        "template": "microsoft_defender",
        "label": "Microsoft Defender XDR",
        "help": "An Entra ID app registration with application permissions SecurityAlert.Read.All and "
                "ThreatHunting.Read.All (admin consent). Add SecurityAlert.ReadWrite.All and set write_back "
                "to send analyst verdicts back as Defender classifications.",
        "entry": {"id": "defender", "kind": "siem", "vendor": "microsoft_defender",
                  "tenant_id": "00000000-0000-0000-0000-000000000000",
                  "auth": {"client_id": "env:DEFENDER_CLIENT_ID", "client_secret": "env:DEFENDER_CLIENT_SECRET"},
                  "service_sources": [], "write_back": False, "intake": True, "timeout_seconds": 30},
    },
    {
        "template": "servicenow",
        "label": "ServiceNow",
        "help": "Opens a ticket for each true positive and adds the analyst's final verdict as a work note. "
                "Use table sn_si_incident (Security Incident Response) or incident. The integration user "
                "needs create and write on that table.",
        "entry": {"id": "servicenow", "kind": "itsm", "vendor": "servicenow",
                  "instance_url": "https://yourcompany.service-now.com", "table": "sn_si_incident",
                  "auth": {"username": "samigpt.integration", "password": "env:SERVICENOW_PASSWORD"},
                  "assignment_group": "", "create_on": "agent_true_positive", "resolve_on_false_positive": False},
    },
    {
        "template": "elastic",
        "hidden": True,  # still supported; not offered while the focus is Splunk and Defender
        "label": "Elastic Security",
        "help": "Elasticsearch URL (9200) and an API key that can read .alerts-security.*",
        "entry": {"id": "elastic-prod", "kind": "siem", "vendor": "elastic",
                  "base_url": "https://elastic.example.com:9200", "api_key": "env:ELASTIC_API_KEY", "verify_ssl": True},
    },
]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def mask_entry(data: Any) -> Any:
    """Mask secret values but keep references (env:..., vault:...) readable."""
    if isinstance(data, dict):
        out = {}
        for key, value in data.items():
            if isinstance(value, str) and key.lower() in _SECRET_KEYS and not is_ref(value):
                out[key] = mask_secret(value)
            else:
                out[key] = mask_entry(value)
        return out
    if isinstance(data, list):
        return [mask_entry(v) for v in data]
    return data


def _stored(connector_id: Optional[str]) -> Dict[str, Any]:
    if not connector_id:
        return {}
    return next((c for c in effective_connectors(resolve=False) if c.get("id") == connector_id), {})


def _merge_with_stored(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Masked or blank secrets in a submitted entry fall back to the stored ones."""
    return merge_secrets(entry, _stored(entry.get("id")))


def _unresolved_secrets(data: Any, path: str = "") -> List[str]:
    found: List[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            here = f"{path}.{key}" if path else key
            if isinstance(value, str) and key.lower() in _SECRET_KEYS and value and is_masked_secret(value):
                found.append(here)
            else:
                found += _unresolved_secrets(value, here)
    return found


def _step(name: str, ok: bool, detail: str = "", started: Optional[float] = None, skipped: bool = False) -> Dict[str, Any]:
    return {"name": name, "ok": ok, "detail": detail, "skipped": skipped,
            "latency_ms": None if started is None else round((time.monotonic() - started) * 1000, 1)}


def _reload_runtime() -> None:
    from ...mcp.upstream.broker import reset_broker

    reset_broker()
    try:
        from ...mcp.supervisor import get_supervisor

        supervisor = get_supervisor()
        if supervisor.is_running:
            supervisor.restart()
    except Exception as exc:
        logger.warning("MCP reload after connector change failed: %s", exc)


# --------------------------------------------------------------------------- #
# Test Connection and Schema Check
# --------------------------------------------------------------------------- #


def run_connector_test(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Synchronous test of one resolved connector entry. Never raises."""
    kind, vendor = entry.get("kind"), entry.get("vendor")
    result: Dict[str, Any] = {"connector": entry.get("id"), "kind": kind, "vendor": vendor, "steps": [], "warnings": []}
    try:
        with deadline(TEST_BUDGET_SECONDS), interactive():
            if kind == "mcp_upstream":
                _test_mcp_upstream(entry, result)
            elif kind == "siem" and vendor == "splunk":
                _test_health(_build_splunk(entry), result)
            elif kind == "siem" and vendor == "elastic":
                _test_health(_build_elastic(entry), result)
            elif kind == "siem" and vendor == "microsoft_defender":
                from ...integrations.siem.microsoft_defender import DefenderXDRClient

                _test_health(DefenderXDRClient.from_settings(entry), result)
            elif kind == "itsm" and vendor == "servicenow":
                from ...integrations.itsm.servicenow import ServiceNowClient

                _test_health(ServiceNowClient.from_settings(entry), result)
            else:
                result["steps"].append(_step("supported connector", False, f"No test for {kind}/{vendor} yet"))
    except Exception as exc:  # report, never 500
        logger.info("Connector test for %s failed: %s", entry.get("id"), exc)
        result["steps"].append(_step("connect", False, str(exc)[:500]))
    steps = result["steps"]
    result["ok"] = bool(steps) and all(s["ok"] or s["skipped"] for s in steps)
    return result


def _build_splunk(entry: Dict[str, Any]):
    from ...core.connectors import load_connectors
    from ...mcp.factory import build_splunk_client

    return build_splunk_client(entry, load_connectors())


def _build_elastic(entry: Dict[str, Any]):
    from ...core.elastic_clusters import client_for_cluster, registry_from_section

    registry = registry_from_section({"clusters": [entry], "default_cluster_id": entry.get("id")})
    return client_for_cluster(registry.clusters[0])


def _test_health(client: Any, result: Dict[str, Any]) -> None:
    health = client.probe().to_dict()
    for step in health.get("steps", []):
        result["steps"].append({"name": step["name"], "ok": step["ok"], "detail": step.get("detail", ""),
                                "skipped": step.get("skipped", False), "latency_ms": step.get("latency_ms")})
    result["warnings"] += health.get("warnings") or []
    result["version"] = health.get("version")
    result["auth_user"] = health.get("auth_user")
    result["schema"] = health.get("extra") or {}


def _test_mcp_upstream(entry: Dict[str, Any], result: Dict[str, Any]) -> None:
    from ...mcp.upstream.broker import UpstreamConnector
    from ...mcp.upstream.client import build_client

    started = time.monotonic()
    client = build_client(entry)
    try:
        info = client.initialize()
        server = info.get("serverInfo") or {}
        result["steps"].append(_step("connect and initialize", True,
                                     f"{server.get('name', 'MCP server')} {server.get('version', '')}".strip(), started))
        result["version"] = server.get("version")
        started = time.monotonic()
        tools = client.list_tools()
        result["steps"].append(_step("list tools", bool(tools), f"{len(tools)} tools" if tools else "server offers no tools",
                                     started))
        read_only = entry.get("read_only_tools")
        connector = UpstreamConnector(id=str(entry.get("id")), client=client,
                                      read_only_tools=set(read_only) if isinstance(read_only, list) and read_only else None,
                                      tools={t["name"]: t for t in tools})
        listed = [{"name": t["name"], "read_only": connector.is_read_only(t["name"]),
                   "description": str(t.get("description") or "")[:200]} for t in tools]
        result["schema"] = {"tools": listed}
        gated = [t["name"] for t in listed if not t["read_only"]]
        if gated:
            result["warnings"].append(f"{len(gated)} tool(s) will wait for analyst approval: {', '.join(gated[:8])}"
                                      + ("..." if len(gated) > 8 else ""))
        unknown = sorted(set(read_only or []) - {t["name"] for t in tools}) if isinstance(read_only, list) else []
        if unknown:
            result["warnings"].append(f"read_only_tools lists tools the server does not offer: {', '.join(unknown)}")
        if entry.get("vendor") == "splunk":
            from ...integrations.siem.splunk.mcp_transport import SplunkMCPTransport

            started = time.monotonic()
            transport = SplunkMCPTransport(client)
            try:
                rows = transport.search("| makeresults | eval sami_check=1", earliest=None, latest=None, limit=1)
                result["steps"].append(_step("run SPL through MCP", bool(rows),
                                             f"via {transport.query_tool}" if rows else "search returned no rows",
                                             started))
            except Exception as exc:
                result["steps"].append(_step("run SPL through MCP", False, str(exc)[:300], started))
    finally:
        client.close()


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #


class ConnectorTest(BaseModel):
    id: Optional[str] = None
    connector: Optional[Dict[str, Any]] = None


class PreviewRequest(BaseModel):
    sample: str = Field(min_length=1)
    mapping: Optional[str] = None


@router.get("/api/connectors")
async def list_connectors():
    entries = effective_connectors(resolve=False)
    problems = validate_all(raw_connectors())
    return {
        "success": True,
        "connectors": [
            {**mask_entry(e), "problems": problems.get(str(e.get("id")), []),
             "legacy": bool(e.get("source"))}
            for e in entries
        ],
    }


@router.get("/api/connectors/templates")
async def connector_templates():
    return {"success": True, "templates": [t for t in TEMPLATES if not t.get("hidden")]}


@router.post("/api/connectors/test")
async def test_connector(body: ConnectorTest):
    if body.connector is not None:
        entry = _merge_with_stored(copy.deepcopy(body.connector))
    elif body.id:
        entry = _stored(body.id)
        if not entry:
            raise HTTPException(status_code=404, detail=f"No connector {body.id!r}")
    else:
        raise HTTPException(status_code=400, detail="Send a connector or an id")
    entry = {k: v for k, v in entry.items() if k not in {"problems", "legacy", "source"}}
    problems = validate_connector(entry, {c.get("id") for c in effective_connectors(resolve=False)} | {entry.get("id")})
    if problems:
        return {"success": True, "ok": False, "connector": entry.get("id"),
                "steps": [_step("check settings", False, p) for p in problems], "warnings": []}
    resolved = resolve_refs(entry)
    missing = _unresolved_secrets(resolved)
    if missing:
        return {"success": True, "ok": False, "connector": entry.get("id"),
                "steps": [_step("read secrets", False, f"No value for {', '.join(missing)}")], "warnings": []}
    result = await asyncio.to_thread(run_connector_test, resolved)
    return {"success": True, **result}


@router.put("/api/connectors/{connector_id}")
async def save_connector(connector_id: str, body: Dict[str, Any]):
    entry = {k: v for k, v in (body or {}).items() if k not in {"problems", "legacy", "source"}}
    entry["id"] = connector_id
    raw = load_raw_config()
    existing = [c for c in raw.get("connectors", []) if isinstance(c, dict)] if isinstance(raw.get("connectors"), list) else []
    previous = next((c for c in existing if c.get("id") == connector_id), None) or _stored(connector_id)
    merged = merge_secrets(entry, previous or {})
    ids = {c.get("id") for c in existing} | {connector_id}
    problems = validate_connector(merged, ids)
    if problems:
        raise HTTPException(status_code=400, detail="; ".join(problems))
    if _unresolved_secrets(merged):
        raise HTTPException(status_code=400, detail="Enter the secret, or a reference such as env:NAME")
    replaced = False
    for index, item in enumerate(existing):
        if item.get("id") == connector_id:
            existing[index] = merged
            replaced = True
    if not replaced:
        existing.append(merged)
    raw["connectors"] = existing
    save_raw_config(raw)
    _reload_runtime()
    logger.info("Connector %s saved (%s/%s)", connector_id, merged.get("kind"), merged.get("vendor"))
    return {"success": True, "connector": mask_entry(merged)}


@router.delete("/api/connectors/{connector_id}")
async def delete_connector(connector_id: str):
    raw = load_raw_config()
    existing = raw.get("connectors") if isinstance(raw.get("connectors"), list) else []
    kept = [c for c in existing if not (isinstance(c, dict) and c.get("id") == connector_id)]
    if len(kept) == len(existing):
        raise HTTPException(status_code=404, detail=f"No saved connector {connector_id!r} (legacy sections are edited on their own pages)")
    raw["connectors"] = kept
    save_raw_config(raw)
    _reload_runtime()
    return {"success": True}


@router.post("/api/normalize/preview")
async def normalize_preview(body: PreviewRequest):
    from ...normalize.engine import MappingError, default_normalizer
    from ...normalize.extract import extract_from_text

    text = body.sample
    if len(text.encode("utf-8", "replace")) > MAX_SAMPLE_BYTES:
        raise HTTPException(status_code=413, detail="Sample is larger than 512 KB")
    normalizer = default_normalizer()
    samples = _parse_samples(text)
    if not samples:
        entities = extract_from_text(text, source="pasted text")
        return {"success": True, "format": "text", "mappings": normalizer.mapping_ids, "results": [],
                "text_entities": [e.to_dict() for e in entities],
                "message": "Not JSON. These are the entities found in the text."}
    results = []
    for sample in samples[:20]:
        try:
            alert = normalizer.normalize(sample, body.mapping or None)
            results.append({"ok": True, "alert": alert.to_dict(include_raw=False)})
        except MappingError as exc:
            results.append({"ok": False, "error": str(exc)})
    return {"success": True, "format": "json", "count": len(samples), "shown": len(results),
            "mappings": normalizer.mapping_ids, "results": results}


def _parse_samples(text: str) -> List[Dict[str, Any]]:
    stripped = text.strip()
    try:
        data = json.loads(stripped)
    except ValueError:
        data = None
        rows = []
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError:
                return []
            rows.append(item)
        data = rows
    if isinstance(data, dict):
        for key in ("hits", "results", "alerts", "data"):
            inner = data.get(key)
            if isinstance(inner, dict) and isinstance(inner.get("hits"), list):
                inner = inner["hits"]
            if isinstance(inner, list) and inner and all(isinstance(i, dict) for i in inner):
                return inner
        return [data]
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    return []
