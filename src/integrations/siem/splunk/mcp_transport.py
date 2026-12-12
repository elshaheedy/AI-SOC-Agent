"""Run SplunkSIEMClient searches through the Splunk MCP Server instead of REST.

Useful when only the MCP endpoint is exposed (Splunk Cloud with the MCP
Server app, token-scoped access). The query tool is discovered at runtime
from the server's tool list and its input schema, so SamiGPT does not depend
on exact tool or parameter names:

- tool: ``query_tool`` from config, else the first tool whose name looks like
  a search (``run_query``, ``search``, ``spl``) and that takes a query argument
- parameters: the schema property that holds the query (``query``, ``search``,
  ``spl``...), and the time range and row-limit properties when present
"""

from __future__ import annotations

import csv
import io
import re
from typing import Any, Dict, List, Optional

from ....core.errors import IntegrationError
from ....mcp.upstream.client import UpstreamMCPClient

_QUERY_TOOL_HINT = re.compile(r"(run_?query|search|spl|oneshot)", re.IGNORECASE)
_QUERY_PARAMS = ("query", "spl", "search", "search_query", "spl_query", "q")
_EARLIEST_PARAMS = ("earliest_time", "earliest", "start_time", "from")
_LATEST_PARAMS = ("latest_time", "latest", "end_time", "to")
_LIMIT_PARAMS = ("row_limit", "max_results", "limit", "count", "max_count", "rows")


class SplunkMCPTransport:
    name = "mcp"

    def __init__(self, client: UpstreamMCPClient, query_tool: Optional[str] = None) -> None:
        self.client = client
        self.query_tool = query_tool
        self._schema: Optional[Dict[str, Any]] = None

    def _discover(self) -> None:
        if self._schema is not None:
            return
        tools = {t["name"]: t for t in self.client.list_tools()}
        if self.query_tool:
            if self.query_tool not in tools:
                raise IntegrationError(f"Splunk MCP server has no tool {self.query_tool!r}; it offers {sorted(tools)}")
            chosen = tools[self.query_tool]
        else:
            candidates = [t for name, t in tools.items() if _QUERY_TOOL_HINT.search(name) and _param(t, _QUERY_PARAMS)]
            candidates.sort(key=lambda t: (not t["name"].startswith("splunk_"), "run" not in t["name"], t["name"]))
            if not candidates:
                raise IntegrationError(f"No search tool found on the Splunk MCP server; it offers {sorted(tools)}")
            chosen = candidates[0]
        self.query_tool = chosen["name"]
        self._schema = chosen.get("inputSchema") or {}

    def search(self, spl: str, *, earliest: Optional[str], latest: Optional[str], limit: int) -> List[Dict[str, Any]]:
        self._discover()
        tool = {"name": self.query_tool, "inputSchema": self._schema}
        args: Dict[str, Any] = {_param(tool, _QUERY_PARAMS): spl}
        for names, value in ((_EARLIEST_PARAMS, earliest), (_LATEST_PARAMS, latest)):
            key = _param(tool, names)
            if key and value:
                args[key] = value
        limit_key = _param(tool, _LIMIT_PARAMS)
        if limit_key:
            args[limit_key] = int(limit)
        result = self.client.call_tool(self.query_tool, args, idempotent=True)
        return rows_from_result(result.data())[:limit]


def _param(tool: Dict[str, Any], names: tuple) -> Optional[str]:
    properties = ((tool.get("inputSchema") or {}).get("properties") or {})
    for name in names:
        if name in properties:
            return name
    return None


def rows_from_result(data: Any) -> List[Dict[str, Any]]:
    """Accept the shapes MCP search tools return: rows, {results: rows}, JSON lines, or CSV text."""
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if isinstance(data, dict):
        for key in ("results", "rows", "events", "data", "result"):
            value = data.get(key)
            if isinstance(value, list):
                return [r for r in value if isinstance(r, dict)]
            if isinstance(value, dict):
                nested = rows_from_result(value)
                if nested:
                    return nested
        return [data] if data else []
    if isinstance(data, str):
        text = data.strip()
        if not text:
            return []
        import json

        rows = []
        for line in text.splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                rows = []
                break
            if isinstance(item, dict):
                rows.append(item.get("result") if isinstance(item.get("result"), dict) else item)
        if rows:
            return rows
        if "," in text.splitlines()[0]:
            return [dict(r) for r in csv.DictReader(io.StringIO(text))]
        return [{"_raw": text}]
    return []
