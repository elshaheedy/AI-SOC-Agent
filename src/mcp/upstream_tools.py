"""Register tools from upstream MCP connectors on the SamiGPT MCP server.

Discovery is failure-tolerant: an unreachable upstream is logged and shows
up in ``upstream_mcp_status``; the rest of the server starts normally.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from ..core.logging import get_logger

logger = get_logger("sami.mcp.upstream_tools")

STATUS_TOOL = "upstream_mcp_status"


def register(server: Any, broker: Optional[Any] = None) -> int:
    """Add every upstream tool plus ``upstream_mcp_status``. Returns the upstream tool count."""
    from .cluster_context import get_elastic_cluster_id, get_session_id
    from .upstream.broker import UPSTREAM_META, get_broker

    try:
        broker = broker or get_broker()
    except Exception as exc:  # bad config must not break startup
        logger.error("Upstream MCP connectors not loaded: %s", exc)
        return 0
    if not broker.status():
        return 0
    broker.refresh()

    handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = getattr(server, "_tool_handlers", None) or {}
    server._tool_handlers = handlers

    for name in [n for n, d in server.tools.items() if isinstance(d, dict) and UPSTREAM_META in (d.get("_meta") or {})]:
        server.tools.pop(name, None)
        handlers.pop(name, None)

    count = 0
    for definition in broker.tool_definitions():
        name = definition["name"]
        if name in server.tools:  # never shadow a native tool
            logger.warning("Upstream tool %s skipped: name already used by a native tool", name)
            continue
        server.tools[name] = definition

        def _handler(args: Dict[str, Any], _name: str = name) -> Any:
            args = dict(args or {})
            rationale = str(args.pop("_rationale", "") or "")
            return broker.call(_name, args, session_id=get_session_id(), cluster_id=get_elastic_cluster_id(),
                               rationale=rationale)

        handlers[name] = _handler
        count += 1

    server.tools[STATUS_TOOL] = {
        "name": STATUS_TOOL,
        "description": "Show each upstream MCP connector (for example the Splunk MCP Server): reachable or not, "
                       "its tools, and the last error. Set refresh to re-list tools.",
        "inputSchema": {"type": "object", "properties": {"refresh": {"type": "boolean", "default": False}}},
    }

    def _status(args: Dict[str, Any]) -> Any:
        if (args or {}).get("refresh"):
            register(server, broker)
        return broker.status()

    handlers[STATUS_TOOL] = _status
    logger.info("Registered %d upstream MCP tools", count)
    return count
