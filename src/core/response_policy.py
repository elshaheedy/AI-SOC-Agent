"""Response policy: does the agent only give verdicts, or may it request actions?

``verdict_only`` (the default) means the agent investigates and returns a
True positive / False positive verdict with recommendations. It never runs,
or even files for approval, actions that change a host, a user, an email or
the network (isolation, kill process, disable user, block indicator...).
Those tools are hidden from the model, refused if called anyway, refused when
filed as approval requests, and refused again at approval time.

``approval`` restores the earlier behaviour: such actions are filed under
Requests and run only after an analyst approves them.

Set with ``response.mode`` in config, or ``SAMIGPT_RESPONSE_MODE``.
"""

from __future__ import annotations

import os
from typing import Dict, FrozenSet, Iterable, List

VERDICT_ONLY = "verdict_only"
APPROVAL = "approval"
MODES = (VERDICT_ONLY, APPROVAL)
DEFAULT_MODE = VERDICT_ONLY

# Approval-queue action types that change something outside SamiGPT's own
# records. Verdict-only mode never files or executes these.
RESPONSE_ACTION_TYPES: FrozenSet[str] = frozenset({
    "isolate_endpoint",
    "release_isolation",
    "kill_process",
    "collect_forensics",
    "block_indicator",
    "disable_user",
    "reset_credentials",
    "contain_email",
})

# MCP tools that perform those actions directly.
RESPONSE_TOOLS: FrozenSet[str] = frozenset({
    "isolate_endpoint",
    "release_endpoint_isolation",
    "kill_process_on_endpoint",
    "collect_forensic_artifacts",
})

VERDICT_ONLY_MESSAGE = (
    "This SamiGPT is in verdict-only mode: the agent gives a verdict and "
    "recommendations, and does not isolate, remediate or contain. Put the "
    "recommended action in the verdict for the analyst's team instead."
)


class ResponseActionBlocked(ValueError):
    """Raised when verdict-only mode refuses a response action."""


def current_mode() -> str:
    env = (os.environ.get("SAMIGPT_RESPONSE_MODE") or "").strip().lower()
    if env in MODES:
        return env
    try:
        from .config_storage import get_section

        mode = str((get_section("response", {}) or {}).get("mode") or "").strip().lower()
    except Exception:  # config unreadable: stay on the safe side
        mode = ""
    return mode if mode in MODES else DEFAULT_MODE


def verdict_only() -> bool:
    return current_mode() == VERDICT_ONLY


def is_response_action(action_type: str) -> bool:
    return action_type in RESPONSE_ACTION_TYPES


def is_response_tool(tool_name: str) -> bool:
    return tool_name in RESPONSE_TOOLS


def check_action(action_type: str) -> None:
    """Raise :class:`ResponseActionBlocked` if verdict-only mode forbids it."""
    if verdict_only() and is_response_action(action_type):
        raise ResponseActionBlocked(VERDICT_ONLY_MESSAGE)


def check_tool(tool_name: str) -> None:
    if verdict_only() and is_response_tool(tool_name):
        raise ResponseActionBlocked(VERDICT_ONLY_MESSAGE)


def allowed_action_types(action_types: Iterable[str]) -> List[str]:
    if not verdict_only():
        return list(action_types)
    return [a for a in action_types if a not in RESPONSE_ACTION_TYPES]


def filter_tools(tools: Dict[str, object]) -> Dict[str, object]:
    if not verdict_only():
        return tools
    return {name: spec for name, spec in tools.items() if name not in RESPONSE_TOOLS}


def describe() -> Dict[str, object]:
    mode = current_mode()
    return {
        "mode": mode,
        "verdict_only": mode == VERDICT_ONLY,
        "blocked_actions": sorted(RESPONSE_ACTION_TYPES) if mode == VERDICT_ONLY else [],
        "blocked_tools": sorted(RESPONSE_TOOLS) if mode == VERDICT_ONLY else [],
        "message": VERDICT_ONLY_MESSAGE if mode == VERDICT_ONLY else "",
    }


def apply_to_tool_defs(tools: Dict[str, object]) -> Dict[str, object]:
    """Hide response tools and strip response actions from approval-tool enums.

    Works on MCP tool definitions (``{"name", "description", "inputSchema"}``)
    and returns a new dict; the caller's definitions are not modified.
    """
    if not verdict_only():
        return tools
    visible: Dict[str, object] = {}
    for name, spec in tools.items():
        if name in RESPONSE_TOOLS:
            continue
        if isinstance(spec, dict):
            schema = spec.get("inputSchema") or {}
            action = (schema.get("properties") or {}).get("action_type") if isinstance(schema, dict) else None
            if isinstance(action, dict) and isinstance(action.get("enum"), list):
                action = dict(action, enum=[a for a in action["enum"] if a not in RESPONSE_ACTION_TYPES])
                schema = dict(schema, properties=dict(schema["properties"], action_type=action))
                spec = dict(spec, inputSchema=schema)
        visible[name] = spec
    return visible
