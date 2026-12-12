"""The ``connectors`` section of config.json: one list for every integration.

Each entry has an ``id``, a ``kind`` (``siem``, ``mcp_upstream``, ...), a
``vendor`` and vendor-specific settings. Secret fields may be references
(``env:``, ``file:``, ``vault:``, ``local:``); readers here get them resolved.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .secret_refs import resolve_refs


def raw_connectors(config_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Connector entries as stored (secret references unresolved)."""
    from .config_storage import load_raw_config

    value = load_raw_config(config_path).get("connectors")
    return [c for c in value if isinstance(c, dict)] if isinstance(value, list) else []


def load_connectors(config_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Connector entries with secret references resolved."""
    return [resolve_refs(c) for c in raw_connectors(config_path)]


def connectors_of_kind(kind: str, config_path: Optional[str] = None) -> List[Dict[str, Any]]:
    return [c for c in load_connectors(config_path) if c.get("kind") == kind and c.get("enabled", True) is not False]


def get_connector(connector_id: str, config_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    return next((c for c in load_connectors(config_path) if c.get("id") == connector_id), None)
