"""The ``connectors`` section of config.json: one list for every integration.

Each entry has an ``id``, a ``kind``, a ``vendor`` and vendor settings::

    {"connectors": [
      {"id": "splunk-prod", "kind": "siem", "vendor": "splunk", "mode": "rest",
       "base_url": "https://splunk.example:8089", "auth": {"token": "env:SPLUNK_TOKEN"}},
      {"id": "splunk-mcp", "kind": "mcp_upstream", "vendor": "splunk",
       "url": "https://splunk.example:8089/services/mcp", "auth": {"token": "vault:kv/soc#mcp"}},
      {"id": "splunk-cloud", "kind": "siem", "vendor": "splunk", "mode": "mcp", "mcp_connector": "splunk-mcp"}
    ]}

Secret fields may be references (``env:``, ``file:``, ``vault:``, ``local:``);
readers here get them resolved.

Back-compat: the legacy sections (``elastic`` with its ``clusters``,
``thehive``, ``iris``) keep working unchanged. :func:`effective_connectors`
shows them as connectors too, and :func:`migrate_legacy` copies them into the
``connectors`` list (secret references are copied as references) without
removing the legacy sections, so older code paths keep reading them.

CLI::

    python -m src.core.connectors list
    python -m src.core.connectors validate
    python -m src.core.connectors migrate [--dry-run]
"""

from __future__ import annotations

import copy
import json
import re
import sys
from typing import Any, Dict, List, Optional

from .secret_refs import resolve_refs

KINDS = {"siem", "mcp_upstream", "case", "edr", "cti", "itsm"}
VENDORS: Dict[str, set] = {
    "siem": {"elastic", "splunk", "microsoft_defender"},
    "itsm": {"servicenow"},
    "mcp_upstream": {"splunk", "mcp", "elastic", "crowdstrike", "other"},
    "case": {"thehive", "iris", "elastic"},
    "edr": {"elastic_defend"},
    "cti": {"opencti", "local_tip"},
}
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #


def _raw_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    from .config_storage import load_raw_config

    return load_raw_config(config_path) or {}


def raw_connectors(config_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Connector entries as stored (secret references unresolved)."""
    value = _raw_config(config_path).get("connectors")
    return [c for c in value if isinstance(c, dict)] if isinstance(value, list) else []


def load_connectors(config_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Connector entries with secret references resolved."""
    return [resolve_refs(c) for c in raw_connectors(config_path)]


def connectors_of_kind(kind: str, config_path: Optional[str] = None, vendor: Optional[str] = None) -> List[Dict[str, Any]]:
    return [
        c for c in load_connectors(config_path)
        if c.get("kind") == kind and c.get("enabled", True) is not False and (vendor is None or c.get("vendor") == vendor)
    ]


def get_connector(connector_id: str, config_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    return next((c for c in load_connectors(config_path) if c.get("id") == connector_id), None)


# --------------------------------------------------------------------------- #
# Legacy sections as connectors
# --------------------------------------------------------------------------- #


def legacy_connectors(raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Connector views of the legacy sections (unresolved; nothing is written)."""
    out: List[Dict[str, Any]] = []
    elastic = raw.get("elastic") if isinstance(raw.get("elastic"), dict) else {}
    clusters = elastic.get("clusters") if isinstance(elastic.get("clusters"), list) else None
    if clusters:
        for cluster in clusters:
            if isinstance(cluster, dict) and cluster.get("base_url"):
                entry = {k: copy.deepcopy(v) for k, v in cluster.items() if v is not None}
                entry.setdefault("id", _slug(cluster.get("name") or cluster.get("base_url")))
                out.append({**entry, "kind": "siem", "vendor": "elastic", "source": "elastic.clusters"})
    elif elastic.get("base_url"):
        entry = {k: copy.deepcopy(elastic[k]) for k in
                 ("base_url", "kibana_url", "api_key", "username", "password", "timeout_seconds", "verify_ssl")
                 if elastic.get(k) is not None}
        out.append({"id": "elastic", "name": "Elastic", **entry, "kind": "siem", "vendor": "elastic", "source": "elastic"})
    for section, vendor in (("thehive", "thehive"), ("iris", "iris")):
        data = raw.get(section)
        if isinstance(data, dict) and data.get("base_url"):
            entry = {k: copy.deepcopy(v) for k, v in data.items() if v is not None}
            out.append({"id": vendor, "name": vendor.title() if vendor == "thehive" else "IRIS", **entry,
                        "kind": "case", "vendor": vendor, "source": section})
    return out


def effective_connectors(config_path: Optional[str] = None, *, resolve: bool = True) -> List[Dict[str, Any]]:
    """Explicit connectors plus legacy ones whose id is not already taken."""
    raw = _raw_config(config_path)
    explicit = [c for c in raw.get("connectors", []) if isinstance(c, dict)] if isinstance(raw.get("connectors"), list) else []
    taken = {c.get("id") for c in explicit}
    merged = list(explicit) + [c for c in legacy_connectors(raw) if c["id"] not in taken]
    return [resolve_refs(c) for c in merged] if resolve else [copy.deepcopy(c) for c in merged]


def migrate_legacy(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of ``raw`` with legacy sections mirrored into ``connectors``.

    Idempotent: entries already present (same id) are left as they are.
    Legacy sections are kept so existing code paths keep working.
    """
    out = copy.deepcopy(raw)
    connectors = out.get("connectors") if isinstance(out.get("connectors"), list) else []
    taken = {c.get("id") for c in connectors if isinstance(c, dict)}
    added = []
    for entry in legacy_connectors(raw):
        if entry["id"] in taken:
            continue
        entry = dict(entry)
        entry["migrated_from"] = entry.pop("source")
        connectors.append(entry)
        taken.add(entry["id"])
        added.append(entry["id"])
    out["connectors"] = connectors
    out.setdefault("_migrations", {})["connectors_v1"] = {"added": added}
    return out


def _slug(value: Any) -> str:
    text = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value or "connector")).strip("-").lower()
    return (text or "connector")[:63]


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #


def validate_connector(entry: Dict[str, Any], all_ids: Optional[set] = None) -> List[str]:
    """Problems with one connector entry, as analyst-readable sentences."""
    problems: List[str] = []
    cid = entry.get("id")
    if not isinstance(cid, str) or not _ID.match(cid):
        problems.append("id must be 1-63 letters, digits, '.', '_' or '-', starting with a letter or digit")
    kind = entry.get("kind")
    if kind not in KINDS:
        problems.append(f"kind must be one of {sorted(KINDS)}")
        return problems
    vendor = entry.get("vendor")
    if vendor not in VENDORS[kind]:
        problems.append(f"vendor for {kind} must be one of {sorted(VENDORS[kind])}")
    if kind == "mcp_upstream":
        transport = str(entry.get("transport") or "streamable_http").lower()
        if transport in {"streamable_http", "http", "streamable-http"} and not entry.get("url"):
            problems.append("url is required for a streamable_http MCP server")
        elif transport == "stdio" and not entry.get("command"):
            problems.append("command is required for an stdio MCP server")
        elif transport == "sse":
            problems.append("the legacy SSE transport is not supported; use streamable_http")
        read_only = entry.get("read_only_tools")
        if read_only is not None and not (isinstance(read_only, list) and all(isinstance(t, str) for t in read_only)):
            problems.append("read_only_tools must be a list of tool names")
    if kind == "siem" and vendor == "splunk":
        mode = str(entry.get("mode") or "rest").lower()
        if mode == "rest":
            auth = entry.get("auth") if isinstance(entry.get("auth"), dict) else {}
            if not entry.get("base_url"):
                problems.append("base_url is required (the management port, usually https://host:8089)")
            if not (auth.get("token") or entry.get("api_token") or entry.get("token")
                    or (auth.get("username") and auth.get("password"))):
                problems.append("auth.token (or auth.username and auth.password) is required")
        elif mode == "mcp":
            ref = entry.get("mcp_connector")
            if not ref and not isinstance(entry.get("mcp"), dict):
                problems.append("mode mcp needs mcp_connector (an mcp_upstream connector id) or an inline mcp block")
            elif ref and all_ids is not None and ref not in all_ids:
                problems.append(f"mcp_connector {ref!r} does not match any connector id")
        else:
            problems.append("mode must be rest or mcp")
    if kind == "siem" and vendor == "microsoft_defender":
        auth = entry.get("auth") if isinstance(entry.get("auth"), dict) else {}
        for key in ("tenant_id", "client_id", "client_secret"):
            if not (entry.get(key) or auth.get(key)):
                problems.append(f"{key} is required (an Entra ID app registration with SecurityAlert.Read.All)")
    if kind == "itsm" and vendor == "servicenow":
        auth = entry.get("auth") if isinstance(entry.get("auth"), dict) else {}
        if not str(entry.get("instance_url") or "").startswith("https://"):
            problems.append("instance_url is required, e.g. https://yourcompany.service-now.com")
        if not (auth.get("token") or (auth.get("username") and auth.get("password"))
                or (auth.get("client_id") and auth.get("client_secret"))):
            problems.append("auth needs username and password, a token, or an OAuth client_id and client_secret")
        table = str(entry.get("table") or "sn_si_incident")
        if not re.match(r"^[a-z0-9_]{1,80}$", table):
            problems.append("table must be a ServiceNow table name such as incident or sn_si_incident")
    if kind in {"siem", "case"} and vendor in {"elastic", "thehive", "iris"} and not entry.get("base_url"):
        problems.append("base_url is required")
    return problems


def validate_all(entries: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    ids = [e.get("id") for e in entries]
    all_ids = set(ids)
    report: Dict[str, List[str]] = {}
    for index, entry in enumerate(entries):
        key = str(entry.get("id") or f"#{index}")
        problems = validate_connector(entry, all_ids)
        if entry.get("id") and ids.count(entry.get("id")) > 1:
            problems.append("id is used by more than one connector")
        if problems:
            report[key] = problems
    return report


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _main(argv: List[str]) -> int:
    from .config_storage import load_raw_config, save_raw_config
    from .secrets import mask_mapping

    command = argv[0] if argv else "list"
    if command == "list":
        for entry in effective_connectors(resolve=False):
            print(json.dumps(mask_mapping(entry), sort_keys=True))
        return 0
    if command == "validate":
        report = validate_all(raw_connectors())
        for cid, problems in report.items():
            for problem in problems:
                print(f"{cid}: {problem}")
        print("ok" if not report else f"{len(report)} connector(s) need fixing")
        return 1 if report else 0
    if command == "migrate":
        raw = load_raw_config()
        migrated = migrate_legacy(raw)
        added = migrated["_migrations"]["connectors_v1"]["added"]
        if "--dry-run" in argv:
            print(f"Would add: {', '.join(added) or 'nothing'}")
            return 0
        if not added:
            print("Nothing to migrate")
            return 0
        save_raw_config(migrated)
        print(f"Added connectors: {', '.join(added)} (legacy sections kept)")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(_main(sys.argv[1:]))
