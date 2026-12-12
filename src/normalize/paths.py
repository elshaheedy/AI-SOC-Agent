"""Field lookup that works on nested JSON, dotted keys, and arrays alike.

Real alert payloads mix all three: Kibana 8 stores ``"kibana.alert.rule.name"``
as one flat key next to a nested ``"host": {"name": ...}`` object, legacy
signals nest everything under ``signal``, and Splunk returns multivalue
fields as lists. :func:`get_values` resolves ``"host.name"`` against any of
those shapes and, like Elasticsearch, flattens through arrays.
"""

from __future__ import annotations

from typing import Any, Iterator, List, Set, Tuple

_MAX_DEPTH = 32


def get_values(obj: Any, path: str) -> List[Any]:
    """All leaf values at ``path`` (dotted), descending through lists. Never raises."""
    if not path:
        return []
    out: List[Any] = []
    _collect(obj, path.split("."), out, 0)
    return [v for v in out if v is not None and v != "" and v != [] and v != {}]


def get_first(obj: Any, path: str) -> Any:
    values = get_values(obj, path)
    return values[0] if values else None


def _collect(node: Any, parts: List[str], out: List[Any], depth: int) -> None:
    if depth > _MAX_DEPTH:
        return
    if isinstance(node, list):
        for item in node:
            _collect(item, parts, out, depth + 1)
        return
    if not parts:
        out.append(node)
        return
    if not isinstance(node, dict):
        return
    # Try the longest dotted key first ("kibana.alert.rule.name"), then shorter
    # prefixes, so flat and nested spellings of the same field both resolve.
    matched = False
    for size in range(len(parts), 0, -1):
        key = ".".join(parts[:size])
        if key in node:
            matched = True
            _collect(node[key], parts[size:], out, depth + 1)
    if not matched:
        return


def iter_leaf_paths(obj: Any, prefix: str = "", depth: int = 0) -> Iterator[Tuple[str, Any]]:
    """Yield ``(dotted_path, value)`` for every scalar leaf; list indexes are dropped."""
    if depth > _MAX_DEPTH:
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            yield from iter_leaf_paths(value, path, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            yield from iter_leaf_paths(item, prefix, depth + 1)
    else:
        if prefix:
            yield prefix, obj


def leaf_paths(obj: Any) -> Set[str]:
    return {path for path, _ in iter_leaf_paths(obj)}
