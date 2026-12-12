"""Mapping engine: raw vendor alert -> :class:`NormalizedAlert`.

Mappings are YAML files in ``src/normalize/mappings/`` (built in) and in the
folder named by ``SAMIGPT_MAPPINGS_DIR`` (overrides and additions; a file
with the same ``id`` replaces the built-in one). Each mapping says how to
recognise its payloads and, for every target field, which source paths to
try in order.

The pipeline never raises on bad input and never invents a timestamp: a
missing or unparseable time is reported as ``time_quality="missing"``.
"""

from __future__ import annotations

import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import yaml

from ..api.siem import AlertStatus, Severity
from ..core.logging import get_logger
from .extract import coerce_entity, dedupe, extract_from_text, extract_mitre
from .model import Entity, MitreRef, NormalizedAlert, ParseReport, RuleRef
from .paths import get_values, leaf_paths
from .transforms import TRANSFORMS, risk_to_severity_id, severity_from_id, number

logger = get_logger("sami.normalize")

BUILTIN_DIR = Path(__file__).resolve().parent / "mappings"
CORE_FIELDS = ("id", "time", "title", "severity")
_ENVELOPES = ("result", "_source")  # Splunk export rows, raw Elasticsearch hits


class MappingError(ValueError):
    pass


@dataclass
class FieldRule:
    paths: List[str]
    transform: Optional[str] = None

    @classmethod
    def parse(cls, spec: Any, name: str) -> "FieldRule":
        if isinstance(spec, str):
            return cls([spec])
        if isinstance(spec, list):
            return cls([str(p) for p in spec])
        if isinstance(spec, dict):
            paths = spec.get("paths") or ([spec["path"]] if spec.get("path") else [])
            transform = spec.get("transform")
            if transform and transform not in TRANSFORMS and transform not in _EXTRA_TRANSFORMS:
                raise MappingError(f"field {name}: unknown transform {transform!r}")
            return cls([str(p) for p in paths], transform)
        raise MappingError(f"field {name}: expected a path, a list of paths, or a mapping")


@dataclass
class EntityRule:
    kind: str
    path: str
    role: Optional[str] = None


@dataclass
class Mapping:
    id: str
    vendor: str
    source: str
    priority: int
    detect_any: List[str]
    detect_all: List[str]
    fields: Dict[str, FieldRule]
    entities: List[EntityRule]
    text_fields: List[str]
    defaults: Dict[str, Any] = field(default_factory=dict)
    deep_search: bool = False
    origin: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any], origin: str = "") -> "Mapping":
        if not isinstance(data, dict) or not data.get("id"):
            raise MappingError(f"{origin}: a mapping needs an id")
        detect = data.get("detect") or {}
        fields = {name: FieldRule.parse(spec, name) for name, spec in (data.get("fields") or {}).items()}
        entities: List[EntityRule] = []
        for kind, specs in (data.get("entities") or {}).items():
            for spec in specs or []:
                if isinstance(spec, str):
                    entities.append(EntityRule(kind, spec))
                elif isinstance(spec, dict) and spec.get("path"):
                    entities.append(EntityRule(kind, str(spec["path"]), spec.get("role")))
                else:
                    raise MappingError(f"{data['id']}: bad entity rule under {kind}")
        return cls(
            id=str(data["id"]),
            vendor=str(data.get("vendor", "unknown")),
            source=str(data.get("source", data["id"])),
            priority=int(data.get("priority", 50)),
            detect_any=[str(p) for p in detect.get("any_of", [])],
            detect_all=[str(p) for p in detect.get("all_of", [])],
            fields=fields,
            entities=entities,
            text_fields=[str(p) for p in data.get("text_fields", [])],
            defaults=dict(data.get("defaults") or {}),
            deep_search=bool(data.get("deep_search", False)),
            origin=origin,
        )

    def matches(self, raw: Dict[str, Any]) -> Optional[str]:
        """The path that identified this payload, or ``None``."""
        if self.detect_all and not all(get_values(raw, p) for p in self.detect_all):
            return None
        for path in self.detect_any:
            if get_values(raw, path):
                return path
        if self.detect_all:
            return self.detect_all[0]
        return None


def _risk(value: Any) -> Optional[int]:
    score = number(value)
    return risk_to_severity_id(score) if score is not None else None


_EXTRA_TRANSFORMS: Dict[str, Callable[[Any], Any]] = {"risk_severity": _risk}


def _transform(name: Optional[str]) -> Callable[[Any], Any]:
    if not name:
        return TRANSFORMS["text"]
    return TRANSFORMS.get(name) or _EXTRA_TRANSFORMS[name]


class Normalizer:
    """Loads mappings and normalizes raw alerts. Thread-safe; cheap to share."""

    def __init__(self, mappings: Iterable[Mapping]) -> None:
        self._mappings: Dict[str, Mapping] = {}
        for mapping in mappings:
            self._mappings[mapping.id] = mapping
        self._ordered = sorted(self._mappings.values(), key=lambda m: -m.priority)

    # -- loading ----------------------------------------------------------- #

    @classmethod
    def from_dirs(cls, *dirs: Path) -> "Normalizer":
        found: Dict[str, Mapping] = {}
        for folder in dirs:
            if not folder or not Path(folder).is_dir():
                continue
            for file in sorted(Path(folder).glob("*.y*ml")):
                try:
                    data = yaml.safe_load(file.read_text(encoding="utf-8"))
                    mapping = Mapping.from_dict(data, origin=str(file))
                except (yaml.YAMLError, MappingError, OSError) as exc:
                    logger.error("Skipping alert mapping %s: %s", file, exc)
                    continue
                found[mapping.id] = mapping
        return cls(found.values())

    @property
    def mapping_ids(self) -> List[str]:
        return [m.id for m in self._ordered]

    def get_mapping(self, mapping_id: str) -> Optional[Mapping]:
        return self._mappings.get(mapping_id)

    def with_mapping(self, mapping: Mapping) -> "Normalizer":
        """A copy with one mapping added or replaced (used by the preview UI)."""
        return Normalizer([*self._mappings.values(), mapping])

    # -- detection --------------------------------------------------------- #

    def detect(self, raw: Dict[str, Any]) -> Tuple[Mapping, str]:
        for mapping in self._ordered:
            hit = mapping.matches(raw)
            if hit:
                return mapping, hit
        generic = self._mappings.get("generic")
        if generic is None:
            raise MappingError("No mapping matched and no 'generic' mapping is loaded")
        return generic, "fallback"

    # -- normalization ----------------------------------------------------- #

    def normalize(self, raw: Any, mapping_id: Optional[str] = None) -> NormalizedAlert:
        payload = _unwrap(raw)
        if mapping_id:
            mapping = self._mappings.get(mapping_id)
            if mapping is None:
                raise MappingError(f"Unknown mapping {mapping_id!r}")
            detected_by = "explicit"
        else:
            mapping, detected_by = self.detect(payload)

        report = ParseReport(mapping_id=mapping.id, detected_by=detected_by)
        used_paths: set = set()
        all_leaves = sorted(leaf_paths(payload), key=lambda p: (p.count("."), p)) if mapping.deep_search else []

        def lookup(path: str) -> List[Any]:
            values = get_values(payload, path)
            if values or not mapping.deep_search:
                return values
            # Generic payloads nest fields under vendor-specific wrappers
            # ("alert.name", "data.event.src_ip"): match on the path suffix,
            # shallowest first.
            suffix = "." + path
            for leaf in all_leaves:
                if leaf.endswith(suffix):
                    found = get_values(payload, leaf)
                    if found:
                        return found
            return []

        def pick(name: str) -> Any:
            rule = mapping.fields.get(name)
            if rule is None:
                return None
            convert = _transform(rule.transform)
            for index, path in enumerate(rule.paths):
                for value in lookup(path):
                    try:
                        converted = convert(value)
                    except Exception:  # a transform bug must not drop the alert
                        converted = None
                    if converted is None:
                        if rule.transform:
                            report.warnings.append(f"{name}: could not convert {path}={_short(value)}")
                        continue
                    used_paths.add(path)
                    report.mapped[name] = path
                    if index > 0:
                        report.fallbacks[name] = f"path #{index + 1} ({path})"
                    return converted
            return None

        def pick_all(name: str) -> List[Any]:
            rule = mapping.fields.get(name)
            if rule is None:
                return []
            convert = _transform(rule.transform)
            values: List[Any] = []
            for path in rule.paths:
                for value in lookup(path):
                    try:
                        converted = convert(value)
                    except Exception:
                        converted = None
                    if converted is not None and converted not in values:
                        values.append(converted)
                        used_paths.add(path)
            if values:
                report.mapped[name] = ",".join(p for p in rule.paths if p in used_paths)
            return values

        alert_id = pick("id")
        time = pick("time")
        title = pick("title")
        description = pick("description")
        sev_id = pick("severity")
        risk = pick("risk_score")
        if sev_id is None and risk is not None:
            sev_id = risk_to_severity_id(float(risk)) if isinstance(risk, (int, float)) else None
            if sev_id is not None:
                report.fallbacks["severity"] = "derived from risk_score"
        status_value = pick("status")

        text_blob = " ".join(
            str(v) for path in mapping.text_fields for v in lookup(path) if not isinstance(v, (dict, list))
        )

        title = _expand_tokens(title, lookup) if title else title
        description = _expand_tokens(description, lookup) if description else description
        if not title:
            title = description or mapping.defaults.get("title")
            if title:
                report.fallbacks["title"] = "description" if description else "mapping default"
        if not alert_id:
            report.missing.append("id")
            alert_id = _synthetic_id(payload)
            report.fallbacks["id"] = "content hash"
        if time is None:
            report.missing.append("time")
        if not title:
            report.missing.append("title")
            title = "Untitled alert"
        if sev_id is None:
            report.missing.append("severity")
            default_sev = mapping.defaults.get("severity_id")
            sev_id = int(default_sev) if default_sev is not None else 0

        # Rule and ATT&CK
        rule = RuleRef(id=pick("rule.id"), name=pick("rule.name"), description=pick("rule.description"))
        if not any((rule.id, rule.name, rule.description)):
            rule = None
        technique_ids = [str(t).strip() for t in pick_all("mitre.technique_id") if str(t).strip()]
        tactics = pick_all("mitre.tactic")
        if not technique_ids:
            technique_ids = extract_mitre(" ".join([text_blob, title or "", description or ""]))
            if technique_ids:
                report.fallbacks["mitre"] = "text extraction"
        mitre = [MitreRef(technique_id=t, tactic=tactics[0] if len(tactics) == 1 else None) for t in technique_ids]

        # Entities: mapped first, then fallback extraction from text fields.
        entities: List[Entity] = []
        for erule in mapping.entities:
            for value in lookup(erule.path):
                entity = coerce_entity(erule.kind, value, erule.role, erule.path)
                if entity:
                    entities.append(entity)
                    used_paths.add(erule.path)
        if text_blob:
            extracted = extract_from_text(text_blob)
            known = {e.key() for e in entities}
            new = [e for e in extracted if e.key() not in known]
            if new:
                report.fallbacks["entities"] = f"{len(new)} found in text"
            entities.extend(new)
        entities = dedupe(entities)

        # Paths in the payload that no rule consumed, for the preview UI.
        consumed = set(used_paths) | set(mapping.text_fields)
        unmapped = sorted(p for p in leaf_paths(payload) if not any(p == c or p.startswith(c + ".") for c in consumed))
        report.unmapped_paths = unmapped[:100]

        return NormalizedAlert(
            id=str(alert_id),
            vendor=mapping.vendor,
            source=mapping.source,
            time=time,
            time_quality="exact" if time is not None else "missing",
            title=str(title),
            description=description,
            severity=severity_from_id(int(sev_id)),
            severity_id=int(sev_id),
            status=status_value or AlertStatus.OPEN,
            rule=rule,
            mitre=mitre,
            entities=entities,
            risk_score=float(risk) if isinstance(risk, (int, float)) else None,
            raw=raw if isinstance(raw, dict) else {"value": raw},
            parse_report=report,
        )


_TOKEN = re.compile(r"\$([A-Za-z_][A-Za-z0-9_.]{0,63})\$")


def _expand_tokens(text: Any, lookup: Callable[[str], List[Any]]) -> Any:
    """Fill Splunk-style ``$field$`` tokens in titles from the alert's own fields."""
    if not isinstance(text, str) or "$" not in text:
        return text

    def replace(match: "re.Match[str]") -> str:
        values = [v for v in lookup(match.group(1)) if not isinstance(v, (dict, list))]
        return ", ".join(str(v) for v in values[:3]) if values else match.group(0)

    return _TOKEN.sub(replace, text)


def _unwrap(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    for key in _ENVELOPES:
        inner = raw.get(key)
        if isinstance(inner, dict) and len(raw) <= 6:
            merged = dict(inner)
            if key == "_source" and raw.get("_id") and "_id" not in merged:
                merged["_id"] = raw["_id"]
            return merged
    return raw


def _synthetic_id(payload: Dict[str, Any]) -> str:
    import hashlib
    import json

    try:
        blob = json.dumps(payload, sort_keys=True, default=str)
    except (TypeError, ValueError):
        blob = repr(payload)
    return "sha1:" + hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest()[:20]


def _short(value: Any, limit: int = 40) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


# --------------------------------------------------------------------------- #
# Process-wide default
# --------------------------------------------------------------------------- #

_default: Optional[Normalizer] = None
_default_lock = threading.Lock()


def default_normalizer() -> Normalizer:
    global _default
    with _default_lock:
        if _default is None:
            extra = os.environ.get("SAMIGPT_MAPPINGS_DIR")
            _default = Normalizer.from_dirs(BUILTIN_DIR, Path(extra) if extra else None)
        return _default


def reload_default() -> Normalizer:
    global _default
    with _default_lock:
        _default = None
    return default_normalizer()


def normalize_alert(raw: Any, mapping_id: Optional[str] = None) -> NormalizedAlert:
    return default_normalizer().normalize(raw, mapping_id)
