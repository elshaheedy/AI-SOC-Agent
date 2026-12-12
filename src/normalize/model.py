"""Vendor-neutral alert model, modelled on the OCSF Detection Finding class (2004).

Field names follow OCSF where one exists (``severity_id``, ``status``,
``finding`` title and description, ATT&CK techniques); entities are a flat,
typed list so the investigation graph and the agent can consume them without
knowing which vendor produced the alert.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from ..api.siem import AlertStatus, Severity, SiemAlert

TimeQuality = Literal["exact", "missing"]

# OCSF severity_id values.
OCSF_SEVERITY = {
    0: "unknown",
    1: "informational",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
    6: "fatal",
}


class EntityType(str, Enum):
    HOST = "host"
    IP = "ip"
    USER = "user"
    PROCESS = "process"
    FILE = "file"
    HASH = "hash"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"


@dataclass(frozen=True)
class Entity:
    type: EntityType
    value: str
    role: Optional[str] = None  # src, dst, actor, target, ...
    source: str = ""  # field path it came from, or "text" for fallback extraction

    def key(self) -> tuple:
        return (self.type.value, self.value.lower())

    def to_dict(self) -> Dict[str, Any]:
        return {"type": self.type.value, "value": self.value, "role": self.role, "source": self.source}


@dataclass
class RuleRef:
    id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None


@dataclass
class MitreRef:
    technique_id: str
    technique_name: Optional[str] = None
    tactic: Optional[str] = None


@dataclass
class ParseReport:
    mapping_id: str
    detected_by: str
    mapped: Dict[str, str] = field(default_factory=dict)  # target field -> source path
    fallbacks: Dict[str, str] = field(default_factory=dict)  # target field -> how it was found
    missing: List[str] = field(default_factory=list)
    unmapped_paths: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def coverage(self) -> float:
        """Share of the core fields (id, time, title, severity) that were found."""
        core = ("id", "time", "title", "severity")
        return sum(1 for f in core if f not in self.missing) / len(core)

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        out["coverage"] = round(self.coverage, 2)
        return out


@dataclass
class NormalizedAlert:
    id: str
    vendor: str
    source: str
    time: Optional[datetime]
    time_quality: TimeQuality
    title: str
    severity: Severity
    severity_id: int
    status: AlertStatus
    description: Optional[str] = None
    rule: Optional[RuleRef] = None
    mitre: List[MitreRef] = field(default_factory=list)
    entities: List[Entity] = field(default_factory=list)
    risk_score: Optional[float] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    parse_report: Optional[ParseReport] = None

    def entities_of(self, kind: EntityType) -> List[str]:
        return [e.value for e in self.entities if e.type == kind]

    def to_dict(self, include_raw: bool = True) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "vendor": self.vendor,
            "source": self.source,
            "time": self.time.isoformat() if self.time else None,
            "time_quality": self.time_quality,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "severity_id": self.severity_id,
            "status": self.status.value,
            "risk_score": self.risk_score,
            "rule": asdict(self.rule) if self.rule else None,
            "mitre": [asdict(m) for m in self.mitre],
            "entities": [e.to_dict() for e in self.entities],
            "parse_report": self.parse_report.to_dict() if self.parse_report else None,
        }
        if include_raw:
            out["raw"] = self.raw
        return out

    def to_siem_alert(self) -> SiemAlert:
        """Bridge to the older SiemAlert DTO used by existing tools."""
        return SiemAlert(
            id=self.id,
            created_at=self.time or datetime.fromtimestamp(0),
            severity=self.severity,
            status=self.status,
            title=self.title,
            description=self.description,
            related_entities=[e.value for e in self.entities],
            raw=self.raw,
        )
